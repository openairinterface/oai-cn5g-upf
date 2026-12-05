/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#define KBUILD_MODNAME urr_apply

/* ========================================================================== */
/*                              SYSTEM INCLUDES                               */
/* ========================================================================== */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ========================================================================== */
/*                             PROJECT INCLUDES                               */
/* ========================================================================== */

#include "custom_types.h"
#include "utils/logger.h"
#include "utils/bpf_utils.h"
#include "utils/types.h"

#include "pfcp/pfcp_far.h"
#include "pfcp/pfcp_pdr.h"

#include "pipeline_maps.h"
#include "interfaces_types.h"
#include "interfaces_maps.h" /* redirect_interfaces_map (via EXECUTE_FINAL_ACTION) */
#include "tail_call_dispatcher.h"
#include "stats_maps.h"
#include "stats_types.h"
#include "urr_maps.h"

/* ========================================================================== */
/*                      VOLUME MEASUREMENT (§8.2.44)                          */
/* ========================================================================== */

/*
 * The datapath only counts and enforces what user space armed
 * (docs/ARCHITECTURE.md §6). Reporting triggers, measurement windows and
 * quotas are evaluated by control/usage/UsageReportingService.
 */

/**
 * @brief Add one packet to the URR's cumulative counters.
 *
 * __sync_fetch_and_add() with the result unused compiles to BPF_ATOMIC_ADD
 * (no BPF_FETCH, so no -mcpu=v3 needed). The packet timestamps are plain
 * stores: a racing CPU may write a slightly older last_packet_ns.
 */
static __always_inline void urr_count(
    struct urr_volume* vol, __u32 pkt_len, bool is_uplink, __u64 now_ns) {
  if (is_uplink) {
    __sync_fetch_and_add(&vol->ul_bytes, pkt_len);
    __sync_fetch_and_add(&vol->ul_packets, 1);
  } else {
    __sync_fetch_and_add(&vol->dl_bytes, pkt_len);
    __sync_fetch_and_add(&vol->dl_packets, 1);
  }
  if (vol->first_packet_ns == 0) vol->first_packet_ns = now_ns;
  vol->last_packet_ns = now_ns;
}

/**
 * @brief true when an armed watermark is reached.
 *
 * Reads the counters after this CPU's add, so a crossing is never missed;
 * several CPUs may see it at once (user space ignores duplicates).
 */
static __always_inline bool urr_watermark_reached(
    const struct urr_limit* lim, const struct urr_volume* vol) {
  __u64 ul = vol->ul_bytes;
  __u64 dl = vol->dl_bytes;

  if (lim->ul_watermark && ul >= lim->ul_watermark) return true;
  if (lim->dl_watermark && dl >= lim->dl_watermark) return true;
  if (lim->total_watermark && ul + dl >= lim->total_watermark) return true;
  return false;
}

/**
 * @brief Tell user space that a watermark of {seid, urr_id} was reached.
 *
 * armed is cleared only once the event is reserved: a full ring delays the
 * event to a later packet instead of losing it.
 */
static __always_inline void urr_emit_event(
    struct urr_limit* lim, const struct urr_key* key) {
  struct urr_event* evt =
      bpf_ringbuf_reserve(&urr_event_ringbuf_map, sizeof(*evt), 0);

  if (!evt) {
    bpf_debug("URR: event ring full, SEID = %llu", key->seid);
    return;
  }
  lim->armed  = 0;
  evt->seid   = key->seid;
  evt->urr_id = key->urr_id;
  evt->pad    = 0;
  bpf_ringbuf_submit(evt, 0);

  bpf_debug(
      "URR: watermark reached SEID = %llu URR-ID = %u", key->seid, key->urr_id);
}

/* ========================================================================== */
/*                         URR APPLICATION                                    */
/* ========================================================================== */

SEC("xdp")
int urr_apply(struct xdp_md* ctx) {
  bpf_debug("=== URR Apply ===");

  struct packet_context* pctx = GET_PACKET_CONTEXT();

  if (!pctx) {
    bpf_debug("Error: Failed to get packet context");
    return xdp_stats_record_action(ctx, XDP_DROP);
  }

  u64 seid    = pctx->seid;
  __u32 flags = pctx->rules_enabled;

  /* Traffic the FAR already drops is not usage. */
  if (pctx->final_action == FINAL_ACTION_DROP) goto dispatch_next;

  /* ---------------------------------------------------------------- */
  /*  Step 1: URR linked to the matched PDR (§8.2.54)                */
  /* ---------------------------------------------------------------- */
  struct pdrs_per_session pdr_key;
  __builtin_memset(&pdr_key, 0, sizeof(pdr_key));
  pdr_key.pdr_id = pctx->pdr_id;
  pdr_key.seid   = seid;

  struct rules_match_pdr* rules =
      bpf_map_lookup_elem(&rules_match_pdr_map, &pdr_key);

  if (!rules || rules->urr.urr_id == 0) {
    /* Another PDR of the session carries the URR: nothing to count. */
    bpf_debug(
        "URR: PDR %u of SEID = %llu has no URR - skipping", pctx->pdr_id, seid);
    goto dispatch_next;
  }

  struct urr_key key;
  __builtin_memset(&key, 0, sizeof(key));
  key.seid   = seid;
  key.urr_id = rules->urr.urr_id;

  /* ---------------------------------------------------------------- */
  /*  Step 2: Quota exhausted -> drop, not counted (§5.2.2.3.1)       */
  /* ---------------------------------------------------------------- */
  struct urr_limit* lim = bpf_map_lookup_elem(&urr_limit_map, &key);

  if (lim && lim->block) {
    bpf_debug("URR: SEID = %llu URR-ID = %u blocked", seid, key.urr_id);
    pctx->final_action = FINAL_ACTION_DROP;
    goto dispatch_next;
  }

  /* ---------------------------------------------------------------- */
  /*  Step 3: Volume measurement (§8.2.44)                            */
  /* ---------------------------------------------------------------- */
  struct urr_volume* vol = bpf_map_lookup_elem(&urr_volume_counters_map, &key);

  if (!vol) {
    bpf_debug(
        "URR: No counters for SEID = %llu URR-ID = %u - skipping", seid,
        key.urr_id);
    goto dispatch_next;
  }

  __u32 pkt_len  = (__u32) (ctx->data_end - ctx->data);
  bool is_uplink = IS_UPLINK(pctx->session_type);

  urr_count(vol, pkt_len, is_uplink, bpf_ktime_get_ns());

  /* ---------------------------------------------------------------- */
  /*  Step 4: Watermark armed by user space                           */
  /* ---------------------------------------------------------------- */
  if (lim && lim->armed && urr_watermark_reached(lim, vol))
    urr_emit_event(lim, &key);

dispatch_next:
  /* Dispatch to next enabled program: [MAR] → execute */
  dispatch_after_urr(ctx, flags);

  /* MAR disabled or tail call failed — execute final action now */
  bpf_debug("URR: No downstream rules - executing final action");
  EXECUTE_FINAL_ACTION(ctx, pctx);
}

char _license[] SEC("license") = "GPL";

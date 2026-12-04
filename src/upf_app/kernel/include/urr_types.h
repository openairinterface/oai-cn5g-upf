/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef __URR_TYPES_H__
#define __URR_TYPES_H__

#include <linux/types.h>

/*
 * Usage reporting in the eBPF datapath (docs/ARCHITECTURE.md §6).
 *
 * The XDP program only counts per {SEID, URR ID}, compares the volumes with
 * the watermarks user space armed, raises one event when a watermark is
 * reached, and drops the URR's traffic when told to block. Every TS 29.244
 * decision (triggers, windows, UR-SEQN, timers, quotas) is taken in user
 * space by control/usage/UsageReportingService.
 *
 * These structs are shared by the kernel programs and user space
 * (user/urr_apply_user.*, datapath/ebpf/urr/EbpfUsageDatapath.*).
 */

/* ==========================================================================
 * Map key
 * ========================================================================== */

/**
 * @brief Key of urr_volume_counters_map and urr_limit_map.
 *
 * A session may carry several URRs (§7.5.2.4), so the key is the pair
 * {SEID, URR ID}. The XDP program takes the URR ID from the matched PDR's
 * rules_match_pdr entry. pad must be zero: the whole key is hashed.
 */
struct urr_key {
  __u64 seid;   /**< PFCP Session Endpoint Identifier */
  __u32 urr_id; /**< URR ID (§8.2.54)                 */
  __u32 pad;    /**< Must be 0                        */
};

/* ==========================================================================
 * Volume counters  (§8.2.44)
 * ========================================================================== */

/**
 * @brief Cumulative counters of one URR since it was installed.
 *
 * Never reset by the datapath: user space keeps the baseline of each
 * measurement window. Updated with __sync_fetch_and_add() (BPF_ATOMIC_ADD).
 *
 * dropped_dl_* are meant to be written by the QER / BAR programs when a DL
 * packet is dropped (§8.2.49); no program writes them yet.
 */
struct urr_volume {
  __u64 ul_bytes;
  __u64 dl_bytes;
  __u64 ul_packets;
  __u64 dl_packets;
  __u64 dropped_dl_bytes;
  __u64 dropped_dl_packets;
  __u64 first_packet_ns; /**< bpf_ktime_get_ns() of the first packet; 0=none */
  __u64 last_packet_ns;  /**< bpf_ktime_get_ns() of the last packet          */
};

/* ==========================================================================
 * Limits  (user space -> data plane)
 * ========================================================================== */

/**
 * @brief What user space asks the XDP program to enforce for one URR.
 *
 * Watermarks are absolute values of the cumulative byte counters; 0 means
 * "not armed". When armed and a counter reaches its watermark, the program
 * clears armed and emits one struct urr_event. Concurrent CPUs may emit a
 * duplicate before armed is seen cleared; user space ignores it.
 */
struct urr_limit {
  __u64 ul_watermark;
  __u64 dl_watermark;
  __u64 total_watermark;
  __u32 armed; /**< 1: emit an event when a watermark is reached     */
  __u32 block; /**< 1: drop the URR's traffic (quota exhausted)      */
};

/* ==========================================================================
 * Event  (data plane -> user space, urr_event_ringbuf_map)
 * ========================================================================== */

/** @brief A watermark of {seid, urr_id} was reached. */
struct urr_event {
  __u64 seid;
  __u32 urr_id;
  __u32 pad;
};

#endif /* __URR_TYPES_H__ */

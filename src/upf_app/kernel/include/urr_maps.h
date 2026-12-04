/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef __URR_MAPS_H__
#define __URR_MAPS_H__

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "urr_types.h"
#include "upf_map_limits.h"

/**
 * @brief Per-URR cumulative volume counters.
 *
 * Key:   struct urr_key     {SEID, URR ID}
 * Value: struct urr_volume
 * Size:  MAX_PDU_SESSIONS x MAX_PDRS_PER_PDU_SESSION (a PDR links one URR)
 *
 * Shared HASH (not PERCPU): the watermark check needs the total across
 * CPUs on every packet. Created by URRProgram::Setup(), read by
 * EbpfUsageDatapath::ReadUsage().
 */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1); /* Runtime: sessions x PDRs per session */
  __type(key, struct urr_key);
  __type(value, struct urr_volume);
} urr_volume_counters_map SEC(".maps");

/**
 * @brief Per-URR watermarks and quota block.
 *
 * Key:   struct urr_key     {SEID, URR ID}
 * Value: struct urr_limit
 * Size:  MAX_PDU_SESSIONS x MAX_PDRS_PER_PDU_SESSION
 *
 * Written by EbpfUsageDatapath::SetUsageLimit(); the XDP program clears
 * armed when it emits an event.
 */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1); /* Runtime: sessions x PDRs per session */
  __type(key, struct urr_key);
  __type(value, struct urr_limit);
} urr_limit_map SEC(".maps");

/**
 * @brief Watermark events to user space (struct urr_event).
 *
 * Consumed by EbpfUsageDatapath (ring_buffer__poll). armed is only
 * cleared once the event is reserved, so a full ring delays the event to
 * the next packet instead of losing it.
 */
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024); /* 256 KB */
} urr_event_ringbuf_map SEC(".maps");

#endif /* __URR_MAPS_H__ */

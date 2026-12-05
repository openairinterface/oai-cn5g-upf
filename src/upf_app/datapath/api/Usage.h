/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file Usage.h
 * @brief Usage-reporting part of the datapath contract
 *        (docs/ARCHITECTURE.md §6 — "the datapath counts, control decides").
 *
 * A flavour counts bytes and packets per (SEID, URR ID), compares the
 * volumes with the watermarks control set, raises one event when a
 * watermark is reached, and drops the URR's traffic when told to block.
 * All TS 29.244 logic (triggers, windows, UR-SEQN, timers, PFCP encoding)
 * is in control/usage.
 *
 * Only plain types and interfaces: this header must not include any
 * flavour or control header.
 *
 * When the full IDatapath / IDatapathEvents of ARCHITECTURE.md §6 land,
 * they derive from IUsageDatapath / IUsageEvents; the methods below keep
 * their signatures.
 */

#pragma once

#include <cstdint>

namespace upf::dp {

/**
 * @brief Cumulative counters of one URR since it was installed.
 *
 * Never reset by the datapath: control keeps the baseline of each
 * measurement window and subtracts it.
 */
struct UsageCounters {
  uint64_t ul_bytes           = 0;
  uint64_t dl_bytes           = 0;
  uint64_t ul_packets         = 0;
  uint64_t dl_packets         = 0;
  uint64_t dropped_dl_bytes   = 0;
  uint64_t dropped_dl_packets = 0;
  /// CLOCK_MONOTONIC ns of the first / last counted packet; 0 = none yet.
  uint64_t first_packet_ns = 0;
  uint64_t last_packet_ns  = 0;

  uint64_t total_bytes() const { return ul_bytes + dl_bytes; }
  uint64_t total_packets() const { return ul_packets + dl_packets; }
};

/**
 * @brief What control asks the datapath to enforce for one URR.
 *
 * Watermarks are absolute values of the cumulative counters. Control sets
 * each one to min(window baseline + threshold, quota).
 */
struct UsageLimit {
  uint64_t ul_watermark    = 0;  ///< bytes; 0 = not armed
  uint64_t dl_watermark    = 0;  ///< bytes; 0 = not armed
  uint64_t total_watermark = 0;  ///< bytes; 0 = not armed
  bool block = false;            ///< drop the URR's traffic (quota exhausted)

  bool operator==(const UsageLimit& o) const {
    return ul_watermark == o.ul_watermark && dl_watermark == o.dl_watermark &&
           total_watermark == o.total_watermark && block == o.block;
  }
  bool operator!=(const UsageLimit& o) const { return !(*this == o); }
};

/** @brief Upcalls from the datapath (any thread; must not block). */
class IUsageEvents {
 public:
  virtual ~IUsageEvents() = default;

  /**
   * @brief A volume of the URR reached its watermark.
   *
   * Raised once per SetUsageLimit(): the datapath disarms the watermark
   * until control sets a new one.
   */
  virtual void OnUsageLimitReached(uint64_t seid, uint32_t urr_id) = 0;
};

/** @brief Calls from control into the datapath. */
class IUsageDatapath {
 public:
  virtual ~IUsageDatapath() = default;

  /** @brief Start delivering OnUsageLimitReached() to @p events. */
  virtual void SetUsageEvents(IUsageEvents* events) = 0;

  /**
   * @brief Read the cumulative counters of a URR.
   * @return false if the datapath has no such URR.
   */
  virtual bool ReadUsage(
      uint64_t seid, uint32_t urr_id, UsageCounters& out) const = 0;

  /** @brief Arm the watermarks / quota block of a URR. */
  virtual void SetUsageLimit(
      uint64_t seid, uint32_t urr_id, const UsageLimit& limit) = 0;
};

}  // namespace upf::dp

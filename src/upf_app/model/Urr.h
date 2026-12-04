/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file Urr.h
 * @brief Flavour-neutral Usage Reporting Rule (TS 29.244 §7.5.2.4).
 *
 * Plain data, parsed once by control from the Create / Update URR IEs.
 * No datapath type (BPF, DPDK, simple-switch) may appear here, and no
 * datapath reads it: a flavour only receives UsageLimit values
 * (datapath/api/Usage.h). See docs/ARCHITECTURE.md §5 and §6.
 *
 * Values that the IE encodes with presence flags (TOVOL / ULVOL / DLVOL,
 * DLPA / DLBY) are resolved here into std::optional, so no consumer
 * re-reads the flags.
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <vector>

#include "3gpp_29.244.h"

namespace upf::model {

/** @brief A volume threshold or quota, in bytes (§8.2.13, §8.2.50). */
struct VolumeLimit {
  std::optional<uint64_t> total;
  std::optional<uint64_t> uplink;
  std::optional<uint64_t> downlink;

  bool Empty() const { return !total && !uplink && !downlink; }
};

/** @brief Dropped DL Traffic Threshold (§8.2.49). */
struct DroppedDlThreshold {
  std::optional<uint64_t> packets;
  std::optional<uint64_t> bytes;

  bool Empty() const { return !packets && !bytes; }
};

/** @brief Usage Reporting Rule. */
struct Urr {
  uint32_t id = 0;  ///< URR ID (§8.2.54)

  pfcp::measurement_method_t method{};     ///< §8.2.40 DURAT / VOLUM / EVENT
  pfcp::reporting_triggers_t triggers{};   ///< §8.2.19
  pfcp::measurement_information_t info{};  ///< §8.2.68 MBQE, INAM, ISTM...

  std::optional<std::chrono::seconds> measurement_period;  ///< §8.2.42

  VolumeLimit volume_threshold;             ///< §8.2.13
  VolumeLimit volume_quota;                 ///< §8.2.50
  VolumeLimit subsequent_volume_threshold;  ///< §8.2.16
  VolumeLimit subsequent_volume_quota;      ///< §8.2.86

  std::optional<std::chrono::seconds> time_threshold;             ///< §8.2.14
  std::optional<std::chrono::seconds> time_quota;                 ///< §8.2.51
  std::optional<std::chrono::seconds> subsequent_time_threshold;  ///< §8.2.17
  std::optional<std::chrono::seconds> subsequent_time_quota;      ///< §8.2.87
  std::optional<std::chrono::seconds> quota_holding_time;         ///< §8.2.48
  std::optional<std::chrono::seconds> inactivity_detection_time;  ///< §8.2.18

  /// Monitoring Time (§8.2.15): absolute time at which the subsequent
  /// thresholds / quotas apply and a report is due.
  std::optional<std::chrono::system_clock::time_point> monitoring_time;

  DroppedDlThreshold dropped_dl_threshold;  ///< §8.2.49

  /// FAR to apply when a quota is exhausted (§8.2.74); none = drop.
  std::optional<uint32_t> far_id_for_quota_action;

  std::vector<uint32_t> linked_urr_ids;  ///< §8.2.55
};

}  // namespace upf::model

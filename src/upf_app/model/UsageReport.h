/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file UsageReport.h
 * @brief Flavour-neutral content of one Usage Report IE (TS 29.244
 *        Tables 7.5.5.2-1, 7.5.7.2-1, 7.5.8.3-1).
 *
 * Built by control/usage from the datapath counters; encoded once into the
 * PFCP Usage Report IE of a Session Report Request, Session Modification
 * Response or Session Deletion Response.
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

#include "3gpp_29.244.h"

namespace upf::model {

/** @brief Volume Measurement (§8.2.44): bytes and packets of one window. */
struct VolumeMeasurement {
  uint64_t total_bytes      = 0;
  uint64_t uplink_bytes     = 0;
  uint64_t downlink_bytes   = 0;
  uint64_t total_packets    = 0;
  uint64_t uplink_packets   = 0;
  uint64_t downlink_packets = 0;
};

/** @brief One Usage Report. */
struct UsageReport {
  using TimePoint = std::chrono::system_clock::time_point;

  uint32_t urr_id  = 0;  ///< URR ID (§8.2.54)
  uint32_t ur_seqn = 0;  ///< UR-SEQN (§8.2.71), per URR, starts at 0

  pfcp::usage_report_trigger_t trigger{};  ///< §8.2.41

  /// Measurement window [start_time, end_time] (§8.2.52 / §8.2.53).
  TimePoint start_time{};
  TimePoint end_time{};

  /// Present when the URR measures volume (VOLUM).
  std::optional<VolumeMeasurement> volume;
  /// Present when the URR measures duration (DURAT) (§8.2.45).
  std::optional<std::chrono::seconds> duration;

  /// Time of First / Last Packet of the window (§8.2.46 / §8.2.47).
  std::optional<TimePoint> first_packet;
  std::optional<TimePoint> last_packet;

  /// Usage Information (§8.2.59): BEF / AFT the Monitoring Time.
  std::optional<pfcp::usage_information_t> usage_information;
};

}  // namespace upf::model

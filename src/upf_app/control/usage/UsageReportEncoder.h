/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file UsageReportEncoder.h
 * @brief upf::model::UsageReport -> PFCP Usage Report IE (TS 29.244
 *        Tables 7.5.5.2-1, 7.5.7.2-1, 7.5.8.3-1).
 *
 * The one place where a Usage Report is turned into PFCP, for every
 * flavour and every message (Session Report Request, Session Modification
 * Response, Session Deletion Response): the three IE classes of the PFCP
 * library share the same setters, so one template fills them all.
 */

#pragma once

#include <chrono>
#include <cstdint>

#include "model/UsageReport.h"
#include "msg_pfcp.hpp"

namespace upf::usage {

/// Seconds between the NTP epoch (1900) and the Unix epoch (1970).
constexpr uint32_t kNtpToUnixOffset = 2208988800U;

/**
 * @brief Time IEs (Start / End Time, Time of First / Last Packet,
 *        §8.2.52-53, §8.2.46-47) carry NTP seconds (RFC 5905, 32 bits).
 */
inline uint32_t ToNtpSeconds(std::chrono::system_clock::time_point t) {
  const auto unix_s =
      std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch())
          .count();
  // Wraps in 2036 (NTP era 1), as the 32-bit field does.
  return static_cast<uint32_t>(
      static_cast<uint64_t>(unix_s) + kNtpToUnixOffset);
}

/** @brief Volume Measurement IE (§8.2.44), all six values present. */
inline pfcp::volume_measurement_t ToVolumeMeasurement(
    const model::VolumeMeasurement& v) {
  pfcp::volume_measurement_t out{};
  out.tovol           = 1;
  out.ulvol           = 1;
  out.dlvol           = 1;
  out.tonop           = 1;
  out.ulnop           = 1;
  out.dlnop           = 1;
  out.total_volume    = v.total_bytes;
  out.uplink_volume   = v.uplink_bytes;
  out.downlink_volume = v.downlink_bytes;
  out.total_nop       = v.total_packets;
  out.uplink_nop      = v.uplink_packets;
  out.downlink_nop    = v.downlink_packets;
  return out;
}

/**
 * @brief Fill a Usage Report IE.
 *
 * @tparam UsageReportIe one of pfcp::usage_report_within_pfcp_session_
 *         report_request / _modification_response / _deletion_response.
 */
template<class UsageReportIe>
void EncodeUsageReport(const model::UsageReport& r, UsageReportIe& ie) {
  pfcp::urr_id_t urr_id{};
  urr_id.urr_id = r.urr_id;
  ie.set(urr_id);

  pfcp::ur_seqn_t seqn{};
  seqn.ur_seqn = r.ur_seqn;
  ie.set(seqn);

  ie.set(r.trigger);

  pfcp::start_time_t start{};
  start.start_time = ToNtpSeconds(r.start_time);
  ie.set(start);

  pfcp::end_time_t end{};
  end.end_time = ToNtpSeconds(r.end_time);
  ie.set(end);

  if (r.volume) ie.set(ToVolumeMeasurement(*r.volume));

  if (r.duration) {
    pfcp::duration_measurement_t d{};
    d.duration = static_cast<uint32_t>(r.duration->count());
    ie.set(d);
  }
  if (r.first_packet) {
    pfcp::time_of_first_packet_t t{};
    t.time_of_first_packet = ToNtpSeconds(*r.first_packet);
    ie.set(t);
  }
  if (r.last_packet) {
    pfcp::time_of_last_packet_t t{};
    t.time_of_last_packet = ToNtpSeconds(*r.last_packet);
    ie.set(t);
  }
  if (r.usage_information) ie.set(*r.usage_information);
}

}  // namespace upf::usage

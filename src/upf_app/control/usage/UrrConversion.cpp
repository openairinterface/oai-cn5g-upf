/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "UrrConversion.h"

#include "UsageReportEncoder.h" /* kNtpToUnixOffset */
#include "pfcp_urr.hpp"

namespace upf::usage {
namespace {

template<class VolumeIe>
model::VolumeLimit ToVolumeLimit(const std::pair<bool, VolumeIe>& ie) {
  model::VolumeLimit out;
  if (!ie.first) return out;
  if (ie.second.tovol) out.total = ie.second.total_volume;
  if (ie.second.ulvol) out.uplink = ie.second.uplink_volume;
  if (ie.second.dlvol) out.downlink = ie.second.downlink_volume;
  return out;
}

template<class Ie, class Getter>
std::optional<std::chrono::seconds> ToSeconds(
    const std::pair<bool, Ie>& ie, Getter get) {
  if (!ie.first) return std::nullopt;
  return std::chrono::seconds(get(ie.second));
}

}  // namespace

model::Urr ToModelUrr(const pfcp::pfcp_urr& u) {
  model::Urr m;
  if (u.urr_id.first) m.id = u.urr_id.second.urr_id;
  if (u.measurement_method.first) m.method = u.measurement_method.second;
  if (u.reporting_triggers.first) m.triggers = u.reporting_triggers.second;
  if (u.measurement_information.first)
    m.info = u.measurement_information.second;

  m.measurement_period = ToSeconds(
      u.measurement_period, [](const auto& v) { return v.measurement_period; });

  m.volume_threshold            = ToVolumeLimit(u.volume_threshold);
  m.volume_quota                = ToVolumeLimit(u.volume_quota);
  m.subsequent_volume_threshold = ToVolumeLimit(u.subsequent_volume_threshold);
  m.subsequent_volume_quota     = ToVolumeLimit(u.subsequent_volume_quota);

  m.time_threshold = ToSeconds(
      u.time_threshold, [](const auto& v) { return v.time_threshold; });
  m.time_quota =
      ToSeconds(u.time_quota, [](const auto& v) { return v.time_quota; });
  m.subsequent_time_threshold = ToSeconds(
      u.subsequent_time_threshold,
      [](const auto& v) { return v.subsequent_time_threshold; });
  m.subsequent_time_quota = ToSeconds(
      u.subsequent_time_quota, [](const auto& v) { return v.time_quota; });
  m.quota_holding_time = ToSeconds(
      u.quota_holding_time, [](const auto& v) { return v.quota_holding_time; });
  m.inactivity_detection_time = ToSeconds(
      u.inactivity_detection_time,
      [](const auto& v) { return v.inactivity_detection_time; });

  // Monitoring Time (§8.2.15) is an NTP timestamp (seconds since 1900).
  if (u.monitoring_time.first &&
      u.monitoring_time.second.monitoring_time >= kNtpToUnixOffset) {
    m.monitoring_time =
        std::chrono::system_clock::time_point(std::chrono::seconds(
            u.monitoring_time.second.monitoring_time - kNtpToUnixOffset));
  }

  if (u.dropped_dl_traffic_threshold.first) {
    const auto& d = u.dropped_dl_traffic_threshold.second;
    if (d.dlpa) m.dropped_dl_threshold.packets = d.downlink_packets;
    if (d.dlby)
      m.dropped_dl_threshold.bytes = d.number_of_bytes_of_downlink_data;
  }

  if (u.far_id_for_quota_action.first)
    m.far_id_for_quota_action = u.far_id_for_quota_action.second.far_id;
  if (u.linked_urr_id.first)
    m.linked_urr_ids.push_back(u.linked_urr_id.second.linked_urr_id);

  return m;
}

}  // namespace upf::usage

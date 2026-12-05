/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>

#include "UsageReportEncoder.h"

using namespace std::chrono_literals;
using upf::model::UsageReport;
using upf::usage::EncodeUsageReport;
using upf::usage::ToNtpSeconds;

TEST(UsageReportEncoder, NtpSeconds) {
  EXPECT_EQ(ToNtpSeconds(std::chrono::system_clock::time_point{}), 2208988800u);
  // 2024-01-01T00:00:00Z = Unix 1704067200.
  EXPECT_EQ(
      ToNtpSeconds(std::chrono::system_clock::time_point{1704067200s}),
      1704067200u + 2208988800u);
}

namespace {
UsageReport SampleReport() {
  UsageReport r;
  r.urr_id                   = 7;
  r.ur_seqn                  = 3;
  r.trigger.volth            = 1;
  r.start_time               = std::chrono::system_clock::time_point{1000s};
  r.end_time                 = std::chrono::system_clock::time_point{1060s};
  r.volume                   = upf::model::VolumeMeasurement{};
  r.volume->uplink_bytes     = 10;
  r.volume->downlink_bytes   = 20;
  r.volume->total_bytes      = 30;
  r.volume->uplink_packets   = 1;
  r.volume->downlink_packets = 2;
  r.volume->total_packets    = 3;
  r.duration                 = 60s;
  r.last_packet              = std::chrono::system_clock::time_point{1059s};
  return r;
}
}  // namespace

template<class Ie>
class EncoderPerMessage : public ::testing::Test {};
using UsageReportIes = ::testing::Types<
    pfcp::usage_report_within_pfcp_session_report_request,
    pfcp::usage_report_within_pfcp_session_modification_response,
    pfcp::usage_report_within_pfcp_session_deletion_response>;
TYPED_TEST_SUITE(EncoderPerMessage, UsageReportIes);

TYPED_TEST(EncoderPerMessage, FillsEveryPresentIe) {
  TypeParam ie;
  EncodeUsageReport(SampleReport(), ie);

  ASSERT_TRUE(ie.urr_id.first);
  EXPECT_EQ(ie.urr_id.second.urr_id, 7u);
  ASSERT_TRUE(ie.ur_seqn.first);
  EXPECT_EQ(ie.ur_seqn.second.ur_seqn, 3u);
  ASSERT_TRUE(ie.usage_report_trigger.first);
  EXPECT_TRUE(ie.usage_report_trigger.second.volth);
  EXPECT_FALSE(ie.usage_report_trigger.second.perio);
  EXPECT_EQ(ie.start_time.second.start_time, 1000u + 2208988800u);
  EXPECT_EQ(ie.end_time.second.end_time, 1060u + 2208988800u);

  ASSERT_TRUE(ie.volume_measurement.first);
  const auto& v = ie.volume_measurement.second;
  EXPECT_TRUE(v.tovol && v.ulvol && v.dlvol && v.tonop && v.ulnop && v.dlnop);
  EXPECT_EQ(v.total_volume, 30u);
  EXPECT_EQ(v.uplink_volume, 10u);
  EXPECT_EQ(v.downlink_volume, 20u);
  EXPECT_EQ(v.total_nop, 3u);

  ASSERT_TRUE(ie.duration_measurement.first);
  EXPECT_EQ(ie.duration_measurement.second.duration, 60u);
  EXPECT_FALSE(ie.time_of_first_packet.first);
  ASSERT_TRUE(ie.time_of_last_packet.first);
  EXPECT_EQ(
      ie.time_of_last_packet.second.time_of_last_packet, 1059u + 2208988800u);
  EXPECT_FALSE(ie.usage_information.first);
}

TEST(UsageReportEncoder, OmitsAbsentMeasurements) {
  UsageReport r;
  r.trigger.immer = 1;
  pfcp::usage_report_within_pfcp_session_report_request ie;
  EncodeUsageReport(r, ie);
  EXPECT_TRUE(ie.urr_id.first);
  EXPECT_FALSE(ie.volume_measurement.first);
  EXPECT_FALSE(ie.duration_measurement.first);
}

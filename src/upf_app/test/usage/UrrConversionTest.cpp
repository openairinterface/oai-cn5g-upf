/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>

#include "UrrConversion.h"
#include "pfcp_urr.hpp"

using namespace std::chrono_literals;
using upf::usage::ToModelUrr;

TEST(UrrConversion, ResolvesPresenceFlagsAndUnits) {
  pfcp::pfcp_urr u;
  u.urr_id = {true, pfcp::urr_id_t{5}};

  pfcp::measurement_method_t mm{};
  mm.volum             = 1;
  u.measurement_method = {true, mm};

  pfcp::reporting_triggers_t rt{};
  rt.volth             = 1;
  rt.perio             = 1;
  u.reporting_triggers = {true, rt};

  u.measurement_period = {true, pfcp::measurement_period_t{60}};

  pfcp::volume_threshold_t vt{};
  vt.tovol           = 1;
  vt.total_volume    = 1000;
  vt.uplink_volume   = 99;  // ULVOL not set: ignored
  u.volume_threshold = {true, vt};

  pfcp::volume_quota_t vq{};
  vq.dlvol           = 1;
  vq.downlink_volume = 500;
  u.volume_quota     = {true, vq};

  u.time_quota = {true, pfcp::time_quota_t{30}};
  // 2024-01-01T00:00:00Z in NTP seconds.
  u.monitoring_time = {
      true, pfcp::monitoring_time_t{1704067200u + 2208988800u}};

  pfcp::far_id_t far;
  far.far_id                = 9;
  u.far_id_for_quota_action = {true, far};

  const auto m = ToModelUrr(u);
  EXPECT_EQ(m.id, 5u);
  EXPECT_TRUE(m.method.volum);
  EXPECT_TRUE(m.triggers.volth && m.triggers.perio);
  EXPECT_EQ(m.measurement_period, 60s);
  EXPECT_EQ(m.volume_threshold.total, 1000u);
  EXPECT_FALSE(m.volume_threshold.uplink);
  EXPECT_FALSE(m.volume_quota.total);
  EXPECT_EQ(m.volume_quota.downlink, 500u);
  EXPECT_EQ(m.time_quota, 30s);
  EXPECT_FALSE(m.time_threshold);
  ASSERT_TRUE(m.monitoring_time);
  EXPECT_EQ(
      m.monitoring_time->time_since_epoch(),
      std::chrono::system_clock::duration(1704067200s));
  EXPECT_EQ(m.far_id_for_quota_action, 9u);
}

TEST(UrrConversion, EmptyUrr) {
  pfcp::pfcp_urr u;
  const auto m = ToModelUrr(u);
  EXPECT_EQ(m.id, 0u);
  EXPECT_TRUE(m.volume_threshold.Empty());
  EXPECT_TRUE(m.volume_quota.Empty());
  EXPECT_FALSE(m.measurement_period);
  EXPECT_FALSE(m.monitoring_time);
}

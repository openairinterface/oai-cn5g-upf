/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>

#include <map>
#include <utility>
#include <vector>

#include "UsageReportingService.h"

using namespace std::chrono_literals;
using upf::dp::UsageCounters;
using upf::dp::UsageLimit;
using upf::model::Urr;
using upf::model::UsageReport;
using upf::usage::UsageReportingService;

namespace {

constexpr uint64_t kSeid = 0x10;

class FakeClock : public upf::usage::IClock {
 public:
  std::chrono::steady_clock::time_point SteadyNow() const override {
    return steady;
  }
  std::chrono::system_clock::time_point SystemNow() const override {
    return wall;
  }
  void Advance(std::chrono::seconds d) {
    steady += d;
    wall += d;
  }
  std::chrono::steady_clock::time_point steady{std::chrono::hours(1)};
  std::chrono::system_clock::time_point wall{std::chrono::seconds(1700000000)};
};

class FakeDatapath : public upf::dp::IUsageDatapath {
 public:
  void SetUsageEvents(upf::dp::IUsageEvents*) override {}
  bool ReadUsage(
      uint64_t seid, uint32_t urr, UsageCounters& out) const override {
    auto it = counters.find({seid, urr});
    if (it == counters.end()) return false;
    out = it->second;
    return true;
  }
  void SetUsageLimit(
      uint64_t seid, uint32_t urr, const UsageLimit& l) override {
    limits[{seid, urr}] = l;
  }
  void AddUl(uint32_t urr, uint64_t bytes, uint64_t pkts = 1) {
    auto& c = counters[{kSeid, urr}];
    c.ul_bytes += bytes;
    c.ul_packets += pkts;
  }
  void AddDl(uint32_t urr, uint64_t bytes, uint64_t pkts = 1) {
    auto& c = counters[{kSeid, urr}];
    c.dl_bytes += bytes;
    c.dl_packets += pkts;
  }
  UsageLimit Limit(uint32_t urr) const { return limits.at({kSeid, urr}); }

  std::map<std::pair<uint64_t, uint32_t>, UsageCounters> counters;
  std::map<std::pair<uint64_t, uint32_t>, UsageLimit> limits;
};

class FakeSink : public upf::usage::IUsageReportSink {
 public:
  void SendUsageReport(uint64_t seid, const UsageReport& r) override {
    sent.emplace_back(seid, r);
  }
  std::vector<std::pair<uint64_t, UsageReport>> sent;
};

Urr VolumeUrr(uint32_t id) {
  Urr u;
  u.id           = id;
  u.method.volum = 1;
  return u;
}

class UsageReportingServiceTest : public ::testing::Test {
 protected:
  UsageReportingServiceTest() : svc(dp, sink, clock) {
    dp.counters[{kSeid, 1}] = {};
    dp.counters[{kSeid, 2}] = {};
  }
  FakeClock clock;
  FakeDatapath dp;
  FakeSink sink;
  UsageReportingService svc;
};

}  // namespace

TEST_F(UsageReportingServiceTest, VolumeThresholdArmsWatermarkAndReports) {
  Urr u                    = VolumeUrr(1);
  u.triggers.volth         = 1;
  u.volume_threshold.total = 1000;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_EQ(dp.Limit(1).total_watermark, 1000u);
  EXPECT_FALSE(dp.Limit(1).block);

  dp.AddUl(1, 600, 3);
  dp.AddDl(1, 500, 2);
  clock.Advance(10s);
  svc.OnUsageLimitReached(kSeid, 1);

  ASSERT_EQ(sink.sent.size(), 1u);
  const UsageReport& r = sink.sent[0].second;
  EXPECT_EQ(sink.sent[0].first, kSeid);
  EXPECT_EQ(r.urr_id, 1u);
  EXPECT_EQ(r.ur_seqn, 0u);
  EXPECT_TRUE(r.trigger.volth);
  ASSERT_TRUE(r.volume);
  EXPECT_EQ(r.volume->uplink_bytes, 600u);
  EXPECT_EQ(r.volume->downlink_bytes, 500u);
  EXPECT_EQ(r.volume->total_bytes, 1100u);
  EXPECT_EQ(r.volume->total_packets, 5u);
  EXPECT_EQ(r.end_time - r.start_time, 10s);

  // Next window starts at 1100 bytes.
  EXPECT_EQ(dp.Limit(1).total_watermark, 2100u);

  dp.AddUl(1, 1000);
  svc.OnUsageLimitReached(kSeid, 1);
  ASSERT_EQ(sink.sent.size(), 2u);
  EXPECT_EQ(sink.sent[1].second.ur_seqn, 1u);
  EXPECT_EQ(sink.sent[1].second.volume->total_bytes, 1000u);
}

TEST_F(UsageReportingServiceTest, PerDirectionThresholds) {
  Urr u                       = VolumeUrr(1);
  u.triggers.volth            = 1;
  u.volume_threshold.uplink   = 100;
  u.volume_threshold.downlink = 200;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_EQ(dp.Limit(1).ul_watermark, 100u);
  EXPECT_EQ(dp.Limit(1).dl_watermark, 200u);
  EXPECT_EQ(dp.Limit(1).total_watermark, 0u);
}

TEST_F(UsageReportingServiceTest, SpuriousEventReArmsWithoutReport) {
  Urr u                    = VolumeUrr(1);
  u.triggers.volth         = 1;
  u.volume_threshold.total = 1000;
  svc.ApplyUrrs(kSeid, {u});
  dp.limits.clear();

  dp.AddUl(1, 10);
  svc.OnUsageLimitReached(kSeid, 1);
  EXPECT_TRUE(sink.sent.empty());
  EXPECT_EQ(dp.Limit(1).total_watermark, 1000u);
}

TEST_F(UsageReportingServiceTest, VolumeQuotaBlocksUntilNewQuota) {
  Urr u                = VolumeUrr(1);
  u.triggers.volqu     = 1;
  u.volume_quota.total = 500;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_EQ(dp.Limit(1).total_watermark, 500u);

  dp.AddDl(1, 500);
  svc.OnUsageLimitReached(kSeid, 1);
  ASSERT_EQ(sink.sent.size(), 1u);
  EXPECT_TRUE(sink.sent[0].second.trigger.volqu);
  EXPECT_TRUE(dp.Limit(1).block);
  EXPECT_EQ(dp.Limit(1).total_watermark, 0u);

  // A report for another trigger does not restart the quota.
  svc.Query(kSeid, {});
  EXPECT_TRUE(dp.Limit(1).block);

  // The SMF grants the same quota again.
  svc.ApplyUrrs(kSeid, {u}, {1});
  EXPECT_FALSE(dp.Limit(1).block);
  EXPECT_EQ(dp.Limit(1).total_watermark, 1000u);
}

TEST_F(UsageReportingServiceTest, QuotaWatermarkIsMinOfThresholdAndQuota) {
  Urr u                    = VolumeUrr(1);
  u.triggers.volth         = 1;
  u.volume_threshold.total = 1000;
  u.volume_quota.total     = 300;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_EQ(dp.Limit(1).total_watermark, 300u);

  // Quota exhausted without VOLQU reporting: blocked, no report.
  dp.AddUl(1, 300);
  svc.OnUsageLimitReached(kSeid, 1);
  EXPECT_TRUE(sink.sent.empty());
  EXPECT_TRUE(dp.Limit(1).block);
}

TEST_F(UsageReportingServiceTest, ZeroQuotaBlocksImmediately) {
  Urr u                = VolumeUrr(1);
  u.volume_quota.total = 0;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_TRUE(dp.Limit(1).block);
}

TEST_F(UsageReportingServiceTest, PeriodicReportWithoutTraffic) {
  Urr u                = VolumeUrr(1);
  u.triggers.perio     = 1;
  u.measurement_period = 60s;
  svc.ApplyUrrs(kSeid, {u});

  clock.Advance(59s);
  svc.Tick();
  EXPECT_TRUE(sink.sent.empty());

  clock.Advance(1s);
  svc.Tick();
  ASSERT_EQ(sink.sent.size(), 1u);
  EXPECT_TRUE(sink.sent[0].second.trigger.perio);
  EXPECT_EQ(sink.sent[0].second.volume->total_bytes, 0u);

  // The period does not drift when the timer is late.
  clock.Advance(65s);
  svc.Tick();
  clock.Advance(55s);
  svc.Tick();
  EXPECT_EQ(sink.sent.size(), 3u);
}

TEST_F(UsageReportingServiceTest, DurationMeasurement) {
  Urr u                = VolumeUrr(1);
  u.method.durat       = 1;
  u.triggers.perio     = 1;
  u.measurement_period = 30s;
  svc.ApplyUrrs(kSeid, {u});
  clock.Advance(30s);
  svc.Tick();
  ASSERT_EQ(sink.sent.size(), 1u);
  ASSERT_TRUE(sink.sent[0].second.duration);
  EXPECT_EQ(*sink.sent[0].second.duration, 30s);
}

TEST_F(UsageReportingServiceTest, TimeThresholdAndTimeQuota) {
  Urr u            = VolumeUrr(1);
  u.triggers.timth = 1;
  u.triggers.timqu = 1;
  u.time_threshold = 20s;
  u.time_quota     = 50s;
  svc.ApplyUrrs(kSeid, {u});

  clock.Advance(20s);
  svc.Tick();
  ASSERT_EQ(sink.sent.size(), 1u);
  EXPECT_TRUE(sink.sent[0].second.trigger.timth);
  EXPECT_FALSE(dp.Limit(1).block);

  clock.Advance(30s);
  svc.Tick();
  ASSERT_EQ(sink.sent.size(), 2u);
  EXPECT_TRUE(sink.sent[1].second.trigger.timqu);
  EXPECT_TRUE(dp.Limit(1).block);
}

TEST_F(UsageReportingServiceTest, QueryReportsImmediatelyAndRestartsWindow) {
  svc.ApplyUrrs(kSeid, {VolumeUrr(1), VolumeUrr(2)});
  dp.AddUl(1, 100);
  dp.AddUl(2, 200);

  auto reports = svc.Query(kSeid, {2});
  ASSERT_EQ(reports.size(), 1u);
  EXPECT_EQ(reports[0].urr_id, 2u);
  EXPECT_TRUE(reports[0].trigger.immer);
  EXPECT_EQ(reports[0].volume->uplink_bytes, 200u);

  reports = svc.Query(kSeid, {});
  ASSERT_EQ(reports.size(), 2u);
  EXPECT_EQ(reports[0].volume->uplink_bytes, 100u);
  EXPECT_EQ(reports[1].volume->uplink_bytes, 0u);
  EXPECT_EQ(reports[1].ur_seqn, 1u);
  EXPECT_TRUE(sink.sent.empty());
}

TEST_F(UsageReportingServiceTest, RemovedUrrGetsFinalReport) {
  svc.ApplyUrrs(kSeid, {VolumeUrr(1), VolumeUrr(2)});
  dp.AddDl(2, 42);
  auto removed = svc.ApplyUrrs(kSeid, {VolumeUrr(1)});
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_EQ(removed[0].urr_id, 2u);
  EXPECT_TRUE(removed[0].trigger.termr);
  EXPECT_EQ(removed[0].volume->downlink_bytes, 42u);
  EXPECT_EQ(svc.UrrCount(), 1u);
}

TEST_F(UsageReportingServiceTest, SessionDeletionReportsEveryUrr) {
  svc.ApplyUrrs(kSeid, {VolumeUrr(1), VolumeUrr(2)});
  dp.AddUl(1, 7);
  auto reports = svc.RemoveSession(kSeid);
  ASSERT_EQ(reports.size(), 2u);
  EXPECT_TRUE(reports[0].trigger.termr);
  EXPECT_EQ(reports[0].volume->uplink_bytes, 7u);
  EXPECT_EQ(svc.UrrCount(), 0u);
  EXPECT_TRUE(svc.RemoveSession(kSeid).empty());
}

TEST_F(UsageReportingServiceTest, ModificationKeepsWindowAndSequence) {
  Urr u            = VolumeUrr(1);
  u.triggers.volth = 1;
  svc.ApplyUrrs(kSeid, {u});
  dp.AddUl(1, 100);
  svc.Query(kSeid, {});

  dp.AddUl(1, 50);
  u.volume_threshold.total = 1000;
  svc.ApplyUrrs(kSeid, {u});
  EXPECT_EQ(dp.Limit(1).total_watermark, 1100u);

  auto r = svc.Query(kSeid, {});
  ASSERT_EQ(r.size(), 1u);
  EXPECT_EQ(r[0].ur_seqn, 1u);
  EXPECT_EQ(r[0].volume->uplink_bytes, 50u);
}

TEST_F(UsageReportingServiceTest, FirstAndLastPacketTimes) {
  svc.ApplyUrrs(kSeid, {VolumeUrr(1)});
  const auto mono_ns = [&](std::chrono::seconds ago) {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            (clock.steady - ago).time_since_epoch())
            .count());
  };
  auto& c           = dp.counters[{kSeid, 1}];
  c.ul_packets      = 2;
  c.first_packet_ns = mono_ns(5s);
  c.last_packet_ns  = mono_ns(1s);

  auto r = svc.Query(kSeid, {});
  ASSERT_TRUE(r[0].first_packet && r[0].last_packet);
  EXPECT_EQ(*r[0].first_packet, clock.wall - 5s);
  EXPECT_EQ(*r[0].last_packet, clock.wall - 1s);

  // No traffic in the next window: no packet times.
  r = svc.Query(kSeid, {});
  EXPECT_FALSE(r[0].first_packet || r[0].last_packet);
}

TEST_F(UsageReportingServiceTest, UnknownUrrEventsAreIgnored) {
  svc.OnUsageLimitReached(kSeid, 99);
  svc.Tick();
  EXPECT_TRUE(sink.sent.empty());
  EXPECT_TRUE(svc.Query(kSeid, {}).empty());
}

TEST_F(UsageReportingServiceTest, TimerThreadStartsAndStops) {
  svc.Start(std::chrono::milliseconds(1));
  svc.Start(std::chrono::milliseconds(1));  // idempotent
  svc.Stop();
  svc.Stop();  // idempotent
  SUCCEED();
}

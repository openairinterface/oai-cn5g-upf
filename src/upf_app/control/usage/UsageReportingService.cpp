/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "UsageReportingService.h"

#include <algorithm>
#include <set>

namespace upf::usage {
namespace {

using std::chrono::duration_cast;
using std::chrono::nanoseconds;
using std::chrono::seconds;

bool HasAnyReportTrigger(const pfcp::usage_report_trigger_t& t) {
  return t.perio || t.volth || t.timth || t.quhti || t.start || t.stop ||
         t.droth || t.immer || t.volqu || t.timqu || t.liusa || t.termr ||
         t.monit || t.envcl || t.macar || t.eveth || t.evequ || t.tebur ||
         t.ipmjl || t.quvti || t.emrre || t.upint;
}

/// a - b, or 0 when the datapath counters went backwards (re-created entry).
uint64_t Delta(uint64_t a, uint64_t b) {
  return a >= b ? a - b : 0;
}

/// Smallest armed watermark; 0 means "not armed".
uint64_t MinArmed(uint64_t a, uint64_t b) {
  if (a == 0) return b;
  if (b == 0) return a;
  return std::min(a, b);
}

/// base + limit, never 0 (0 would read as "not armed").
uint64_t Watermark(uint64_t base, uint64_t limit) {
  return std::max<uint64_t>(base + limit, 1);
}

bool Reached(uint64_t value, uint64_t base, const std::optional<uint64_t>& l) {
  return l && Delta(value, base) >= *l;
}

bool ZeroQuota(const model::VolumeLimit& q) {
  return (q.total && *q.total == 0) || (q.uplink && *q.uplink == 0) ||
         (q.downlink && *q.downlink == 0);
}

}  // namespace

//------------------------------------------------------------------------------
UsageReportingService::UsageReportingService(
    dp::IUsageDatapath& datapath, IUsageReportSink& sink, const IClock& clock)
    : datapath_(datapath), sink_(sink), clock_(clock) {}

//------------------------------------------------------------------------------
UsageReportingService::~UsageReportingService() {
  Stop();
}

//------------------------------------------------------------------------------
void UsageReportingService::Start(std::chrono::milliseconds period) {
  std::lock_guard<std::mutex> lock(timer_mutex_);
  if (timer_.joinable()) return;
  stop_  = false;
  timer_ = std::thread([this, period] { TimerLoop(period); });
}

//------------------------------------------------------------------------------
void UsageReportingService::Stop() {
  {
    std::lock_guard<std::mutex> lock(timer_mutex_);
    stop_ = true;
  }
  timer_cv_.notify_all();
  if (timer_.joinable()) timer_.join();
}

//------------------------------------------------------------------------------
void UsageReportingService::TimerLoop(std::chrono::milliseconds period) {
  std::unique_lock<std::mutex> lock(timer_mutex_);
  while (!timer_cv_.wait_for(lock, period, [this] { return stop_; })) {
    lock.unlock();
    Tick();
    lock.lock();
  }
}

//------------------------------------------------------------------------------
size_t UsageReportingService::UrrCount() const {
  std::lock_guard<std::mutex> lock(mutex_);
  size_t n = 0;
  for (const auto& [seid, urrs] : sessions_) n += urrs.size();
  return n;
}

//------------------------------------------------------------------------------
dp::UsageCounters UsageReportingService::ReadCounters(
    uint64_t seid, uint32_t urr_id) const {
  dp::UsageCounters c{};
  if (!datapath_.ReadUsage(seid, urr_id, c)) c = {};
  return c;
}

//------------------------------------------------------------------------------
std::chrono::system_clock::time_point UsageReportingService::ToWallClock(
    uint64_t mono_ns) const {
  const SteadyTime t{duration_cast<SteadyTime::duration>(nanoseconds(mono_ns))};
  const auto age = clock_.SteadyNow() - t;
  return clock_.SystemNow() -
         duration_cast<std::chrono::system_clock::duration>(age);
}

//------------------------------------------------------------------------------
void UsageReportingService::RestartQuota(
    UrrState& st, const dp::UsageCounters& counters) {
  st.quota_base             = counters;
  st.time_quota_start       = clock_.SteadyNow();
  st.volume_quota_exhausted = ZeroQuota(st.urr.volume_quota);
  st.time_quota_exhausted =
      st.urr.time_quota && *st.urr.time_quota == seconds(0);
}

//------------------------------------------------------------------------------
void UsageReportingService::InitState(
    uint64_t seid, UrrState& st, const model::Urr& urr) {
  const auto counters  = ReadCounters(seid, urr.id);
  const SteadyTime now = clock_.SteadyNow();

  st.urr               = urr;
  st.window_start      = now;
  st.window_start_wall = clock_.SystemNow();
  st.window_base       = counters;
  st.next_seqn         = 0;
  st.next_periodic     = now + urr.measurement_period.value_or(seconds(0));
  RestartQuota(st, counters);
}

//------------------------------------------------------------------------------
void UsageReportingService::UpdateState(
    uint64_t seid, UrrState& st, const model::Urr& urr, bool new_quota) {
  const bool period_changed =
      urr.measurement_period != st.urr.measurement_period;
  st.urr = urr;
  if (period_changed)
    st.next_periodic =
        clock_.SteadyNow() + urr.measurement_period.value_or(seconds(0));
  if (new_quota) RestartQuota(st, ReadCounters(seid, urr.id));
}

//------------------------------------------------------------------------------
model::UsageReport UsageReportingService::CloseWindow(
    UrrState& st, const dp::UsageCounters& c,
    const pfcp::usage_report_trigger_t& trigger) {
  const SteadyTime now = clock_.SteadyNow();
  const auto wall      = clock_.SystemNow();
  const auto& base     = st.window_base;

  model::UsageReport r;
  r.urr_id     = st.urr.id;
  r.ur_seqn    = st.next_seqn++;
  r.trigger    = trigger;
  r.start_time = st.window_start_wall;
  r.end_time   = wall;

  const auto& m = st.urr.method;
  if (m.volum || (!m.durat && !m.event)) {
    model::VolumeMeasurement v;
    v.uplink_bytes     = Delta(c.ul_bytes, base.ul_bytes);
    v.downlink_bytes   = Delta(c.dl_bytes, base.dl_bytes);
    v.total_bytes      = v.uplink_bytes + v.downlink_bytes;
    v.uplink_packets   = Delta(c.ul_packets, base.ul_packets);
    v.downlink_packets = Delta(c.dl_packets, base.dl_packets);
    v.total_packets    = v.uplink_packets + v.downlink_packets;
    r.volume           = v;
  }
  if (m.durat) r.duration = duration_cast<seconds>(now - st.window_start);

  // Time of First / Last Packet of the window (§8.2.46-47). The datapath
  // only keeps the first packet ever, so it is reported for the first
  // window that saw traffic.
  if (c.total_packets() > base.total_packets()) {
    if (c.last_packet_ns) r.last_packet = ToWallClock(c.last_packet_ns);
    if (base.total_packets() == 0 && c.first_packet_ns)
      r.first_packet = ToWallClock(c.first_packet_ns);
  }

  st.window_base       = c;
  st.window_start      = now;
  st.window_start_wall = wall;
  return r;
}

//------------------------------------------------------------------------------
void UsageReportingService::Arm(uint64_t seid, const UrrState& st) {
  dp::UsageLimit l;
  l.block = st.volume_quota_exhausted || st.time_quota_exhausted;

  if (!l.block) {
    const auto& w = st.window_base;
    const auto& q = st.quota_base;
    const auto& u = st.urr;

    if (u.triggers.volth) {
      const auto& t = u.volume_threshold;
      if (t.uplink) l.ul_watermark = Watermark(w.ul_bytes, *t.uplink);
      if (t.downlink) l.dl_watermark = Watermark(w.dl_bytes, *t.downlink);
      if (t.total) l.total_watermark = Watermark(w.total_bytes(), *t.total);
    }
    const auto& vq = u.volume_quota;
    if (vq.uplink)
      l.ul_watermark =
          MinArmed(l.ul_watermark, Watermark(q.ul_bytes, *vq.uplink));
    if (vq.downlink)
      l.dl_watermark =
          MinArmed(l.dl_watermark, Watermark(q.dl_bytes, *vq.downlink));
    if (vq.total)
      l.total_watermark =
          MinArmed(l.total_watermark, Watermark(q.total_bytes(), *vq.total));
  }
  datapath_.SetUsageLimit(seid, st.urr.id, l);
}

//------------------------------------------------------------------------------
void UsageReportingService::SendAll(const std::vector<PendingReport>& reports) {
  for (const auto& p : reports) sink_.SendUsageReport(p.seid, p.report);
}

//------------------------------------------------------------------------------
UsageReportingService::Reports UsageReportingService::ApplyUrrs(
    uint64_t seid, const std::vector<model::Urr>& urrs,
    const std::vector<uint32_t>& quota_updated) {
  Reports removed;
  std::lock_guard<std::mutex> lock(mutex_);

  auto& states = sessions_[seid];
  std::set<uint32_t> wanted;
  for (const auto& urr : urrs) {
    wanted.insert(urr.id);
    auto it = states.find(urr.id);
    if (it == states.end()) {
      InitState(seid, states[urr.id], urr);
    } else {
      const bool new_quota =
          std::find(quota_updated.begin(), quota_updated.end(), urr.id) !=
          quota_updated.end();
      UpdateState(seid, it->second, urr, new_quota);
    }
    Arm(seid, states[urr.id]);
  }

  for (auto it = states.begin(); it != states.end();) {
    if (wanted.count(it->first)) {
      ++it;
      continue;
    }
    pfcp::usage_report_trigger_t t{};
    t.termr = 1;
    removed.push_back(
        CloseWindow(it->second, ReadCounters(seid, it->first), t));
    it = states.erase(it);
  }
  if (states.empty()) sessions_.erase(seid);
  return removed;
}

//------------------------------------------------------------------------------
UsageReportingService::Reports UsageReportingService::Query(
    uint64_t seid, const std::vector<uint32_t>& urr_ids) {
  Reports out;
  std::lock_guard<std::mutex> lock(mutex_);
  auto s = sessions_.find(seid);
  if (s == sessions_.end()) return out;

  pfcp::usage_report_trigger_t t{};
  t.immer = 1;
  for (auto& [urr_id, st] : s->second) {
    if (!urr_ids.empty() &&
        std::find(urr_ids.begin(), urr_ids.end(), urr_id) == urr_ids.end())
      continue;
    out.push_back(CloseWindow(st, ReadCounters(seid, urr_id), t));
    Arm(seid, st);
  }
  return out;
}

//------------------------------------------------------------------------------
UsageReportingService::Reports UsageReportingService::RemoveSession(
    uint64_t seid) {
  Reports out;
  std::lock_guard<std::mutex> lock(mutex_);
  auto s = sessions_.find(seid);
  if (s == sessions_.end()) return out;

  pfcp::usage_report_trigger_t t{};
  t.termr = 1;
  for (auto& [urr_id, st] : s->second)
    out.push_back(CloseWindow(st, ReadCounters(seid, urr_id), t));
  sessions_.erase(s);
  return out;
}

//------------------------------------------------------------------------------
void UsageReportingService::OnUsageLimitReached(
    uint64_t seid, uint32_t urr_id) {
  std::vector<PendingReport> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto s = sessions_.find(seid);
    if (s == sessions_.end()) return;
    auto it = s->second.find(urr_id);
    if (it == s->second.end()) return;
    UrrState& st = it->second;

    const auto c  = ReadCounters(seid, urr_id);
    const auto& u = st.urr;
    pfcp::usage_report_trigger_t t{};

    // Volume Threshold (§5.2.2.2.1): volume of the current window.
    if (u.triggers.volth) {
      const auto& w  = st.window_base;
      const auto& th = u.volume_threshold;
      if (Reached(c.ul_bytes, w.ul_bytes, th.uplink) ||
          Reached(c.dl_bytes, w.dl_bytes, th.downlink) ||
          Reached(c.total_bytes(), w.total_bytes(), th.total))
        t.volth = 1;
    }

    // Volume Quota: volume since the CP provided the quota. Traffic is
    // blocked even when VOLQU reporting is not requested.
    if (!st.volume_quota_exhausted) {
      const auto& q  = st.quota_base;
      const auto& vq = u.volume_quota;
      if (Reached(c.ul_bytes, q.ul_bytes, vq.uplink) ||
          Reached(c.dl_bytes, q.dl_bytes, vq.downlink) ||
          Reached(c.total_bytes(), q.total_bytes(), vq.total)) {
        st.volume_quota_exhausted = true;
        if (u.triggers.volqu) t.volqu = 1;
      }
    }

    if (HasAnyReportTrigger(t))
      pending.push_back({seid, CloseWindow(st, c, t)});
    // The datapath disarmed the watermark: always re-arm.
    Arm(seid, st);
  }
  SendAll(pending);
}

//------------------------------------------------------------------------------
void UsageReportingService::Tick() {
  std::vector<PendingReport> pending;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const SteadyTime now = clock_.SteadyNow();

    for (auto& [seid, states] : sessions_) {
      for (auto& [urr_id, st] : states) {
        const auto& u = st.urr;
        pfcp::usage_report_trigger_t t{};
        bool rearm = false;

        // Periodic reporting (§5.2.2.2.1, Measurement Period §8.2.42).
        if (u.triggers.perio && u.measurement_period &&
            *u.measurement_period > seconds(0) && now >= st.next_periodic) {
          t.perio = 1;
          while (st.next_periodic <= now)
            st.next_periodic += *u.measurement_period;
        }

        // Time Threshold (§8.2.14): time of the current window.
        if (u.triggers.timth && u.time_threshold &&
            now - st.window_start >= *u.time_threshold)
          t.timth = 1;

        // Time Quota (§8.2.51): time since the CP provided the quota.
        if (u.time_quota && !st.time_quota_exhausted &&
            now - st.time_quota_start >= *u.time_quota) {
          st.time_quota_exhausted = true;
          rearm                   = true;
          if (u.triggers.timqu) t.timqu = 1;
        }

        if (HasAnyReportTrigger(t)) {
          pending.push_back(
              {seid, CloseWindow(st, ReadCounters(seid, urr_id), t)});
          rearm = true;  // the window baseline moved
        }
        if (rearm) Arm(seid, st);
      }
    }
  }
  SendAll(pending);
}

}  // namespace upf::usage

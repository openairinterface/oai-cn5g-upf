/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file UsageReportingService.h
 * @brief TS 29.244 usage reporting, written once for every datapath flavour
 *        (docs/ARCHITECTURE.md §6 — "the datapath counts, control decides").
 *
 * The datapath (dp::IUsageDatapath) only keeps cumulative counters per
 * (SEID, URR ID), raises OnUsageLimitReached() when a watermark is reached
 * and drops a URR's traffic when told to block. This service owns
 * everything else:
 *
 *  - one measurement window per URR (baseline counters + start time), and
 *    the UR-SEQN (§8.2.71);
 *  - volume triggers (VOLTH / VOLQU) turned into watermarks:
 *    min(window baseline + threshold, quota baseline + quota);
 *  - time triggers on a control timer (PERIO, TIMTH, TIMQU), so they fire
 *    without traffic;
 *  - quota exhaustion: report and block until the CP provides a new quota;
 *  - reports for Query URR (IMMER), Remove URR and session deletion (TERMR),
 *    returned to the caller that builds the PFCP response;
 *  - reports raised by a trigger, handed to an IUsageReportSink (Session
 *    Report Request on N4).
 *
 * Every report closes the URR's window and opens the next one.
 *
 * Not yet handled (the IEs are in model::Urr): subsequent thresholds /
 * quotas with Monitoring Time, Quota Holding Time, START / STOPT,
 * Inactivity Detection Time, DROTH, FAR for quota action (traffic is
 * dropped), linked URRs. TIMTH / TIMQU measure wall-clock time since the
 * window / quota started, not time with traffic.
 *
 * Thread safety: all public methods may be called from any thread. The
 * sink is called without the internal lock held. The datapath is called
 * with it held, so ReadUsage() / SetUsageLimit() must not call back into
 * the service synchronously.
 */

#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "datapath/api/Usage.h"
#include "model/Urr.h"
#include "model/UsageReport.h"

namespace upf::usage {

/** @brief Receives reports raised by a trigger (not by a CP request). */
class IUsageReportSink {
 public:
  virtual ~IUsageReportSink() = default;
  /** @brief Send one report for the session with UP SEID @p seid. */
  virtual void SendUsageReport(
      uint64_t seid, const model::UsageReport& report) = 0;
};

/** @brief Clocks, injectable for tests. */
class IClock {
 public:
  virtual ~IClock() = default;
  /** @brief Monotonic clock; on Linux the CLOCK_MONOTONIC the datapath
   *         uses for UsageCounters::first/last_packet_ns. */
  virtual std::chrono::steady_clock::time_point SteadyNow() const = 0;
  virtual std::chrono::system_clock::time_point SystemNow() const = 0;
};

class SystemClock final : public IClock {
 public:
  std::chrono::steady_clock::time_point SteadyNow() const override {
    return std::chrono::steady_clock::now();
  }
  std::chrono::system_clock::time_point SystemNow() const override {
    return std::chrono::system_clock::now();
  }
};

class UsageReportingService final : public dp::IUsageEvents {
 public:
  using Reports = std::vector<model::UsageReport>;

  /**
   * @param datapath  counters / limits of the active flavour.
   * @param sink      where triggered reports go.
   * @param clock     time source; must outlive the service.
   */
  UsageReportingService(
      dp::IUsageDatapath& datapath, IUsageReportSink& sink,
      const IClock& clock);
  ~UsageReportingService() override;

  UsageReportingService(const UsageReportingService&)            = delete;
  UsageReportingService& operator=(const UsageReportingService&) = delete;

  /** @brief Run Tick() every @p period on an internal thread. */
  void Start(std::chrono::milliseconds period = std::chrono::seconds(1));
  void Stop();

  /**
   * @brief Session Establishment / Modification: the complete URR list.
   *
   * New URRs start measuring now. Changed URRs keep their window. URRs
   * missing from the list are removed.
   *
   * The N4 session store merges Update URR into the stored URR, so a new
   * quota with the same value as the old one cannot be seen in @p urrs:
   * the caller lists in @p quota_updated the URRs whose Create / Update
   * URR carried a Volume or Time Quota IE. Their quota count restarts
   * and the block is lifted.
   *
   * Call it while the datapath still has the removed URRs' counters.
   *
   * @return one report (trigger TERMR) per removed URR, for the Session
   *         Modification Response.
   */
  Reports ApplyUrrs(
      uint64_t seid, const std::vector<model::Urr>& urrs,
      const std::vector<uint32_t>& quota_updated = {});

  /**
   * @brief Query URR (§7.5.4.10) or Query All URRs (PFCPSMReq-Flags QAURR).
   *
   * @param urr_ids URRs to report; empty = all URRs of the session.
   * @return one report (trigger IMMER) per known URR.
   */
  Reports Query(uint64_t seid, const std::vector<uint32_t>& urr_ids);

  /**
   * @brief Session Deletion: final report of every URR, then forget them.
   * @return one report (trigger TERMR) per URR, for the Deletion Response.
   */
  Reports RemoveSession(uint64_t seid);

  /** @brief dp::IUsageEvents — a watermark was reached. */
  void OnUsageLimitReached(uint64_t seid, uint32_t urr_id) override;

  /** @brief Evaluate the time-based triggers now. */
  void Tick();

  /** @brief Number of URRs tracked (for logs and tests). */
  size_t UrrCount() const;

 private:
  using SteadyTime = std::chrono::steady_clock::time_point;

  struct UrrState {
    model::Urr urr;

    // Current measurement window.
    SteadyTime window_start{};
    std::chrono::system_clock::time_point window_start_wall{};
    dp::UsageCounters window_base{};
    uint32_t next_seqn = 0;

    // Volume / time quota, counted from when the CP provided it.
    dp::UsageCounters quota_base{};
    SteadyTime time_quota_start{};
    bool volume_quota_exhausted = false;
    bool time_quota_exhausted   = false;

    SteadyTime next_periodic{};
  };

  struct PendingReport {
    uint64_t seid;
    model::UsageReport report;
  };

  dp::UsageCounters ReadCounters(uint64_t seid, uint32_t urr_id) const;
  void InitState(uint64_t seid, UrrState& st, const model::Urr& urr);
  void UpdateState(
      uint64_t seid, UrrState& st, const model::Urr& urr, bool new_quota);
  void RestartQuota(UrrState& st, const dp::UsageCounters& counters);
  /** Close the window at @p counters with @p trigger; open the next one. */
  model::UsageReport CloseWindow(
      UrrState& st, const dp::UsageCounters& counters,
      const pfcp::usage_report_trigger_t& trigger);
  std::chrono::system_clock::time_point ToWallClock(uint64_t mono_ns) const;
  void Arm(uint64_t seid, const UrrState& st);
  void SendAll(const std::vector<PendingReport>& reports);
  void TimerLoop(std::chrono::milliseconds period);

  dp::IUsageDatapath& datapath_;
  IUsageReportSink& sink_;
  const IClock& clock_;

  mutable std::mutex mutex_;
  std::map<uint64_t, std::map<uint32_t, UrrState>> sessions_;

  std::thread timer_;
  std::mutex timer_mutex_;
  std::condition_variable timer_cv_;
  bool stop_ = false;
};

}  // namespace upf::usage

/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file EbpfUsageDatapath.h
 * @brief eBPF implementation of the usage-reporting datapath contract
 *        (datapath/api/Usage.h).
 *
 * - ReadUsage()     : urr_volume_counters_map[{seid, urr_id}]
 * - SetUsageLimit() : urr_limit_map[{seid, urr_id}]
 * - events          : urr_event_ringbuf_map, read by a thread with
 *                     ring_buffer__poll() and forwarded to
 *                     IUsageEvents::OnUsageLimitReached().
 *
 * The maps' entries are created and removed by URRProgram::Setup() /
 * RemoveSession() with the session pipeline.
 */

#pragma once

#include <atomic>
#include <memory>
#include <thread>

#include "datapath/api/Usage.h"

class URRProgram;
struct ring_buffer;

namespace upf::dp::ebpf {

class EbpfUsageDatapath final : public IUsageDatapath {
 public:
  explicit EbpfUsageDatapath(std::shared_ptr<URRProgram> urr_program);
  ~EbpfUsageDatapath() override;

  EbpfUsageDatapath(const EbpfUsageDatapath&)            = delete;
  EbpfUsageDatapath& operator=(const EbpfUsageDatapath&) = delete;

  /** @brief Start (non-null) or stop (null) delivering ring buffer events. */
  void SetUsageEvents(IUsageEvents* events) override;

  bool ReadUsage(
      uint64_t seid, uint32_t urr_id, UsageCounters& out) const override;

  void SetUsageLimit(
      uint64_t seid, uint32_t urr_id, const UsageLimit& limit) override;

 private:
  static int OnEvent(void* ctx, void* data, size_t size);
  void PollLoop();
  void StopPolling();

  std::shared_ptr<URRProgram> urr_program_;
  IUsageEvents* events_   = nullptr;
  struct ring_buffer* rb_ = nullptr;
  std::atomic<bool> stop_{false};
  std::thread poller_;
};

}  // namespace upf::dp::ebpf

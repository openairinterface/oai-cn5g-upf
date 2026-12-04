/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "EbpfUsageDatapath.h"

#include <bpf/libbpf.h>
#include <cinttypes>

#include <urr_types.h>
#include <wrappers/BPFMap.hpp>
#include "logger.hpp"
#include "urr_apply_user.h"

namespace upf::dp::ebpf {
namespace {

struct urr_key MakeKey(uint64_t seid, uint32_t urr_id) {
  struct urr_key k{};
  k.seid   = seid;
  k.urr_id = urr_id;
  return k;
}

constexpr int kPollTimeoutMs = 100;

}  // namespace

//------------------------------------------------------------------------------
EbpfUsageDatapath::EbpfUsageDatapath(std::shared_ptr<URRProgram> urr_program)
    : urr_program_(std::move(urr_program)) {}

//------------------------------------------------------------------------------
EbpfUsageDatapath::~EbpfUsageDatapath() {
  StopPolling();
}

//------------------------------------------------------------------------------
void EbpfUsageDatapath::SetUsageEvents(IUsageEvents* events) {
  StopPolling();
  events_ = events;
  if (!events_ || !urr_program_) return;

  struct bpf_map* map = urr_program_->GetUrrEventRingbuf();
  if (!map) {
    Logger::upf_app().error("URR: urr_event_ringbuf_map not available");
    return;
  }
  rb_ = ring_buffer__new(
      bpf_map__fd(map), &EbpfUsageDatapath::OnEvent, this, nullptr);
  if (!rb_) {
    Logger::upf_app().error(
        "URR: ring_buffer__new failed (errno %d): no watermark events", errno);
    return;
  }
  stop_   = false;
  poller_ = std::thread([this] { PollLoop(); });
  Logger::upf_app().info("URR: watermark event consumer started");
}

//------------------------------------------------------------------------------
void EbpfUsageDatapath::StopPolling() {
  stop_ = true;
  if (poller_.joinable()) poller_.join();
  if (rb_) {
    ring_buffer__free(rb_);
    rb_ = nullptr;
  }
}

//------------------------------------------------------------------------------
void EbpfUsageDatapath::PollLoop() {
  while (!stop_) {
    int n = ring_buffer__poll(rb_, kPollTimeoutMs);
    if (n < 0 && n != -EINTR) {
      Logger::upf_app().error("URR: ring_buffer__poll failed: %d", n);
      break;
    }
  }
}

//------------------------------------------------------------------------------
int EbpfUsageDatapath::OnEvent(void* ctx, void* data, size_t size) {
  auto* self = static_cast<EbpfUsageDatapath*>(ctx);
  if (size < sizeof(struct urr_event) || !self->events_) return 0;
  const auto* evt = static_cast<const struct urr_event*>(data);
  self->events_->OnUsageLimitReached(evt->seid, evt->urr_id);
  return 0;
}

//------------------------------------------------------------------------------
bool EbpfUsageDatapath::ReadUsage(
    uint64_t seid, uint32_t urr_id, UsageCounters& out) const {
  auto map = urr_program_ ? urr_program_->GetUrrVolumeMap() : nullptr;
  if (!map) return false;

  struct urr_key key = MakeKey(seid, urr_id);
  struct urr_volume v{};
  if (map->Lookup(key, &v) != 0) return false;

  out.ul_bytes           = v.ul_bytes;
  out.dl_bytes           = v.dl_bytes;
  out.ul_packets         = v.ul_packets;
  out.dl_packets         = v.dl_packets;
  out.dropped_dl_bytes   = v.dropped_dl_bytes;
  out.dropped_dl_packets = v.dropped_dl_packets;
  out.first_packet_ns    = v.first_packet_ns;
  out.last_packet_ns     = v.last_packet_ns;
  return true;
}

//------------------------------------------------------------------------------
void EbpfUsageDatapath::SetUsageLimit(
    uint64_t seid, uint32_t urr_id, const UsageLimit& limit) {
  auto map = urr_program_ ? urr_program_->GetUrrLimitMap() : nullptr;
  if (!map) return;

  struct urr_key key = MakeKey(seid, urr_id);
  struct urr_limit l{};
  l.ul_watermark    = limit.ul_watermark;
  l.dl_watermark    = limit.dl_watermark;
  l.total_watermark = limit.total_watermark;
  l.armed =
      (limit.ul_watermark || limit.dl_watermark || limit.total_watermark) ? 1 :
                                                                            0;
  l.block = limit.block ? 1 : 0;

  try {  // BPFMap::Update() throws on failure.
    map->Update(key, l, BPF_ANY);
  } catch (const std::exception& e) {
    Logger::upf_app().error(
        "URR: cannot set limit SEID=%" PRIx64 " URR_ID=%u: %s", seid, urr_id,
        e.what());
  }
}

}  // namespace upf::dp::ebpf

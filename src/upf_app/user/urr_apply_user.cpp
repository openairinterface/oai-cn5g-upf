/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "urr_apply_user.h"
#include <bpf/libbpf.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <ctime>
#include <stdexcept>
#include <wrappers/BPFMap.hpp>
#include <wrappers/BPFMaps.h>
#include "logger.hpp"
#include "upf_xdp_limits.h"
#include "utils/bpf_utils.hpp"

using namespace oai::utils::bpf;

//------------------------------------------------------------------------------
void URRProgram::ConfigureMaps(struct xdp_urr_apply_kern_c* skel) {
  if (!skel) {
    Logger::upf_app().error("Null skeleton in URRProgram::ConfigureMaps");
    return;
  }

  bool ok = true;

  /* urr_maps.h -- runtime-sized maps */
  /* One entry per {SEID, URR ID}. A PDR links at most one URR, so a session
   * uses at most as many URRs as it has PDRs. */
  const uint32_t max_urrs =
      upf::GetMaxPduSessions() * upf::GetMaxPdrsPerSession();
  ok &= ConfigureMapMaxEntries(
      skel->maps.urr_volume_counters_map, "urr_volume_counters_map", max_urrs);

  ok &= ConfigureMapMaxEntries(
      skel->maps.urr_config_map, "urr_config_map", max_urrs);

  /* urr_report_ringbuf_map: fixed size (256 KB) -- no runtime configuration. */

  if (!ok) {
    Logger::upf_app().error(
        "One or more map configurations failed for URRProgram.");
    throw std::runtime_error("URRProgram map configuration failed");
  }

  /* rodata: MAX_PDU_SESSIONS */
  if (skel->rodata) skel->rodata->MAX_PDU_SESSIONS = upf::GetMaxPduSessions();
}

//------------------------------------------------------------------------------
URRProgram::URRProgram() : BPFProgram() {
  Logger::upf_app().debug("Initializing URR XDP Program ...");

  auto open_fn = [this]() -> xdp_urr_apply_kern_c* {
    struct xdp_urr_apply_kern_c* s = xdp_urr_apply_kern_c__open();
    if (!s) {
      Logger::upf_app().error("Failed to open xdp_urr_apply skeleton");
      return nullptr;
    }
    // Configure maps and rodata before skeleton is loaded
    this->ConfigureMaps(s);
    // Store skeleton pointer -- available from this point onwards
    skeleton_ = s;
    return s;
  };

  lifecycle_ = std::make_shared<UrrProgramLifeCycle>(
      open_fn,
      /* load    */ xdp_urr_apply_kern_c__load,
      /* attach  */ xdp_urr_apply_kern_c__attach,
      /* destroy */ xdp_urr_apply_kern_c__destroy, "URRProgram");
}

//------------------------------------------------------------------------------
void URRProgram::Setup() {
  /*
   * lifecycle_->open() is idempotent: if UPF_XDPProgram already called it
   * (to get the bpf_object for ShareMaps before loading), this returns the
   * cached skeleton with no side effects.
   */
  skeleton_ = lifecycle_->open();
  InitializeMaps();
  lifecycle_->load();
}

//------------------------------------------------------------------------------
void URRProgram::TearDown() {
  lifecycle_->tearDown();
}

//------------------------------------------------------------------------------
void URRProgram::InitializeMaps() {
  maps_    = std::make_shared<BPFMaps>(lifecycle_->getBPFSkeleton()->skeleton);
  auto get = [&](const char* name) {
    return std::make_shared<BPFMap>(maps_->GetMap(name));
  };
  /* urr_maps.h */
  urr_volume_counters_map_ = get("urr_volume_counters_map");
  urr_config_map_          = get("urr_config_map");
  urr_report_ringbuf_map_  = get("urr_report_ringbuf_map");
}

//------------------------------------------------------------------------------
struct bpf_object* URRProgram::GetBpfObject() const {
  return skeleton_ ? skeleton_->obj : nullptr;
}

//------------------------------------------------------------------------------
struct bpf_object_skeleton* URRProgram::GetSkeleton() const {
  return skeleton_ ? skeleton_->skeleton : nullptr;
}

//------------------------------------------------------------------------------
struct bpf_program* URRProgram::GetXdpProgram() const {
  return skeleton_ ? skeleton_->progs.urr_apply : nullptr;
}

//------------------------------------------------------------------------------
std::shared_ptr<BPFMaps> URRProgram::GetMaps() const {
  return maps_;
}

//------------------------------------------------------------------------------
std::shared_ptr<BPFMap> URRProgram::GetUrrConfigMap() const {
  return urr_config_map_;
}

//------------------------------------------------------------------------------
std::shared_ptr<BPFMap> URRProgram::GetUrrVolumeMap() const {
  return urr_volume_counters_map_;
}

//------------------------------------------------------------------------------
std::shared_ptr<BPFMap> URRProgram::GetUrrReportRingbuf() const {
  return urr_report_ringbuf_map_;
}

//------------------------------------------------------------------------------
/*
 * TODO(fmessaoudi): See TODO in n3_entry_user.cpp -- GetMapCount() ownership.
 */
size_t URRProgram::GetMapCount() const {
  return maps_ ? maps_->GetMapCount() : 0;
}

//------------------------------------------------------------------------------
struct urr_config URRProgram::ToUrrConfig(const pfcp::pfcp_urr& urr) {
  constexpr uint64_t kNsPerSec = 1000000000ULL;
  struct urr_config cfg{};
  cfg.urr_id = urr.urr_id.second.urr_id;

  if (urr.reporting_triggers.first) {
    const auto& t = urr.reporting_triggers.second;
    if (t.volth) cfg.reporting_triggers |= URR_TRIGGER_VOLTH;
    if (t.volqu) cfg.reporting_triggers |= URR_TRIGGER_VOLQU;
    if (t.timth) cfg.reporting_triggers |= URR_TRIGGER_TIMTH;
    if (t.timqu) cfg.reporting_triggers |= URR_TRIGGER_TIMQU;
    if (t.perio) cfg.reporting_triggers |= URR_TRIGGER_PERIO;
    if (t.start) cfg.reporting_triggers |= URR_TRIGGER_START;
    if (t.stop) cfg.reporting_triggers |= URR_TRIGGER_STOPT;
    if (t.droth) cfg.reporting_triggers |= URR_TRIGGER_DROTH;
  }
  // Volume Threshold / Quota (§8.2.13, §8.2.50): a value only counts when
  // its TOVOL / ULVOL / DLVOL flag is set.
  if (urr.volume_threshold.first) {
    const auto& v = urr.volume_threshold.second;
    if (v.tovol) cfg.volume_threshold_total = v.total_volume;
    if (v.ulvol) cfg.volume_threshold_ul = v.uplink_volume;
    if (v.dlvol) cfg.volume_threshold_dl = v.downlink_volume;
  }
  if (urr.volume_quota.first) {
    const auto& v = urr.volume_quota.second;
    if (v.tovol) cfg.volume_quota_total = v.total_volume;
    if (v.ulvol) cfg.volume_quota_ul = v.uplink_volume;
    if (v.dlvol) cfg.volume_quota_dl = v.downlink_volume;
  }
  if (urr.time_threshold.first)
    cfg.time_threshold_ns =
        urr.time_threshold.second.time_threshold * kNsPerSec;
  if (urr.time_quota.first)
    cfg.time_quota_ns = urr.time_quota.second.time_quota * kNsPerSec;
  if (urr.measurement_period.first)
    cfg.measurement_period_ns =
        urr.measurement_period.second.measurement_period * kNsPerSec;
  if (urr.dropped_dl_traffic_threshold.first) {
    const auto& d = urr.dropped_dl_traffic_threshold.second;
    if (d.dlby)
      cfg.dropped_dl_threshold_bytes = d.number_of_bytes_of_downlink_data;
    if (d.dlpa)
      cfg.dropped_dl_threshold_pkts = static_cast<uint32_t>(
          std::min<uint64_t>(d.downlink_packets, UINT32_MAX));
  }
  return cfg;
}

//------------------------------------------------------------------------------
struct urr_key URRProgram::MakeKey(uint64_t seid, uint32_t urr_id) {
  struct urr_key k{};
  k.seid   = seid;
  k.urr_id = urr_id;
  return k;
}

//------------------------------------------------------------------------------
void URRProgram::InstallUrr(uint64_t seid, const pfcp::pfcp_urr& urr) {
  if (!urr_config_map_ || !urr_volume_counters_map_) return;

  struct urr_config cfg = ToUrrConfig(urr);
  struct urr_key key    = MakeKey(seid, cfg.urr_id);

  // Keep the measurement running across Session Modifications; a new URR
  // starts measuring now (bpf_ktime_get_ns() uses CLOCK_MONOTONIC).
  struct urr_config old{};
  if (urr_config_map_->Lookup(key, &old) == 0) {
    cfg.measurement_start_ns = old.measurement_start_ns;
    cfg.last_report_ns       = old.last_report_ns;
  } else {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    cfg.measurement_start_ns =
        static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
    cfg.last_report_ns = cfg.measurement_start_ns;
  }

  // BPFMap::Update() throws on failure.
  try {
    urr_config_map_->Update(key, cfg, BPF_ANY);
    // Zeroed counters for a new URR; an existing entry keeps its counts.
    struct urr_volume vol{};
    if (urr_volume_counters_map_->Lookup(key, &vol) != 0)
      urr_volume_counters_map_->Update(key, vol, BPF_NOEXIST);
  } catch (const std::exception& e) {
    Logger::upf_app().error(
        "URRProgram: cannot install SEID=%" PRIu64 " URR_ID=%u: %s", seid,
        cfg.urr_id, e.what());
    return;
  }

  Logger::upf_app().debug(
      "URRProgram: URR installed SEID=%" PRIu64 " URR_ID=%u triggers=0x%02x",
      seid, cfg.urr_id, static_cast<unsigned>(cfg.reporting_triggers));
}

//------------------------------------------------------------------------------
void URRProgram::RemoveUrr(uint64_t seid, uint32_t urr_id) {
  struct urr_key key = MakeKey(seid, urr_id);
  try {  // BPFMap::Remove() throws on errors other than ENOENT.
    if (urr_config_map_) urr_config_map_->Remove(key);
    if (urr_volume_counters_map_) urr_volume_counters_map_->Remove(key);
  } catch (const std::exception& e) {
    Logger::upf_app().error(
        "URRProgram: cannot remove SEID=%" PRIu64 " URR_ID=%u: %s", seid,
        urr_id, e.what());
  }
  Logger::upf_app().debug(
      "URRProgram: URR removed SEID=%" PRIu64 " URR_ID=%u", seid, urr_id);
}

//------------------------------------------------------------------------------
void URRProgram::Setup(
    uint64_t seid, const std::vector<std::shared_ptr<pfcp::pfcp_urr>>& urrs) {
  std::lock_guard<std::mutex> lock(mutex_);

  std::set<uint32_t> wanted;
  for (const auto& urr : urrs) {
    if (!urr || !urr->urr_id.first) continue;
    InstallUrr(seid, *urr);
    wanted.insert(urr->urr_id.second.urr_id);
  }

  auto it = installed_urrs_.find(seid);
  if (it != installed_urrs_.end()) {
    for (uint32_t urr_id : it->second)
      if (!wanted.count(urr_id)) RemoveUrr(seid, urr_id);
  }

  if (wanted.empty())
    installed_urrs_.erase(seid);
  else
    installed_urrs_[seid] = std::move(wanted);
}

//------------------------------------------------------------------------------
void URRProgram::RemoveSession(uint64_t seid) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = installed_urrs_.find(seid);
  if (it == installed_urrs_.end()) return;
  for (uint32_t urr_id : it->second) RemoveUrr(seid, urr_id);
  installed_urrs_.erase(it);
}

//------------------------------------------------------------------------------
bool URRProgram::ReadVolumeCounters(
    uint64_t seid, uint32_t urr_id, struct urr_volume& out) const {
  struct urr_key key = MakeKey(seid, urr_id);
  if (!urr_volume_counters_map_) return false;
  return urr_volume_counters_map_->Lookup(key, &out) == 0;
}

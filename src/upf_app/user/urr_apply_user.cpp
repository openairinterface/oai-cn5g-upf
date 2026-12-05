/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "urr_apply_user.h"
#include <bpf/libbpf.h>
#include <cerrno>
#include <cstdint>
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
      skel->maps.urr_limit_map, "urr_limit_map", max_urrs);

  /* urr_event_ringbuf_map: fixed size (256 KB) -- no runtime configuration. */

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
  urr_limit_map_           = get("urr_limit_map");
  urr_event_ringbuf_map_ =
      skeleton_ ? skeleton_->maps.urr_event_ringbuf_map : nullptr;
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
std::shared_ptr<BPFMap> URRProgram::GetUrrVolumeMap() const {
  return urr_volume_counters_map_;
}

//------------------------------------------------------------------------------
std::shared_ptr<BPFMap> URRProgram::GetUrrLimitMap() const {
  return urr_limit_map_;
}

//------------------------------------------------------------------------------
struct bpf_map* URRProgram::GetUrrEventRingbuf() const {
  return urr_event_ringbuf_map_;
}

//------------------------------------------------------------------------------
/*
 * TODO(fmessaoudi): See TODO in n3_entry_user.cpp -- GetMapCount() ownership.
 */
size_t URRProgram::GetMapCount() const {
  return maps_ ? maps_->GetMapCount() : 0;
}

//------------------------------------------------------------------------------
struct urr_key URRProgram::MakeKey(uint64_t seid, uint32_t urr_id) {
  struct urr_key k{};
  k.seid   = seid;
  k.urr_id = urr_id;
  return k;
}

//------------------------------------------------------------------------------
void URRProgram::InstallUrr(uint64_t seid, uint32_t urr_id) {
  if (!urr_volume_counters_map_ || !urr_limit_map_) return;
  struct urr_key key = MakeKey(seid, urr_id);

  // BPFMap::Update() throws on failure. Existing entries are kept: the
  // counters are cumulative and the limit belongs to user space.
  try {
    struct urr_volume vol{};
    if (urr_volume_counters_map_->Lookup(key, &vol) != 0)
      urr_volume_counters_map_->Update(key, vol, BPF_NOEXIST);
    struct urr_limit lim{};
    if (urr_limit_map_->Lookup(key, &lim) != 0)
      urr_limit_map_->Update(key, lim, BPF_NOEXIST);
  } catch (const std::exception& e) {
    Logger::upf_app().error(
        "URRProgram: cannot install SEID=%" PRIu64 " URR_ID=%u: %s", seid,
        urr_id, e.what());
    return;
  }
  Logger::upf_app().debug(
      "URRProgram: URR installed SEID=%" PRIu64 " URR_ID=%u", seid, urr_id);
}

//------------------------------------------------------------------------------
void URRProgram::RemoveUrr(uint64_t seid, uint32_t urr_id) {
  struct urr_key key = MakeKey(seid, urr_id);
  try {  // BPFMap::Remove() throws on errors other than ENOENT.
    if (urr_limit_map_) urr_limit_map_->Remove(key);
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
    InstallUrr(seid, urr->urr_id.second.urr_id);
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

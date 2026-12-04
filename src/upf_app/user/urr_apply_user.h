/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef URR_APPLY_USER_H_
#define URR_APPLY_USER_H_

#include <ProgramLifeCycle.hpp>
#include <linux/bpf.h>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <vector>
#include <xdp_urr_apply_skel.h>
#include <wrappers/BPFMap.hpp>
#include <wrappers/BPFMaps.h>
#include "BPFProgram.h"
#include "upf_network_config.h"
#include <urr_types.h> /* struct urr_key/urr_volume/urr_config */
#include <pfcp_session.hpp>

class BPFMaps;
class BPFMap;

using UrrProgramLifeCycle = ProgramLifeCycle<xdp_urr_apply_kern_c>;

/**
 * @class URRProgram
 * @brief Manages the xdp_urr_apply XDP program lifecycle.
 *
 * Follows the same constructor/Setup/TearDown/InitializeMaps pattern as
 * SessionLookupIPProgram. Instantiated by UPF_XDPProgram only when
 * flags.enable_urr is set.
 *
 * Lifecycle (orchestrated by UPF_XDPProgram):
 *   1. Constructor  -- creates lifecycle_, does NOT open skeleton.
 *   2. UPF_XDPProgram calls GetLifeCycle()->open() before ShareMaps().
 *   3. UPF_XDPProgram::ShareMaps(primary, this) -- reuse_fd for shared maps.
 *   4. Setup()      -- InitializeMaps() + load() (no attach, no link).
 *   5. TearDown()   -- lifecycle_->tearDown().
 */
class URRProgram : public BPFProgram {
 public:
  /** @brief Constructor -- creates lifecycle_, does NOT open skeleton. */
  URRProgram();

  /** @brief Destructor. */
  virtual ~URRProgram() = default;

  /**
   * @brief Initialize maps and load the XDP program into the kernel.
   *
   * Order: lifecycle_->open() (idempotent) -> InitializeMaps() -> load().
   * Must be called AFTER UPF_XDPProgram::ShareMaps().
   * No attach() or link() -- stage program, reached via tail call only.
   */
  void Setup();

  /**
   * @brief Unload the XDP program.
   *
   * Delegates to lifecycle_->tearDown().
   * @note Distinct from RemoveSession(seid), which removes map entries.
   */
  void TearDown();

  /**
   * @brief Returns the lifecycle for external orchestration.
   *
   * UPF_XDPProgram uses this to call open() before ShareMaps().
   */
  std::shared_ptr<UrrProgramLifeCycle> GetLifeCycle() const {
    return lifecycle_;
  }

  /** @brief Returns the underlying bpf_object for map sharing. */
  struct bpf_object* GetBpfObject() const;

  /** @brief Returns the raw bpf_object_skeleton pointer. */
  struct bpf_object_skeleton* GetSkeleton() const;

  /**
   * @brief Returns the xdp_program* for insertion into tail_call_progs_map.
   *
   * Called by UPF_XDPProgram::InsertProgramSlot(PROG_URR_APPLY, ...).
   */
  struct bpf_program* GetXdpProgram() const;

  /** @brief Returns the container of all maps in this skeleton. */
  std::shared_ptr<BPFMaps> GetMaps() const;

  /** @name Direct map accessors (urr_maps.h) */
  ///@{
  std::shared_ptr<BPFMap> GetUrrConfigMap() const;
  std::shared_ptr<BPFMap> GetUrrVolumeMap() const;
  std::shared_ptr<BPFMap> GetUrrReportRingbuf() const;
  ///@}

  /** @brief Returns the number of maps in this skeleton. */
  size_t GetMapCount() const;

  // ==========================================================================
  // Session lifecycle (called by SessionProgramManager)
  // ==========================================================================

  /**
   * @brief Make the URR maps match the session's URRs.
   *
   * Called on Session Establishment and on every Session Modification
   * with the full URR list (an empty list removes them all):
   *  - a new URR gets a config entry and zeroed volume counters, and its
   *    measurement starts now;
   *  - an existing URR gets its new thresholds / quotas, and keeps its
   *    counters and measurement start;
   *  - a URR no longer in the list is removed from both maps.
   *
   * @param seid  PFCP session identifier (UP SEID).
   * @param urrs  All URRs of the session.
   */
  void Setup(
      uint64_t seid, const std::vector<std::shared_ptr<pfcp::pfcp_urr>>& urrs);

  /**
   * @brief Remove every URR of a session from the maps (session deletion).
   *
   * Does NOT send usage reports: the caller collects the final usage first.
   */
  void RemoveSession(uint64_t seid);

  /**
   * @brief Read the cumulative volume counters of a URR.
   * @return true if the entry exists.
   */
  bool ReadVolumeCounters(
      uint64_t seid, uint32_t urr_id, struct urr_volume& volume) const;

  /**
   * @brief Translate a PFCP URR into the urr_config map value.
   *
   * Times are converted from seconds to nanoseconds. measurement_start_ns
   * and last_report_ns are left at 0: Setup() owns them.
   */
  static struct urr_config ToUrrConfig(const pfcp::pfcp_urr& urr);

 private:
  /**
   * @brief Configure max_entries for all runtime-sized maps.
   *
   * Uses ConfigureMapMaxEntries(skel->maps.field, "name", size).
   * Called inside the open_fn lambda before the skeleton is returned.
   *
   * @param skel Opened (not yet loaded) skeleton.
   */
  void ConfigureMaps(struct xdp_urr_apply_kern_c* skel);

  /**
   * @brief Wrap skeleton map FDs in BPFMap objects after open.
   */
  void InitializeMaps();

  /** @brief Build a urr_key from SEID and URR ID (pad zeroed). */
  static struct urr_key MakeKey(uint64_t seid, uint32_t urr_id);

  /** @brief Install or update one URR (see Setup()). */
  void InstallUrr(uint64_t seid, const pfcp::pfcp_urr& urr);

  /** @brief Remove one URR from both maps. */
  void RemoveUrr(uint64_t seid, uint32_t urr_id);

  //----------------------------------------------------------------------------
  // Skeleton and lifecycle
  //----------------------------------------------------------------------------
  xdp_urr_apply_kern_c* skeleton_ = nullptr;
  std::shared_ptr<UrrProgramLifeCycle> lifecycle_;

  //----------------------------------------------------------------------------
  // Maps (urr_maps.h)
  //----------------------------------------------------------------------------
  std::shared_ptr<BPFMaps> maps_;
  std::shared_ptr<BPFMap> urr_volume_counters_map_;
  std::shared_ptr<BPFMap> urr_config_map_;
  std::shared_ptr<BPFMap> urr_report_ringbuf_map_;

  /** URR IDs installed in the maps, per SEID. The maps are keyed by
   *  {SEID, URR ID}, so this is how a session's entries are found again. */
  std::map<uint64_t, std::set<uint32_t>> installed_urrs_;
  mutable std::mutex mutex_;
};

#endif /* URR_APPLY_USER_H_ */

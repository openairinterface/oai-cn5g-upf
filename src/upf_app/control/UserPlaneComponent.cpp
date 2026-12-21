/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "UserPlaneComponent.h"
#include "BarDdnConsumer.h"
#include "XskConsumer.h"
#include "SessionManager.h"
#include "SessionProgramManager.h"
#include "SignalHandler.h"
#include <upf_xdp_user.h>
#include "logger.hpp"
#include "Configuration.h"
#include "upf_pipeline_config.h"  // PduSessionType, PipelineFeatureFlags, ProgIndex

#include "version_utils.h"
#include "startup_banner.hpp"

//------------------------------------------------------------------------------
// Constructor & Destructor
//------------------------------------------------------------------------------

UserPlaneComponent::UserPlaneComponent() {
#ifdef DEBUG_LIBBPF
  libbpf_set_print(UserPlaneComponent::PrintLibbpfLog);
#endif
}

//------------------------------------------------------------------------------
// Network Configuration
//------------------------------------------------------------------------------

//------------------------------------------------------------------------------
UserPlaneComponent::~UserPlaneComponent() {
  TearDown();
}

//------------------------------------------------------------------------------
// Singleton Access
//------------------------------------------------------------------------------

UserPlaneComponent& UserPlaneComponent::GetInstance() {
  static UserPlaneComponent instance;
  return instance;
}

//------------------------------------------------------------------------------
// Feature Flag Construction
//------------------------------------------------------------------------------

PipelineFeatureFlags UserPlaneComponent::BuildFeatureFlags() const {
  // g_net_cfg is already populated by BuildNetworkConfig() at this point.
  // All reads go through upf::Is*() / upf::Get*() — no upf_cfg access here.
  PipelineFeatureFlags flags;

  // eBPF Acceleration enabled
  const bool bpf = upf::IsBpfDatapathEnabled();

  // QoS: gate status in XDP + rate shaping in TC
  flags.enable_qer = bpf && upf::IsQosEnabled();

  // Usage Reporting Rules (volume/time measurement)
  flags.enable_urr = bpf && upf::IsUrrEnabled();

  // Buffering Action Rules (DL data notification for idle UEs)
  flags.enable_bar = bpf && upf::IsBarEnabled();

  // Multi-Access Rules (ATSSS steering)
  flags.enable_mar = bpf && upf::IsMarEnabled();

  // Framed Routing support (RFC 2865 Framed-Route / TS 29.061).
  // Control-plane feature — no dedicated XDP program. In the BPF datapath it
  // drives the framed_routing_flag + m_framed_route_mapping fallback inside the
  // existing session-lookup program; in the simpleswitch datapath it installs
  // host routes + SNAT. Honored in BOTH datapaths, so it is NOT gated on `bpf`.
  flags.enable_framed_routing = bpf && upf::IsFramedRoutingEnabled();

  // PDU session type: select IP or ETH entry programs
  // Config value: "ip" (default) or "ethernet"
  flags.pdu_type = (upf::GetPduSessionType() == "ethernet") ?
                       PduSessionType::Ethernet :
                       PduSessionType::IP;

  return flags;
}

//------------------------------------------------------------------------------

//------------------------------------------------------------------------------
// Initialization and Teardown
//------------------------------------------------------------------------------

void UserPlaneComponent::SetMembers(
    const std::string& gtp_interface, const std::string& non_gtp_interface) {
  gtp_interface_     = gtp_interface;
  non_gtp_interface_ = non_gtp_interface;

  // Create UPF XDP program (3GPP TS 23.501 Section 6.2.3)
  upf_xdp_program_ =
      std::make_shared<UPF_XDPProgram>(gtp_interface, non_gtp_interface);

  if (!upf_xdp_program_) {
    Logger::upf_app().error("Failed to initialize BPF pipeline program");
    throw std::runtime_error("BPF pipeline initialization failed");
  }

  Logger::upf_app().info("UPF_XDPProgram initialized");
}

//------------------------------------------------------------------------------
void UserPlaneComponent::Setup(
    const std::string& gtp_interface, const std::string& non_gtp_interface) {
  Logger::upf_app().info("Setting up User Plane Component");

  // Step 1: Populate g_net_cfg from upf_cfg.
  //   This is the ONLY place upf_cfg fields are copied into g_net_cfg.
  //   All downstream code (programs, maps, SessionProgramManager) reads
  //   from upf::g_net_cfg via the inline getters in Configuration.h.
  Configuration::BuildNetworkConfig();

  // Step 2: Build feature flags (reads from g_net_cfg, not upf_cfg)
  PipelineFeatureFlags flags = BuildFeatureFlags();

  // // Log what we're about to configure
  // LogPipelineConfig(flags);

  // Initialize interfaces and XDP pipeline program
  SetMembers(gtp_interface, non_gtp_interface);

  // Enable signal handlers for graceful shutdown
  SignalHandler::GetInstance().Enable();

  // Setup the tail-call pipeline:
  //   - Opens skeleton
  //   - Configures maps
  //   - Loads all programs
  //   - Populates PROG_ARRAY based on feature flags
  //   - Links entry programs to N3/N6 interfaces
  upf_xdp_program_->Setup(flags);

  // Get SessionProgramManager singleton
  SessionProgramManager& session_program_manager =
      SessionProgramManager::GetInstance();

  // Set this component as observer for session events
  session_program_manager.SetSessionObserver(this);

  // Create non-owning shared_ptr to singleton (deleter does nothing)
  std::shared_ptr<SessionProgramManager> session_prgm_mngr(
      &session_program_manager, [](SessionProgramManager*) {}
      // Empty deleter - don't delete singleton!
  );

  // Create SessionManager with proper dependencies
  session_manager_ = std::make_shared<SessionManager>(session_prgm_mngr);

  if (!session_manager_) {
    Logger::upf_app().error("Failed to create SessionManager");
    throw std::runtime_error("SessionManager creation failed");
  }

  // Initialize global variable for pfcp_switch.cpp
  extern std::shared_ptr<SessionManager> session_manager;
  session_manager = session_manager_;

  Logger::upf_app().info("Session Manager initialized");

  // Count loaded features
  int feature_count = 3;  // Core: session_lookup + pdr_match + far
  if (flags.enable_qer) feature_count++;
  if (flags.enable_urr) feature_count++;
  if (flags.enable_bar) feature_count++;
  if (flags.enable_mar) feature_count++;
  if (flags.enable_framed_routing) feature_count++;
  if (flags.pdu_type == PduSessionType::Ethernet) feature_count++;  // broadcast

  const char* pdu_str =
      (flags.pdu_type == PduSessionType::Ethernet) ? "Ethernet" : "IP";

  // Logger::upf_app().info(
  //     "UPF Data Plane setup complete (PDU: %s, QoS: %s, "
  //     "URR: %s, BAR: %s, MAR: %s, pipeline programs: %d)",
  //     pdu_str, flags.enable_qer ? "on" : "off", flags.enable_urr ? "on" :
  //     "off", flags.enable_bar ? "on" : "off", flags.enable_mar ? "on" :
  //     "off", feature_count);

  Logger::upf_app().info("");
  Logger::upf_app().info(" Data Plane setup complete");
  Logger::upf_app().info("  ├─ PDU Session Type  :  %s", pdu_str);
  Logger::upf_app().info(
      "  ├─ QoS Enforcement   :  %s", flags.enable_qer ? "✓ on" : "✗ off");
  Logger::upf_app().info(
      "  ├─ URR Reporting     :  %s", flags.enable_urr ? "✓ on" : "✗ off");
  Logger::upf_app().info(
      "  ├─ BAR Buffering     :  %s", flags.enable_bar ? "✓ on" : "✗ off");
  Logger::upf_app().info(
      "  ├─ MAR Steering      :  %s", flags.enable_mar ? "✓ on" : "✗ off");
  Logger::upf_app().info(
      "  ├─ Framed Routing    :  %s",
      flags.enable_framed_routing ? "✓ on" : "✗ off");
  Logger::upf_app().info("  └─ Pipeline slots    :  %d", feature_count);
  Logger::upf_app().info("");

  // Display startup banners
  DisplayConfigSummary();
  DisplayNetworkInterfaces();
  DisplayDataPlaneStatus();
  DisplayPipelineConfig(flags);
  DisplayDataPathArchitecture(flags);

  std::string n3_mode = upf_xdp_program_->GetXdpModeString(upf::GetN3Iface());
  std::string n6_mode = upf_xdp_program_->GetXdpModeString(upf::GetN6Iface());
  size_t total_maps   = upf_xdp_program_->GetTotalMapCount();
  DisplayXdpConfiguration(n3_mode, n6_mode, total_maps);

  DisplayReadyMessage();
}

//------------------------------------------------------------------------------
void UserPlaneComponent::StartDdnConsumer() {
  if (!upf_xdp_program_) {
    Logger::upf_app().warn(
        "DDN ring-buffer consumer not started: no XDP pipeline");
    return;
  }

  auto bar_program = upf_xdp_program_->GetBarProgram();
  if (!bar_program) {
    // enable_bar == false: the BAR program was never instantiated, so there
    // is no ring to poll. Not an error.
    Logger::upf_app().info(
        "BAR disabled -- DDN ring-buffer consumer not started");
    return;
  }

  if (!ddn_consumer_) {
    ddn_consumer_ = std::make_unique<oai::upf::app::BarDdnConsumer>();
  }

  // bar_ddn_ringbuf_map is reachable only through the BAR program:
  // UPF_XDPProgram::GetMapByName() knows bar_config_map and bar_state_map but
  // returns nullptr for the ring.
  (void) ddn_consumer_->Start(bar_program->GetBarDdnRingbuf());
}

//------------------------------------------------------------------------------
void UserPlaneComponent::StopDdnConsumer() {
  if (ddn_consumer_) {
    ddn_consumer_->Stop();
  }
}

//------------------------------------------------------------------------------
void UserPlaneComponent::StartXskConsumer(
    uint32_t frame_size, uint32_t frames_per_queue,
    uint32_t umem_max_mib_total) {
  if (!upf_xdp_program_) {
    Logger::upf_app().warn(
        "DL buffer AF_XDP consumer not started: no XDP pipeline");
    return;
  }
  auto bar_program = upf_xdp_program_->GetBarProgram();
  if (!bar_program) {
    Logger::upf_app().info(
        "BAR disabled -- DL buffer AF_XDP consumer not started");
    return;
  }

  oai::upf::app::XskConsumer::Config cfg;
  cfg.ifname           = non_gtp_interface_;
  cfg.frame_size       = frame_size;
  cfg.frames_per_queue = frames_per_queue;
  cfg.umem_max_bytes   = (uint64_t) umem_max_mib_total << 20;
  cfg.max_queues       = BARProgram::kXskMapMaxEntries;
  // Generic (SKB-mode) XDP can deliver to AF_XDP only by copy.
  // ProgramLifeCycle::attach falls back to it when the driver has no native
  // XDP.
  cfg.skb_mode = !upf_xdp_program_->IsNativeXdp(non_gtp_interface_);

  if (!xsk_consumer_) {
    xsk_consumer_ = std::make_unique<oai::upf::app::XskConsumer>();
  }
  (void) xsk_consumer_->Start(cfg, bar_program->GetXskMap());
}

//------------------------------------------------------------------------------
void UserPlaneComponent::StopXskConsumer() {
  if (xsk_consumer_) {
    xsk_consumer_->Stop();
  }
}

//------------------------------------------------------------------------------
void UserPlaneComponent::TearDown() {
  Logger::upf_app().info("Tearing down User Plane Component");

  /*
   * The AF_XDP thread enqueues into pfcp_switch's DL buffer, and its sockets
   * sit in xskmap, which goes away with the pipeline below. SignalHandler
   * deletes pfcp_switch right after this returns. Stop() joins the thread, so
   * nothing runs past this point.
   */
  StopXskConsumer();

  /*
   * Also before anything is dismantled: the DDN poll thread uses pfcp_switch,
   * the ITTI and the BAR maps, which are all freed soon after. Stop() joins
   * the thread.
   */
  StopDdnConsumer();

  // Remove all sessions from singleton
  SessionProgramManager::GetInstance().RemoveAllSessions();

  // Tear down XDP pipeline
  if (upf_xdp_program_) {
    upf_xdp_program_->TearDown();
  }

  // Reset session manager
  if (session_manager_) {
    session_manager_.reset();
  }

  Logger::upf_app().info("User Plane Component teardown completed");
}

//------------------------------------------------------------------------------
// Getters
//------------------------------------------------------------------------------

std::shared_ptr<SessionManager> UserPlaneComponent::GetSessionManager() const {
  return session_manager_;
}

//------------------------------------------------------------------------------
std::shared_ptr<UPF_XDPProgram> UserPlaneComponent::GetUPF_XDPProgram() const {
  return upf_xdp_program_;
}

//------------------------------------------------------------------------------
std::string UserPlaneComponent::GetGTPInterface() const {
  return gtp_interface_;
}

//------------------------------------------------------------------------------
std::string UserPlaneComponent::GetNonGTPInterface() const {
  return non_gtp_interface_;
}

//------------------------------------------------------------------------------
// ISessionObserver Implementation
//------------------------------------------------------------------------------

void UserPlaneComponent::OnNewSessionProgram(
    uint32_t program_id, uint32_t file_descriptor) {
  // Update program map if needed
  // upf_xdp_program_->updateProgramMap(program_id, file_descriptor);
  Logger::upf_app().debug(
      "New session program: ID=%u FD=%u", program_id, file_descriptor);
}

//------------------------------------------------------------------------------
void UserPlaneComponent::OnDestroySessionProgram(uint32_t program_id) {
  if (upf_xdp_program_) {
    upf_xdp_program_->RemoveProgramMap(program_id);
  }
  Logger::upf_app().debug("Destroyed session program: ID=%u", program_id);
}

//------------------------------------------------------------------------------
void UserPlaneComponent::OnUpdateSessionProgram(
    uint32_t program_id, uint32_t file_descriptor) {
  // Update program map if needed
  Logger::upf_app().debug(
      "Updated session program: ID=%u FD=%u", program_id, file_descriptor);
}

//------------------------------------------------------------------------------
// Static Helpers
//------------------------------------------------------------------------------

int UserPlaneComponent::PrintLibbpfLog(
    enum libbpf_print_level lvl, const char* fmt, va_list args) {
  return vfprintf(stderr, fmt, args);
}

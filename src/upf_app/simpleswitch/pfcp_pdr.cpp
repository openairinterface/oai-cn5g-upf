/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "pfcp_pdr.hpp"

#include "common_defs.h"
#include "endian.h"
#include "pfcp_pdr.hpp"
#include "upf_n4.hpp"
#include "logger.hpp"
#include "upf_config.hpp"

using namespace pfcp;
using namespace oai::upf::app;

extern upf_n4* upf_n4_inst;
extern oai::config::upf_config upf_cfg;

//------------------------------------------------------------------------------
// 3GPP TS 29.244 V17.10.0 §8.2.2 — PDI source interface = ACCESS (uplink
// direction). Checks: outer header removal (§8.2.64), source interface
// (§8.2.2), local F-TEID (§8.2.3), UE IP (§8.2.62), SDF filter (§8.2.5).

//------------------------------------------------------------------------------
bool pfcp_pdr::look_up_pack_in_access(
    struct iphdr* const iph, const std::size_t num_bytes,
    const endpoint& r_endpoint, const uint32_t tunnel_id,
    const uint32_t framed_owner) {
  // Outer Header Removal must be present and of type GTP-U/UDP/IPv4 (§8.2.64)
  if (outer_header_removal.first) {
    if (outer_header_removal.second.outer_header_removal_description !=
        OUTER_HEADER_REMOVAL_GTPU_UDP_IPV4) {
      return false;
    }
  } else {
    return false;  // GTP header already removed — not an ACCESS PDR
  }

  if (pdi.first) {
    // Source Interface must be ACCESS (§8.2.2), or CORE for a downlink N9
    // tunnel terminated by an intermediate UPF (e.g. the V-UPF of a
    // home-routed PDU session, 3GPP TS 23.501 §4.2.4).
    bool from_core = false;
    if (pdi.second.source_interface.first) {
      from_core = pdi.second.source_interface.second.interface_value ==
                  INTERFACE_VALUE_CORE;
      if (pdi.second.source_interface.second.interface_value !=
              INTERFACE_VALUE_ACCESS &&
          !from_core) {
        return false;
      }
    }
    // Local F-TEID (§8.2.3) — TEID must match
    if (pdi.second.local_fteid.first) {
      if (pdi.second.local_fteid.second.teid != tunnel_id) {
        return false;
      }
    }
    // UE IP Address (§8.2.62) — source address for uplink, destination
    // address for downlink received over N9. An uplink source behind the UE
    // (Framed-Route) is checked through the UE that owns it.
    if (pdi.second.ue_ip_address.first) {
      if (!pdi.second.ue_ip_address.second.v4) {
        return false;
      }
      const uint32_t src_ue = framed_owner ? framed_owner : iph->saddr;
      if (pdi.second.ue_ip_address.second.ipv4_address.s_addr !=
          (from_core ? iph->daddr : src_ue)) {
        return false;
      }
    }
    // SDF Filter (§8.2.5). Without this every PDR of the session matched
    // every packet, so per-flow rules -- the whole point of a packet filter --
    // could not be told apart. "assigned" covers the session's framed routes
    // too: for a framed uplink source it is that source address. A downlink
    // received over N9 travels towards the UE, so its filter is matched in
    // the downlink direction.
    return oai::upf::sdf_match(
        sdf, iph, num_bytes, !from_core,
        (framed_owner && !from_core) ? iph->saddr : pdi_ue_ipv4());
  } else {
    return false;  // PDI is mandatory per spec
  }
}

//------------------------------------------------------------------------------
// 3GPP TS 29.244 V17.10.0 §8.2.2 — PDI source interface = CORE (downlink
// direction). Checks: outer header removal (§8.2.64) absence, UE destination IP
// (§8.2.62).

//------------------------------------------------------------------------------
bool pfcp_pdr::look_up_pack_in_core(
    struct iphdr* const iph, const std::size_t num_bytes,
    const uint32_t framed_owner) {
  // implicit packet arrives from CORE interface
  if (outer_header_removal.first) {
    // TODO: handle split-U scenario — not needed for current topology
    return false;
  }
  // UE IP Address (§8.2.62) — destination address check for downlink
  if (pdi.second.ue_ip_address.first) {
    if (!pdi.second.ue_ip_address.second.v4) {
      // Logger::pfcp_switch().info( "look_up_pack_in_core failed PDR id %4x,
      // cause ue_ip_address not present ", pdr_id.rule_id);
      return false;
    }
    // A destination behind the UE (Framed-Route) is checked through the UE
    // that owns it. (This used to skip the check for every packet whenever
    // enable_fr was set.)
    const uint32_t dst_ue = framed_owner ? framed_owner : iph->daddr;
    if (pdi.second.ue_ip_address.second.ipv4_address.s_addr != dst_ue) {
      // Logger::pfcp_switch().info( "look_up_pack_in_core failed PDR id %4x,
      // cause PDR ue_ip_address %8X do not match IP dest %8X of packet ",
      //    pdr_id.rule_id, pdi.second.ue_ip_address.second.ipv4_address.s_addr,
      //    iph->daddr);
      return false;
    }
  }
  // SDF Filter (§8.2.5), same as the uplink but travelling the other way.
  // "assigned" covers the session's framed routes: for a framed destination
  // it is that destination, else "permit out ip from any to assigned" drops
  // all downlink to the framed subnet.
  return oai::upf::sdf_match(
      sdf, iph, num_bytes, false, framed_owner ? iph->daddr : pdi_ue_ipv4());
}

//------------------------------------------------------------------------------
// 3GPP TS 29.244 V17.10.0 Table 7.5.4.2-1 — Update PDR.
// Each field is overwritten only if present in the Update PDR message.

//------------------------------------------------------------------------------
bool pfcp_pdr::update(
    const pfcp::update_pdr& updated_pdr, uint8_t& cause_value) {
  // 3GPP TS 29.244 V17.10.0 Table 7.5.4.2-1 — Update PDR IEs
  if (updated_pdr.get(outer_header_removal.second))
    outer_header_removal.first = true;  // §8.2.64 — Sxa+Sxb+N4+N4mb
  if (updated_pdr.get(precedence.second))
    precedence.first = true;  // §8.2.11 — Sxb+Sxc+N4+N4mb
  if (updated_pdr.get(pdi.second)) {
    pdi.first = true;  // grouped IE type=2 — Sxa+Sxb+Sxc+N4+N4mb
    // The PDI carries the SDF filter, so the compiled rule is now stale. An
    // AF-initiated QoS change arrives exactly this way.
    compile_sdf();
  }
  if (updated_pdr.get(far_id.second))
    far_id.first = true;  // §8.2.74 — Sxa+Sxb+Sxc+N4+N4mb
  if (updated_pdr.get(urr_id.second))
    urr_id.first = true;  // §8.2.54 — Sxa+Sxb+Sxc+N4
  if (updated_pdr.get(qer_id.second))
    qer_id.first = true;  // §8.2.75 — Sxb+Sxc+N4+N4mb

  // TODO §8.2.72  — Activate Predefined Rules (C, Sxb+Sxc+N4, Table 7.5.4.2-1)
  //   Getter present in lib; add when predefined rules enforcement is needed.
  // TODO §8.2.121 — Activation Time (O, Sxb+Sxc+N4, Table 7.5.4.2-1)
  //   Not in pfcp::update_pdr lib struct; add when lib is updated.
  // TODO §8.2.122 — Deactivation Time (O, Sxb+Sxc+N4, Table 7.5.4.2-1)
  //   Not in pfcp::update_pdr lib struct; add when lib is updated.
  // TODO           — Transport Delay Reporting (grouped IE type 271, C, N4,
  //   Table 7.5.4.2-1). Not in lib; add when N4 delay reporting is needed.
  // TODO §8.2.186 — RAT Type (O, N4 only, Table 7.5.4.2-1)
  //   Not in pfcp::update_pdr lib struct; add when lib is updated.

  cause_value = CAUSE_VALUE_REQUEST_ACCEPTED;
  return true;
}

//------------------------------------------------------------------------------
void pfcp_pdr::buffering_requested(
    const char* buffer, const std::size_t num_bytes) {
  Logger::upf_n4().warn("TODO pfcp_pdr::buffering_requested()");
  /*
    // TODO find smarter solution
    char filename[] = "/tmp/buff_pdrzzzxxxyyy.XXXXXX";
    int fd = mkstemp(filename);

    if (fd == -1) return 1;
    write(fd, buffer, num_bytes);

    close(fd);
    unlink(filename);
    num_packets++
   */
}

//------------------------------------------------------------------------------
// 3GPP TS 29.244 V17.10.0 §8.2.21 — Report Type IE, DLDR flag.
// Sends a PFCP Session Report Request to the CP function when the first DL
// packet arrives and the CP has requested notification (nocp flag).

//------------------------------------------------------------------------------
void pfcp_pdr::notify_cp_requested(
    std::shared_ptr<pfcp::pfcp_session> session) {
  if (not notified_cp) {
    Logger::upf_n4().trace("notify_cp_requested()");
    notified_cp = true;

    pfcp::pfcp_session_report_request h;

    pfcp::report_type_t report = {};
    report.dldr = 1;  // Downlink Data Report — Report Type §8.2.21

    pfcp::downlink_data_report dl_data_report;
    dl_data_report.set(pdr_id);

    h.set(report);
    h.set(dl_data_report);

    upf_n4_inst->send_n4_msg(session->cp_fseid, h);
  }
}

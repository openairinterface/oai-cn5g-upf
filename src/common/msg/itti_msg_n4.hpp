/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef ITTI_MSG_N4_HPP_INCLUDED_
#define ITTI_MSG_N4_HPP_INCLUDED_

#include <set>

#include "3gpp_29.244.hpp"
#include "dl_data_report.hpp"
#include "endpoint.hpp"
#include "itti_msg.hpp"
#include "msg_pfcp.hpp"

#include <optional>

class itti_n4_msg : public itti_msg {
 public:
  itti_n4_msg(
      const itti_msg_type_t msg_type, const task_id_t origin,
      const task_id_t destination)
      : itti_msg(msg_type, origin, destination) {
    l_endpoint = {};
    r_endpoint = {};
    seid       = UNASSIGNED_SEID;
    trxn_id    = 0;
  }
  itti_n4_msg(const itti_n4_msg& i) : itti_msg(i) {
    l_endpoint = i.l_endpoint;
    r_endpoint = i.r_endpoint;
    seid       = i.seid;
    trxn_id    = i.trxn_id;
  }
  itti_n4_msg(const itti_n4_msg& i, const task_id_t orig, const task_id_t dest)
      : itti_n4_msg(i) {
    origin      = orig;
    destination = dest;
  }

  endpoint l_endpoint;
  endpoint r_endpoint;
  seid_t seid;
  uint64_t trxn_id;
};

//-----------------------------------------------------------------------------
class itti_n4_heartbeat_request : public itti_n4_msg {
 public:
  itti_n4_heartbeat_request(const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_HEARTBEAT_REQUEST, origin, destination) {}
  itti_n4_heartbeat_request(const itti_n4_heartbeat_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_heartbeat_request(
      const itti_n4_heartbeat_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }

  const char* get_msg_name() {
    return typeid(itti_n4_heartbeat_request).name();
  };

  pfcp::pfcp_heartbeat_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_heartbeat_response : public itti_n4_msg {
 public:
  itti_n4_heartbeat_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_HEARTBEAT_RESPONSE, origin, destination) {}
  itti_n4_heartbeat_response(const itti_n4_heartbeat_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_heartbeat_response(
      const itti_n4_heartbeat_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_heartbeat_response).name();
  };

  pfcp::pfcp_heartbeat_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_pfcp_pfd_management_request : public itti_n4_msg {
 public:
  itti_n4_pfcp_pfd_management_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_PFCP_PFD_MANAGEMENT_REQUEST, origin, destination) {}
  itti_n4_pfcp_pfd_management_request(
      const itti_n4_pfcp_pfd_management_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_pfcp_pfd_management_request(
      const itti_n4_pfcp_pfd_management_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_pfcp_pfd_management_request).name();
  };

  pfcp::pfcp_pfd_management_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_pfcp_pfd_management_response : public itti_n4_msg {
 public:
  itti_n4_pfcp_pfd_management_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_PFCP_PFD_MANAGEMENT_RESPONSE, origin, destination) {}
  itti_n4_pfcp_pfd_management_response(
      const itti_n4_pfcp_pfd_management_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_pfcp_pfd_management_response(
      const itti_n4_pfcp_pfd_management_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_pfcp_pfd_management_response).name();
  };

  pfcp::pfcp_pfd_management_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_setup_request : public itti_n4_msg {
 public:
  itti_n4_association_setup_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_SETUP_REQUEST, origin, destination) {}
  itti_n4_association_setup_request(const itti_n4_association_setup_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_setup_request(
      const itti_n4_association_setup_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_setup_request).name();
  };

  pfcp::pfcp_association_setup_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_setup_response : public itti_n4_msg {
 public:
  itti_n4_association_setup_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_SETUP_RESPONSE, origin, destination) {}
  itti_n4_association_setup_response(
      const itti_n4_association_setup_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_setup_response(
      const itti_n4_association_setup_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_setup_response).name();
  };

  pfcp::pfcp_association_setup_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_update_request : public itti_n4_msg {
 public:
  itti_n4_association_update_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_UPDATE_REQUEST, origin, destination) {}
  itti_n4_association_update_request(
      const itti_n4_association_update_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_update_request(
      const itti_n4_association_update_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_update_request).name();
  };

  pfcp::pfcp_association_update_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_update_response : public itti_n4_msg {
 public:
  itti_n4_association_update_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_UPDATE_RESPONSE, origin, destination) {}
  itti_n4_association_update_response(
      const itti_n4_association_update_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_update_response(
      const itti_n4_association_update_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_update_response).name();
  };

  pfcp::pfcp_association_update_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_release_request : public itti_n4_msg {
 public:
  itti_n4_association_release_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_RELEASE_REQUEST, origin, destination) {}
  itti_n4_association_release_request(
      const itti_n4_association_release_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_release_request(
      const itti_n4_association_release_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_release_request).name();
  };

  pfcp::pfcp_association_release_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_association_release_response : public itti_n4_msg {
 public:
  itti_n4_association_release_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_RELEASE_RESPONSE, origin, destination) {}
  itti_n4_association_release_response(
      const itti_n4_association_release_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_association_release_response(
      const itti_n4_association_release_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_association_release_response).name();
  };

  pfcp::pfcp_association_release_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_version_not_supported_response : public itti_n4_msg {
 public:
  itti_n4_version_not_supported_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_VERSION_NOT_SUPPORTED_RESPONSE, origin, destination) {}
  itti_n4_version_not_supported_response(
      const itti_n4_version_not_supported_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_version_not_supported_response(
      const itti_n4_version_not_supported_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_version_not_supported_response).name();
  };

  pfcp::pfcp_version_not_supported_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_node_report_request : public itti_n4_msg {
 public:
  itti_n4_node_report_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_NODE_REPORT_REQUEST, origin, destination) {}
  itti_n4_node_report_request(const itti_n4_node_report_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_node_report_request(
      const itti_n4_node_report_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_node_report_request).name();
  };

  pfcp::pfcp_node_report_request pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_node_report_response : public itti_n4_msg {
 public:
  itti_n4_node_report_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_NODE_REPORT_RESPONSE, origin, destination) {}
  itti_n4_node_report_response(const itti_n4_node_report_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_node_report_response(
      const itti_n4_node_report_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_node_report_response).name();
  };

  pfcp::pfcp_node_report_response pfcp_ies;
};

//-----------------------------------------------------------------------------
class itti_n4_session_set_deletion_request : public itti_n4_msg {
 public:
  itti_n4_session_set_deletion_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_SET_DELETION_REQUEST, origin, destination) {}
  itti_n4_session_set_deletion_request(
      const itti_n4_session_set_deletion_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_set_deletion_request(
      const itti_n4_session_set_deletion_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_set_deletion_request).name();
  };

  pfcp::pfcp_session_set_deletion_request pfcp_ies;
};
//-----------------------------------------------------------------------------
// The PFCP sessions of an association that a new Association Setup replaces,
// for TASK_UPF_APP to delete.
class itti_n4_association_sessions_deletion : public itti_n4_msg {
 public:
  itti_n4_association_sessions_deletion(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_ASSOCIATION_SESSIONS_DELETION, origin, destination) {}
  const char* get_msg_name() {
    return typeid(itti_n4_association_sessions_deletion).name();
  };

  std::set<pfcp::fseid_t> cp_fseids;
};
//-----------------------------------------------------------------------------
class itti_n4_session_set_deletion_response : public itti_n4_msg {
 public:
  itti_n4_session_set_deletion_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_SET_DELETION_RESPONSE, origin, destination) {}
  itti_n4_session_set_deletion_response(
      const itti_n4_session_set_deletion_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_set_deletion_response(
      const itti_n4_session_set_deletion_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_set_deletion_response).name();
  };

  pfcp::pfcp_session_set_deletion_response pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_establishment_request : public itti_n4_msg {
 public:
  itti_n4_session_establishment_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_ESTABLISHMENT_REQUEST, origin, destination) {}
  itti_n4_session_establishment_request(
      const itti_n4_session_establishment_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_establishment_request(
      const itti_n4_session_establishment_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_establishment_request).name();
  };

  pfcp::pfcp_session_establishment_request pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_establishment_response : public itti_n4_msg {
 public:
  itti_n4_session_establishment_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_ESTABLISHMENT_RESPONSE, origin, destination) {}
  itti_n4_session_establishment_response(
      const itti_n4_session_establishment_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_establishment_response(
      const itti_n4_session_establishment_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_establishment_response).name();
  };

  pfcp::pfcp_session_establishment_response pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_modification_request : public itti_n4_msg {
 public:
  itti_n4_session_modification_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_MODIFICATION_REQUEST, origin, destination) {}
  itti_n4_session_modification_request(
      const itti_n4_session_modification_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_modification_request(
      const itti_n4_session_modification_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_modification_request).name();
  };

  pfcp::pfcp_session_modification_request pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_modification_response : public itti_n4_msg {
 public:
  itti_n4_session_modification_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_MODIFICATION_RESPONSE, origin, destination) {}
  itti_n4_session_modification_response(
      const itti_n4_session_modification_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_modification_response(
      const itti_n4_session_modification_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_modification_response).name();
  };

  pfcp::pfcp_session_modification_response pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_deletion_request : public itti_n4_msg {
 public:
  itti_n4_session_deletion_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_DELETION_REQUEST, origin, destination) {}
  itti_n4_session_deletion_request(const itti_n4_session_deletion_request& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_deletion_request(
      const itti_n4_session_deletion_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_deletion_request).name();
  };

  pfcp::pfcp_session_deletion_request pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_deletion_response : public itti_n4_msg {
 public:
  itti_n4_session_deletion_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_DELETION_RESPONSE, origin, destination) {}
  itti_n4_session_deletion_response(const itti_n4_session_deletion_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_deletion_response(
      const itti_n4_session_deletion_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_deletion_response).name();
  };

  pfcp::pfcp_session_deletion_response pfcp_ies;
};
//-----------------------------------------------------------------------------
class itti_n4_session_report_request : public itti_n4_msg {
 public:
  itti_n4_session_report_request(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_REPORT_REQUEST, origin, destination) {}
  itti_n4_session_report_request(const itti_n4_session_report_request& i)
      : itti_n4_msg(i) {
    pfcp_ies         = i.pfcp_ies;
    dl_report_origin = i.dl_report_origin;
  }
  itti_n4_session_report_request(
      const itti_n4_session_report_request& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies         = i.pfcp_ies;
    dl_report_origin = i.dl_report_origin;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_deletion_request).name();
  };

  pfcp::pfcp_session_report_request pfcp_ies;
  // Set for a Downlink Data Report only: the UP SEID and DL PDR that raised
  // it, so that TASK_UPF_N4 can name the session and PDR to re-arm if the SMF
  // never answers. Optional, not a 0 sentinel, since a PDR ID can be 0.
  std::optional<dl_data_report_origin> dl_report_origin;
};
//-----------------------------------------------------------------------------
class itti_n4_session_report_response : public itti_n4_msg {
 public:
  itti_n4_session_report_response(
      const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_SESSION_REPORT_RESPONSE, origin, destination) {}
  itti_n4_session_report_response(const itti_n4_session_report_response& i)
      : itti_n4_msg(i) {
    pfcp_ies = i.pfcp_ies;
  }
  itti_n4_session_report_response(
      const itti_n4_session_report_response& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest) {
    pfcp_ies = i.pfcp_ies;
  }
  const char* get_msg_name() {
    return typeid(itti_n4_session_report_response).name();
  };

  pfcp::pfcp_session_report_response pfcp_ies;
};

//------------------------------------------------------------------------------
// UPF-internal, TASK_UPF_N4 -> TASK_UPF_APP: the SMF never answered the
// Downlink Data Report sent for dl_report_origin (UP SEID, PDR ID), so re-arm
// that PDR's notification latch; the next DL packet then reports again. No
// PFCP message.
class itti_n4_dl_notify_rearm : public itti_n4_msg {
 public:
  itti_n4_dl_notify_rearm(const task_id_t origin, const task_id_t destination)
      : itti_n4_msg(N4_DL_NOTIFY_REARM, origin, destination) {}
  itti_n4_dl_notify_rearm(const itti_n4_dl_notify_rearm& i)
      : itti_n4_msg(i), dl_report_origin(i.dl_report_origin) {}
  itti_n4_dl_notify_rearm(
      const itti_n4_dl_notify_rearm& i, const task_id_t orig,
      const task_id_t dest)
      : itti_n4_msg(i, orig, dest), dl_report_origin(i.dl_report_origin) {}
  const char* get_msg_name() { return typeid(itti_n4_dl_notify_rearm).name(); };

  dl_data_report_origin dl_report_origin;
};

#endif /* ITTI_MSG_N4_HPP_INCLUDED_ */

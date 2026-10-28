/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "common_defs.h"
#include "itti.hpp"
#include "logger.hpp"
#include "upf_config.hpp"
#include "upf_pfcp_association.hpp"
#include "upf_n4.hpp"

#include <cinttypes>
#include <chrono>
#include <ctime>
#include <stdexcept>

using namespace pfcp;
using namespace oai::upf::app;
using namespace oai::config;
using namespace std;

extern itti_mw* itti_inst;
extern upf_config upf_cfg;
extern upf_n4* upf_n4_inst;

void upf_n4_task(void*);

//------------------------------------------------------------------------------

void upf_n4_task(void* args_p) {
  const task_id_t task_id = TASK_UPF_N4;

  const oai::utils::thread_sched_params* const sched_params =
      (const oai::utils::thread_sched_params* const) args_p;
  sched_params->apply(task_id, Logger::upf_n4());

  itti_inst->notify_task_ready(task_id);

  do {
    std::shared_ptr<itti_msg> shared_msg = itti_inst->receive_msg(task_id);
    auto* msg                            = shared_msg.get();
    switch (msg->msg_type) {
      case N4_HEARTBEAT_REQUEST:
        if (itti_n4_heartbeat_request* m =
                dynamic_cast<itti_n4_heartbeat_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_HEARTBEAT_RESPONSE:
        if (itti_n4_heartbeat_response* m =
                dynamic_cast<itti_n4_heartbeat_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_SETUP_REQUEST:
        if (itti_n4_association_setup_request* m =
                dynamic_cast<itti_n4_association_setup_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_SETUP_RESPONSE:
        if (itti_n4_association_setup_response* m =
                dynamic_cast<itti_n4_association_setup_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_UPDATE_REQUEST:
        if (itti_n4_association_update_request* m =
                dynamic_cast<itti_n4_association_update_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_UPDATE_RESPONSE:
        if (itti_n4_association_update_response* m =
                dynamic_cast<itti_n4_association_update_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_RELEASE_REQUEST:
        if (itti_n4_association_release_request* m =
                dynamic_cast<itti_n4_association_release_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_ASSOCIATION_RELEASE_RESPONSE:
        if (itti_n4_association_release_response* m =
                dynamic_cast<itti_n4_association_release_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_VERSION_NOT_SUPPORTED_RESPONSE:
        if (itti_n4_version_not_supported_response* m =
                dynamic_cast<itti_n4_version_not_supported_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_NODE_REPORT_RESPONSE:
        if (itti_n4_node_report_response* m =
                dynamic_cast<itti_n4_node_report_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_SET_DELETION_REQUEST:
        if (itti_n4_session_set_deletion_request* m =
                dynamic_cast<itti_n4_session_set_deletion_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_ESTABLISHMENT_RESPONSE:
        if (itti_n4_session_establishment_response* m =
                dynamic_cast<itti_n4_session_establishment_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_MODIFICATION_RESPONSE:
        if (itti_n4_session_modification_response* m =
                dynamic_cast<itti_n4_session_modification_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_DELETION_RESPONSE:
        if (itti_n4_session_deletion_response* m =
                dynamic_cast<itti_n4_session_deletion_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_REPORT_REQUEST:
        if (itti_n4_session_report_request* m =
                dynamic_cast<itti_n4_session_report_request*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case N4_SESSION_REPORT_RESPONSE:
        if (itti_n4_session_report_response* m =
                dynamic_cast<itti_n4_session_report_response*>(msg)) {
          upf_n4_inst->handle_itti_msg(ref(*m));
        }
        break;

      case TIME_OUT:
        if (itti_msg_timeout* to = dynamic_cast<itti_msg_timeout*>(msg)) {
          Logger::upf_n4().info("TIME-OUT event timer id %d", to->timer_id);
          switch (to->arg1_user) {
            case TASK_UPF_N4_TRIGGER_HEARTBEAT_REQUEST:
              pfcp_associations::get_instance().initiate_heartbeat_request(
                  to->timer_id, to->arg2_user);
              break;
            case TASK_UPF_N4_TIMEOUT_HEARTBEAT_REQUEST:
              pfcp_associations::get_instance().timeout_heartbeat_request(
                  to->timer_id, to->arg2_user);
              break;
            case TASK_UPF_N4_TIMEOUT_ASSOCIATION_REQUEST:
              // TODO
              // upf_n4_inst->time_out_event_association_request(to->timer_id,
              // to->arg1_user, to->arg2_user);
              break;
            case PFCP_TIMER_ARG1_MSG_RETRY:
            case PFCP_TIMER_ARG1_PROC_CLEANUP:
              upf_n4_inst->time_out_itti_event(to->timer_id);
              break;
            default:;
          }
        }
        break;
      case TERMINATE:
        if (itti_msg_terminate* terminate =
                dynamic_cast<itti_msg_terminate*>(msg)) {
          Logger::upf_n4().info("Received terminate message");
          return;
        }
        break;
      default:
        Logger::upf_n4().info("no handler for msg type %d", msg->msg_type);
    }

  } while (true);
}

//------------------------------------------------------------------------------
upf_n4::upf_n4()
    : pfcp_l4_stack(
          std::string(inet_ntoa(upf_cfg.n4.addr4)), upf_cfg.n4.port,
          upf_cfg.n4.thread_rd_sched_params) {
  Logger::upf_n4().startup("Starting...");

  // TODO  refine this, look at RFC5905
  std::tm tm_epoch       = {0};          // Feb 8th, 2036
  tm_epoch.tm_year       = 2036 - 1900;  // years count from 1900
  tm_epoch.tm_mon        = 2 - 1;        // months count from January=0
  tm_epoch.tm_mday       = 8;            // days count from 1
  std::time_t time_epoch = std::mktime(&tm_epoch);
  std::chrono::time_point<std::chrono::system_clock> now =
      std::chrono::system_clock::now();
  std::time_t now_c    = std::chrono::system_clock::to_time_t(now);
  std::time_t ellapsed = now_c - time_epoch;
  recovery_time_stamp  = ellapsed;

  // TODO load from config when features available ?
  up_function_features       = {};
  up_function_features.bucp  = 0;
  up_function_features.ddnd  = 0;
  up_function_features.dlbd  = 0;
  up_function_features.trst  = 0;
  up_function_features.ftup  = 1;
  up_function_features.pfdm  = 0;
  up_function_features.heeu  = 0;
  up_function_features.treu  = 0;
  up_function_features.empu  = 0;
  up_function_features.pdiu  = 0;
  up_function_features.udbc  = 0;
  up_function_features.quoac = 0;
  up_function_features.trace = 0;
  up_function_features.frrt  = static_cast<uint16_t>(upf_cfg.enable_fr);

  enterprise_specific.enterprise_id    = OAI_PRIVATE_ENTERPRISE_NUMBER;
  enterprise_specific.proprietary_data = "OAI UPF";

  if (itti_inst->create_task(
          TASK_UPF_N4, upf_n4_task, &upf_cfg.itti.n4_sched_params)) {
    Logger::upf_n4().error("Cannot create task TASK_UPF_N4");
    throw std::runtime_error("Cannot create task TASK_UPF_N4");
  }
  if (!upf_cfg.register_nrf) {
    for (std::vector<pfcp::node_id_t>::const_iterator it = upf_cfg.smfs.begin();
         it != upf_cfg.smfs.end(); ++it) {
      start_association(*it);
    }
  }
  Logger::upf_n4().startup("Started");
}

//------------------------------------------------------------------------------
void upf_n4::handle_receive_heartbeat_request(
    pfcp::pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                               = true;
  uint64_t trxn_id                         = 0;
  pfcp_heartbeat_request msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    if (not msg_ies_container.recovery_time_stamp.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX HEARTBEAT REQUEST without recovery time stamp IE!, "
          "ignore message");
      return;
    }
    Logger::upf_n4().info("Received SX HEARTBEAT REQUEST");
    // Runs on the UDP receive thread.
    send_heartbeat_response(remote_endpoint, trxn_id);
  }
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_heartbeat_response(
    pfcp::pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                = true;
  uint64_t trxn_id                          = 0;
  pfcp_heartbeat_response msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    if (not msg_ies_container.recovery_time_stamp.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX HEARTBEAT RESPONSE without recovery time stamp IE!, "
          "ignore message");
      return;
    }
    Logger::upf_n4().info("Received SX HEARTBEAT RESPONSE");
    pfcp_associations::get_instance().handle_receive_heartbeat_response(
        trxn_id);
  }
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_association_setup_response(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                        = true;
  uint64_t trxn_id                                  = 0;
  pfcp_association_setup_response msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    if (not msg_ies_container.node_id.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX ASSOCIATION SETUP RESPONSE without node id IE!, ignore "
          "message");
      return;
    }
    if (not msg_ies_container.recovery_time_stamp.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX ASSOCIATION SETUP RESPONSE without recovery time stamp "
          "IE!, ignore message");
      return;
    }
    Logger::upf_n4().info("Received SX ASSOCIATION SETUP RESPONSE");
    if (msg_ies_container.cp_function_features.first) {
      pfcp_associations::get_instance().add_association(
          msg_ies_container.node_id.second,
          msg_ies_container.recovery_time_stamp.second,
          msg_ies_container.cp_function_features.second);
    } else {
      pfcp_associations::get_instance().add_association(
          msg_ies_container.node_id.second,
          msg_ies_container.recovery_time_stamp.second);
    }
    pfcp_associations::get_instance().set_peer_addr(
        msg_ies_container.node_id.second, remote_endpoint);
  }
  // else ignore ?
}

void upf_n4::handle_receive_association_setup_request(
    pfcp::pfcp_msg& msg, const endpoint& remote_endpoint) {
  Logger::upf_n4().info("Handle SX ASSOCIATION SETUP REQUEST");
  bool error                                       = true;
  uint64_t trxn_id                                 = 0;
  pfcp_association_setup_request msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    if (not msg_ies_container.node_id.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX ASSOCIATION SETUP REQUEST without node id IE!, ignore "
          "message");
      return;
    }
    if (not msg_ies_container.recovery_time_stamp.first) {
      // Should be detected by lower layers
      Logger::upf_n4().warn(
          "Received SX ASSOCIATION SETUP REQUEST without recovery time stamp "
          "IE!, ignore message");
      return;
    }
    // A Setup for an already associated CP function overwrites the existing
    // association, and its PFCP sessions are deleted (TS 29.244 §6.2.6.2.2).
    // PFCP Session Retention Information is not supported, so none is kept.
    std::shared_ptr<pfcp_association> existing = {};
    if (pfcp_associations::get_instance().get_association(
            msg_ies_container.node_id.second, existing)) {
      Logger::upf_n4().info(
          "PFCP association with %s already exists, deleting its PFCP "
          "sessions",
          msg_ies_container.node_id.second.toString().c_str());
      // pfcp_switch changes its session tables only on TASK_UPF_APP, and this
      // runs on the N4 receive thread. The deletion is queued before the Setup
      // Response is sent, so TASK_UPF_APP runs it before any session request
      // of the new association.
      auto d = std::make_shared<itti_n4_association_sessions_deletion>(
          TASK_UPF_N4, TASK_UPF_APP);
      d->cp_fseids = existing->take_sessions();
      if (itti_inst->send_msg(d) != RETURNok) {
        Logger::upf_n4().error(
            "Could not send ITTI message %s to task TASK_UPF_APP",
            d->get_msg_name());
      }
    }
    // bool restore_n4_sessions = false;
    if (msg_ies_container.cp_function_features.first) {
      // Should be detected by lower layers
      pfcp_associations::get_instance().add_association(
          msg_ies_container.node_id.second,
          msg_ies_container.recovery_time_stamp.second,
          msg_ies_container.cp_function_features.second);
    } else {
      pfcp_associations::get_instance().add_association(
          msg_ies_container.node_id.second,
          msg_ies_container.recovery_time_stamp.second);
    }
    pfcp_associations::get_instance().set_peer_addr(
        msg_ies_container.node_id.second, remote_endpoint);

    // always yes (for the time being)
    itti_n4_association_setup_response a(TASK_UPF_N4, TASK_UPF_N4);
    a.trxn_id           = trxn_id;
    pfcp::cause_t cause = {.cause_value = pfcp::CAUSE_VALUE_REQUEST_ACCEPTED};
    a.pfcp_ies.set(cause);
    pfcp::node_id_t node_id = {};
    if (upf_cfg.get_pfcp_node_id(node_id) == RETURNok) {
      a.pfcp_ies.set(node_id);
      pfcp::recovery_time_stamp_t r = {
          .recovery_time_stamp = (uint32_t) recovery_time_stamp};
      a.pfcp_ies.set(r);
      a.pfcp_ies.set(up_function_features);
      a.pfcp_ies.set(enterprise_specific);
      if (node_id.node_id_type != pfcp::NODE_ID_TYPE_IPV6_ADDRESS) {
        a.r_endpoint = remote_endpoint;
        // Runs on the UDP receive thread.
        send_n4_msg(a);
      } else {
        Logger::upf_n4().warn(
            "Received SX ASSOCIATION SETUP REQUEST node_id IPV6, FQDN!, "
            "ignore message");
        return;
      }
    } else {
      Logger::upf_n4().warn(
          "Received SX ASSOCIATION SETUP REQUEST could not set node id!, "
          "ignore message");
      return;
    }
  }
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_session_establishment_request(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                           = true;
  uint64_t trxn_id                                     = 0;
  pfcp_session_establishment_request msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    itti_n4_session_establishment_request* itti_msg =
        new itti_n4_session_establishment_request(TASK_UPF_N4, TASK_UPF_APP);
    itti_msg->pfcp_ies   = msg_ies_container;
    itti_msg->r_endpoint = remote_endpoint;
    itti_msg->trxn_id    = trxn_id;
    itti_msg->seid       = msg.get_seid();
    std::shared_ptr<itti_n4_session_establishment_request> i =
        std::shared_ptr<itti_n4_session_establishment_request>(itti_msg);
    int ret = itti_inst->send_msg(i);
    if (RETURNok != ret) {
      Logger::upf_n4().error(
          "Could not send ITTI message %s to task TASK_UPF_APP",
          i->get_msg_name());
    }
  }
  // else ignore
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_session_modification_request(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                          = true;
  uint64_t trxn_id                                    = 0;
  pfcp_session_modification_request msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    itti_n4_session_modification_request* itti_msg =
        new itti_n4_session_modification_request(TASK_UPF_N4, TASK_UPF_APP);
    itti_msg->pfcp_ies   = msg_ies_container;
    itti_msg->r_endpoint = remote_endpoint;
    itti_msg->trxn_id    = trxn_id;
    itti_msg->seid       = msg.get_seid();
    std::shared_ptr<itti_n4_session_modification_request> i =
        std::shared_ptr<itti_n4_session_modification_request>(itti_msg);
    int ret = itti_inst->send_msg(i);
    if (RETURNok != ret) {
      Logger::upf_n4().error(
          "Could not send ITTI message %s to task TASK_UPF_APP",
          i->get_msg_name());
    }
  }
  // else ignore
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_session_deletion_request(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                      = true;
  uint64_t trxn_id                                = 0;
  pfcp_session_deletion_request msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    itti_n4_session_deletion_request* itti_msg =
        new itti_n4_session_deletion_request(TASK_UPF_N4, TASK_UPF_APP);
    itti_msg->pfcp_ies   = msg_ies_container;
    itti_msg->r_endpoint = remote_endpoint;
    itti_msg->trxn_id    = trxn_id;
    itti_msg->seid       = msg.get_seid();
    std::shared_ptr<itti_n4_session_deletion_request> i =
        std::shared_ptr<itti_n4_session_deletion_request>(itti_msg);
    int ret = itti_inst->send_msg(i);
    if (RETURNok != ret) {
      Logger::upf_n4().error(
          "Could not send ITTI message %s to task TASK_UPF_APP",
          i->get_msg_name());
    }
  }
  // else ignore
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive_session_report_response(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  bool error                                     = true;
  uint64_t trxn_id                               = 0;
  pfcp_session_report_response msg_ies_container = {};
  msg.to_core_type(msg_ies_container);

  handle_receive_message_cb(msg, remote_endpoint, TASK_UPF_N4, error, trxn_id);
  if (!error) {
    // The report was answered, so there is no notification latch to re-arm.
    size_t pending = 0;
    bool was_dldr  = false;
    {
      std::lock_guard<std::mutex> lk(dldr_mutex_);
      was_dldr = dldr_trxn_.erase(trxn_id) > 0;
      pending  = dldr_trxn_.size();
    }
    if (was_dldr)
      Logger::upf_n4().debug(
          "DLDR trxn %" PRIu64 " answered, %zu DLDR(s) pending", trxn_id,
          pending);
    itti_n4_session_report_response* itti_msg =
        new itti_n4_session_report_response(TASK_UPF_N4, TASK_UPF_APP);
    itti_msg->pfcp_ies   = msg_ies_container;
    itti_msg->r_endpoint = remote_endpoint;
    itti_msg->trxn_id    = trxn_id;
    itti_msg->seid       = msg.get_seid();
    std::shared_ptr<itti_n4_session_report_response> i =
        std::shared_ptr<itti_n4_session_report_response>(itti_msg);
    int ret = itti_inst->send_msg(i);
    if (RETURNok != ret) {
      Logger::upf_n4().error(
          "Could not send ITTI message %s to task TASK_UPF_APP",
          i->get_msg_name());
    }
  }
  // else ignore ?
}

//------------------------------------------------------------------------------
void upf_n4::handle_receive_pfcp_msg(
    pfcp_msg& msg, const endpoint& remote_endpoint) {
  // Logger::upf_n4().trace( "handle_receive_pfcp_msg msg type %d length %d",
  // msg.get_message_type(), msg.get_message_length());
  switch (msg.get_message_type()) {
    case PFCP_ASSOCIATION_SETUP_RESPONSE:
      handle_receive_association_setup_response(msg, remote_endpoint);
      break;

    case PFCP_SESSION_ESTABLISHMENT_REQUEST:
      handle_receive_session_establishment_request(msg, remote_endpoint);
      break;

    case PFCP_SESSION_MODIFICATION_REQUEST:
      handle_receive_session_modification_request(msg, remote_endpoint);
      break;

    case PFCP_SESSION_DELETION_REQUEST:
      handle_receive_session_deletion_request(msg, remote_endpoint);
      break;

    case PFCP_SESSION_REPORT_RESPONSE:
      handle_receive_session_report_response(msg, remote_endpoint);
      break;

    case PFCP_HEARTBEAT_REQUEST:
      handle_receive_heartbeat_request(msg, remote_endpoint);
      break;

    case PFCP_HEARTBEAT_RESPONSE:
      handle_receive_heartbeat_response(msg, remote_endpoint);
      break;

    case PFCP_ASSOCIATION_SETUP_REQUEST:
      handle_receive_association_setup_request(msg, remote_endpoint);
      break;

    case PFCP_PFCP_PFD_MANAGEMENT_REQUEST:
    case PFCP_PFCP_PFD_MANAGEMENT_RESPONSE:
      //    case PFCP_ASSOCIATION_SETUP_REQUEST:
    case PFCP_ASSOCIATION_UPDATE_REQUEST:
    case PFCP_ASSOCIATION_UPDATE_RESPONSE:
    case PFCP_ASSOCIATION_RELEASE_REQUEST:
    case PFCP_ASSOCIATION_RELEASE_RESPONSE:
    case PFCP_VERSION_NOT_SUPPORTED_RESPONSE:
    case PFCP_NODE_REPORT_REQUEST:
    case PFCP_NODE_REPORT_RESPONSE:
    case PFCP_SESSION_SET_DELETION_REQUEST:
    case PFCP_SESSION_SET_DELETION_RESPONSE:
    case PFCP_SESSION_ESTABLISHMENT_RESPONSE:
    case PFCP_SESSION_MODIFICATION_RESPONSE:
    case PFCP_SESSION_DELETION_RESPONSE:
    case PFCP_SESSION_REPORT_REQUEST:
      Logger::upf_n4().info(
          "handle_receive_pfcp_msg msg %d length %d, not handled, discarded!",
          msg.get_message_type(), msg.get_message_length());
      break;
    default:
      Logger::upf_n4().info(
          "unhandled msg %d length %d, unknown, discarded!",
          msg.get_message_type(), msg.get_message_length());
  }
}

//------------------------------------------------------------------------------
void upf_n4::handle_itti_msg(itti_n4_session_establishment_response& msg) {
  send_n4_msg(msg);
}
//------------------------------------------------------------------------------
void upf_n4::handle_itti_msg(itti_n4_session_modification_response& msg) {
  send_n4_msg(msg);
}
//------------------------------------------------------------------------------
void upf_n4::handle_itti_msg(itti_n4_session_deletion_response& msg) {
  send_n4_msg(msg);
}
//------------------------------------------------------------------------------
void upf_n4::handle_itti_msg(itti_n4_session_report_request& msg) {
  if (msg.dl_report_origin) {
    // Record the transaction before sending, so that a fast response always
    // finds it.
    {
      std::lock_guard<std::mutex> lk(dldr_mutex_);
      dldr_trxn_[msg.trxn_id] = *msg.dl_report_origin;
    }
    // seid is the UP SEID.
    Logger::upf_n4().info(
        "Sending SESSION REPORT REQUEST (DLDR) seid " SEID_FMT " pdr %u",
        msg.dl_report_origin->up_seid, msg.dl_report_origin->pdr_id);
  }
  send_n4_msg(msg);
}
//------------------------------------------------------------------------------
// notify_ul_error -- the peer never answered a request we sent. Runs on
// TASK_UPF_N4, with trx_mutex_ released.
//
// For a Downlink Data Report, the notification latch that the report set
// (per PDR on the simple switch, per session on eBPF) is still set, so no
// new DL packet would report and the UE would not be paged again. Ask
// TASK_UPF_APP, which owns the rules, to re-arm the latch. A late response
// only causes one extra report, which the OAI SMF ignores while it is still
// paging the UE.
//------------------------------------------------------------------------------
void upf_n4::notify_ul_error(
    const pfcp::pfcp_procedure& p, const ::cause_value_e cause) {
  pfcp_l4_stack::notify_ul_error(p, cause);
  dl_data_report_origin dldr = {};
  {
    std::lock_guard<std::mutex> lk(dldr_mutex_);
    auto it = dldr_trxn_.find(p.trxn_id);
    if (it == dldr_trxn_.end()) return;
    dldr = it->second;
    dldr_trxn_.erase(it);
  }
  Logger::upf_n4().warn(
      "DLDR trxn %" PRIu64 " seid " SEID_FMT ": peer not responding, re-arming",
      p.trxn_id, dldr.up_seid);
  auto m = std::make_shared<itti_n4_dl_notify_rearm>(TASK_UPF_N4, TASK_UPF_APP);
  m->dl_report_origin = dldr;
  if (itti_inst->send_msg(m) != RETURNok) {
    Logger::upf_n4().error(
        "Could not send ITTI message %s to task TASK_UPF_APP",
        m->get_msg_name());
  }
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_association_setup_request& i) {
  send_request(i.r_endpoint, i.pfcp_ies, TASK_UPF_N4, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_association_setup_response& i) {
  send_response(i.r_endpoint, i.pfcp_ies, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_session_establishment_response& i) {
  send_response(i.r_endpoint, i.seid, i.pfcp_ies, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_session_modification_response& i) {
  send_response(i.r_endpoint, i.seid, i.pfcp_ies, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_session_deletion_response& i) {
  send_response(i.r_endpoint, i.seid, i.pfcp_ies, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::send_n4_msg(itti_n4_session_report_request& i) {
  send_request(i.r_endpoint, i.seid, i.pfcp_ies, TASK_UPF_N4, i.trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::start_association(const pfcp::node_id_t& node_id) {
  pfcp_associations::get_instance().add_peer_candidate_node(node_id);

  itti_n4_association_setup_request a(TASK_UPF_N4, TASK_UPF_N4);
  a.trxn_id = generate_trxn_id();

  pfcp::node_id_t this_node_id = {};
  if (upf_cfg.get_pfcp_node_id(this_node_id) == RETURNok) {
    a.pfcp_ies.set(this_node_id);
    pfcp::recovery_time_stamp_t r = {
        .recovery_time_stamp = (uint32_t) recovery_time_stamp};
    a.pfcp_ies.set(r);
    a.pfcp_ies.set(up_function_features);
    if (node_id.node_id_type == pfcp::NODE_ID_TYPE_IPV4_ADDRESS) {
      // a.l_endpoint =
      // endpoint(boost::asio::ip::address_v4(upf_cfg.n4.addr4), 0);
      a.r_endpoint = endpoint(node_id.u1.ipv4_address, pfcp::default_port);
      send_n4_msg(a);
    } else {
      Logger::upf_n4().warn("TODO start_association() node_id IPV6, FQDN!");
    }
  }
}
//------------------------------------------------------------------------------
session_report_enqueue_result upf_n4::enqueue_session_report_request(
    const pfcp::fseid_t& cp_fseid, const pfcp::pfcp_session_report_request& s,
    std::optional<dl_data_report_origin> dl_report_origin) {
  std::shared_ptr<pfcp_association> sa = {};
  if (!pfcp_associations::get_instance().get_association(cp_fseid, sa) || !sa) {
    Logger::upf_n4().warn(
        "Could not enqueue PFCP_SESSION_REPORT_REQUEST, cause association not "
        "found for cp_fseid " SEID_FMT,
        cp_fseid.seid);
    return session_report_enqueue_result::no_peer_address;
  }

  // An IPv4 Node ID is the peer address. For any other Node ID (FQDN or IPv6),
  // use the address the association came from (peer_addr).
  const pfcp::node_id_t& peer_node_id = sa->peer_node_id();
  endpoint r_endpoint                 = {};
  if (peer_node_id.node_id_type == pfcp::NODE_ID_TYPE_IPV4_ADDRESS) {
    r_endpoint = endpoint(peer_node_id.u1.ipv4_address, pfcp::default_port);
  } else if (sa->has_peer_addr) {
    r_endpoint = endpoint(sa->peer_addr, pfcp::default_port);
  } else {
    Logger::upf_n4().warn(
        "Could not enqueue PFCP_SESSION_REPORT_REQUEST for cp_fseid " SEID_FMT
        ", no address known for peer %s",
        cp_fseid.seid, peer_node_id.toString().c_str());
    return session_report_enqueue_result::no_peer_address;
  }

  // itti_inst is reset to null at shutdown (main.cpp), while DL threads may
  // still report.
  if (!itti_inst) {
    Logger::upf_n4().error(
        "Could not enqueue PFCP_SESSION_REPORT_REQUEST for cp_fseid " SEID_FMT
        ", ITTI is not up",
        cp_fseid.seid);
    return session_report_enqueue_result::itti_refused;
  }

  auto isrr = std::make_shared<itti_n4_session_report_request>(
      TASK_UPF_N4, TASK_UPF_N4);
  isrr->trxn_id          = generate_trxn_id();
  isrr->pfcp_ies         = s;
  isrr->seid             = cp_fseid.seid;
  isrr->r_endpoint       = r_endpoint;
  isrr->dl_report_origin = dl_report_origin;

  if (itti_inst->send_msg(isrr) != RETURNok) {
    Logger::upf_n4().error(
        "Could not enqueue PFCP_SESSION_REPORT_REQUEST to TASK_UPF_N4 for "
        "cp_fseid " SEID_FMT " (trxn_id %" PRIu64 ")",
        cp_fseid.seid, isrr->trxn_id);
    return session_report_enqueue_result::itti_refused;
  }

  Logger::upf_n4().debug(
      "Queued PFCP_SESSION_REPORT_REQUEST on TASK_UPF_N4, seid " SEID_FMT
      " (CP F-SEID) trxn_id %" PRIu64,
      isrr->seid, isrr->trxn_id);
  return session_report_enqueue_result::queued;
}
//------------------------------------------------------------------------------
void upf_n4::send_heartbeat_request(std::shared_ptr<pfcp_association>& a) {
  pfcp::pfcp_heartbeat_request h = {};
  pfcp::recovery_time_stamp_t r  = {
       .recovery_time_stamp = (uint32_t) recovery_time_stamp};
  h.set(r);

  pfcp::node_id_t& node_id = a->node_id;
  if (node_id.node_id_type == pfcp::NODE_ID_TYPE_IPV4_ADDRESS) {
    a->timer_heartbeat = itti_inst->timer_setup(
        5, 0, TASK_UPF_N4, TASK_UPF_N4_TIMEOUT_HEARTBEAT_REQUEST,
        a->hash_node_id);

    endpoint r_endpoint = endpoint(node_id.u1.ipv4_address, pfcp::default_port);
    a->trxn_id_heartbeat = generate_trxn_id();
    send_request(r_endpoint, h, TASK_UPF_N4, a->trxn_id_heartbeat);

  } else {
    Logger::upf_n4().warn("TODO send_heartbeat_request() node_id IPV6, FQDN!");
  }
}
//------------------------------------------------------------------------------
void upf_n4::send_heartbeat_response(
    const endpoint& r_endpoint, const uint64_t trxn_id) {
  pfcp::pfcp_heartbeat_response h = {};
  pfcp::recovery_time_stamp_t r   = {
        .recovery_time_stamp = (uint32_t) recovery_time_stamp};
  h.set(r);
  send_response(r_endpoint, h, trxn_id);
}
//------------------------------------------------------------------------------
void upf_n4::handle_receive(
    char* recv_buffer, const std::size_t bytes_transferred,
    const endpoint& remote_endpoint) {
  Logger::upf_n4().info("handle_receive(%d bytes)", bytes_transferred);
  // std::cout << string_to_hex(recv_buffer, bytes_transferred) << std::endl;
  std::istringstream iss(std::istringstream::binary);
  iss.rdbuf()->pubsetbuf(recv_buffer, bytes_transferred);
  pfcp_msg msg    = {};
  msg.remote_port = remote_endpoint.port();
  try {
    msg.load_from(iss);
    handle_receive_pfcp_msg(msg, remote_endpoint);
  } catch (pfcp_exception& e) {
    Logger::upf_n4().info("handle_receive exception %s", e.what());
  }
}
//------------------------------------------------------------------------------
void upf_n4::time_out_itti_event(const uint32_t timer_id) {
  bool handled = false;
  time_out_event(timer_id, TASK_UPF_N4, handled);
  if (!handled) {
    Logger::upf_n4().error("Timer %d not Found", timer_id);
  }
}

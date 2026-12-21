/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef FILE_UPF_CONFIG_HPP_SEEN
#define FILE_UPF_CONFIG_HPP_SEEN

#include <netinet/in.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>

#include <config_types.hpp>
#include <libconfig.h++>
#include <mutex>
#include <string>

#include "3gpp_23.003.h"
#include "3gpp_29.244.h"
#include "3gpp_29.510.h"
#include "DnnUpfInfoItem.h"
#include "Snssai.h"
#include "gtpv1u.hpp"
#include "logger.hpp"
#include "pfcp.hpp"
#include "sbi_helper.hpp"
#include "thread_sched.hpp"

constexpr auto UPF_CONFIG_OPTION_YES_STR = "Yes";
constexpr auto UPF_CONFIG_OPTION_NO_STR  = "No";

const oai::_3gpp::model::Snssai DEFAULT_SNSSAI{1};
const std::vector<oai::_3gpp::model::DnnUpfInfoItem> DEFAULT_DNN_LIST = {
    oai::_3gpp::model::DnnUpfInfoItem("default")};
using namespace libconfig;
using namespace oai::common::sbi;

namespace oai::config {
typedef struct interface_cfg_s {
  std::string if_name;
  struct in_addr addr4;
  struct in_addr network4;
  struct in6_addr addr6;
  unsigned int mtu;
  unsigned int port;
  oai::utils::thread_sched_params thread_rd_sched_params;
} interface_cfg_t;

typedef struct pdn_cfg_s {
  struct in_addr network_ipv4;
  uint32_t network_ipv4_be;
  uint32_t network_mask_ipv4;
  uint32_t network_mask_ipv4_be;
  int prefix_ipv4;
  struct in6_addr network_ipv6;
  int prefix_ipv6;
} pdn_cfg_t;

typedef struct itti_cfg_s {
  oai::utils::thread_sched_params itti_timer_sched_params;
  oai::utils::thread_sched_params n3_sched_params;
  oai::utils::thread_sched_params n4_sched_params;
  oai::utils::thread_sched_params upf_app_sched_params;
  oai::utils::thread_sched_params async_cmd_sched_params;
} itti_cfg_t;

// Non standart features
typedef struct nsf_cfg_s {
  bool bypass_ul_pfcp_rules;
} nsf_cfg_t;
class upf_config {
 public:
  /** @brief The lowest-numbered CPU of the container's own cpuset, kept for
   *  the control plane. It is whichever CPU the operator gave us first -- not
   *  CPU 0 of the machine, which the host may well keep for itself.
   *  -1 when there is only one CPU and nothing can be reserved. */
  static int reserved_control_cpu() {
    // One source of truth: datapath_cpus() excludes exactly this CPU, and the
    // two drifting apart would put the control plane on a datapath core.
    return udp_server::control_cpu();
  }

  /* Reader/writer lock for this configuration */
  std::mutex m_rw_lock;
  std::string pid_dir;
  unsigned int instance;
  std::string fqdn;
  spdlog::level::level_enum log_level;
  interface_cfg_t n3;
  interface_cfg_t n6;
  interface_cfg_t n4;
  itti_cfg_t itti;
  nsf_cfg_t nsf;

  std::string gateway;

  typedef struct nf_addr_s {
    struct in_addr ipv4_addr;
    unsigned int port;
    std::string api_version;
    std::string fqdn;
    std::string uri_root;
    unsigned int http_version;

  } nf_addr;

  bool enable_5g_features;
  bool enable_bpf_datapath;
  bool enable_eth_pdu;  // Ethernet PDU Sessions (3GPP TS 29.244)
  bool enable_fr;
  bool enable_qos;
  bool enable_urr;  // Usage Reporting Rules (3GPP TS 29.244)
  bool enable_bar;  // Buffering Action Rules (3GPP TS 29.244)
  bool enable_mar;  // Modify Access Rules (3GPP TS 29.244)
  bool enable_snat;

  std::vector<pdn_cfg_t> pdns;
  std::vector<pfcp::node_id_t> smfs;

  // Datapath configuration will be set from upf_datapath_configuration class
  uint32_t max_pdu_sessions;
  u_int16_t max_upf_interfaces;
  u_int16_t n3_rx_threads;  ///< UL GTP-U receive threads (SO_REUSEPORT)
  u_int16_t dl_rx_queues;   ///< DL tun receive queues (IFF_MULTI_QUEUE)
  bool tun_backpressure;    ///< set IFF_BACKPRESSURE on tun0
  u_int16_t qos_burst_ms;   ///< QER policer burst, in ms of its rate
  /// 0 polices the downlink, dropping whatever is over rate. Above 0 shapes it
  /// instead: a packet over rate waits for its slot, for at most this long,
  /// and is dropped only if its slot is further out than that.
  u_int16_t qos_shape_ms;
  /// The same for the uplink, and 0 by default on purpose: by the time a
  /// packet reaches the UPF the radio has already been spent, so holding it
  /// relieves nothing and only hides the loss from the sender.
  u_int16_t qos_shape_ul_ms;
  /// DL buffering while the UE is idle (paging). When off, packets that hit a
  /// BUFF (buffer) FAR are dropped. The bounds are finite and validated (0 is
  /// rejected).
  bool enable_dl_buffering;
  uint32_t dl_buffer_max_pkts_per_session;
  uint32_t dl_buffer_max_kib_per_session;
  uint32_t dl_buffer_max_pkts_total;
  uint32_t dl_buffer_max_kib_total;
  uint32_t dl_buffer_max_hold_ms;  ///< maximum hold time (ms): UPF-local bound;
                                   ///< not the DL Buffering Duration IE
                                   ///< (§8.2.29), which this UPF does not apply
  /// AF_XDP capture of buffered DL packets (eBPF datapath): one UMEM (the
  /// packet memory shared with the kernel) of xsk_frames_per_queue x
  /// xsk_frame_size per N6 RX queue, all of them together at most
  /// xsk_umem_max_mib_total.
  uint32_t xsk_frame_size;
  uint32_t xsk_frames_per_queue;
  uint32_t xsk_umem_max_mib_total;
  u_int16_t max_upf_redirect_interfaces;
  u_int16_t max_pdrs_per_pdu_session;
  u_int16_t max_fars_per_pdu_session;
  u_int16_t max_qers_per_pdu_session;
  u_int16_t max_qos_flows_per_pdu_session;
  u_int16_t max_urrs_per_pdu_session;
  u_int16_t max_bars_per_pdu_session;
  u_int16_t max_sdf_filters_per_pdu_session;
  u_int16_t max_sdf_filter_string_length;
  u_int16_t max_arp_entries;
  u_int16_t max_application_ids_per_session;
  u_int16_t max_traffic_endpoints_per_session;
  u_int16_t max_ethernet_packet_filters_per_session;
  u_int16_t max_redundant_transmission_params_per_session;

  bool register_nrf;
  struct in_addr remote_n6;
  upf_info_t upf_info;

  unsigned int http_version;
  uint32_t http_request_timeout;

  nf_addr smf_addr;
  sbi_interface nrf_addr;
  interface_cfg_t sbi;

  upf_config()
      : m_rw_lock(),
        pid_dir(),
        instance(0),
        fqdn(),
        n3(),
        n6(),
        gateway(),
        n4(),
        itti(),
        pdns(),
        smfs(),
        nsf(),
        nrf_addr() {
    // CPU placement comes from the container cpuset, never from a hardcoded
    // core number: the old default pinned every thread to the machine's CPU 0,
    // which fails with EINVAL as soon as the cpuset does not contain it.
    //
    // The control plane gets one of those CPUs to itself: the datapath are
    // SCHED_FIFO and udp_server::datapath_cpus() keeps them off this one. Left
    // to roam, an N4 thread queues behind a real-time thread at line rate,
    // stops answering PFCP heartbeats, and the SMF drops the association.
    // -1 when there is only one CPU: then nothing can be reserved.
    const int control_cpu               = reserved_control_cpu();
    itti.itti_timer_sched_params.cpu_id = control_cpu;
    itti.n3_sched_params.cpu_id         = control_cpu;
    itti.n4_sched_params.cpu_id         = control_cpu;
    itti.upf_app_sched_params.cpu_id    = control_cpu;
    itti.async_cmd_sched_params.cpu_id  = control_cpu;
    n4.thread_rd_sched_params.cpu_id    = control_cpu;
    // The N3 and N6 receive threads are the datapath: they are placed by
    // udp_server::datapath_cpus(), which excludes the control CPU.
    n3.thread_rd_sched_params.cpu_id            = -1;
    n6.thread_rd_sched_params.cpu_id            = -1;
    itti.itti_timer_sched_params.sched_priority = 85;
    itti.n3_sched_params.sched_priority         = 84;
    itti.n4_sched_params.sched_priority         = 84;
    itti.upf_app_sched_params.sched_priority    = 84;
    itti.async_cmd_sched_params.sched_priority  = 84;

    n3.thread_rd_sched_params.sched_priority = 98;
    n3.port                                  = gtpv1u::default_port;

    n6.thread_rd_sched_params.sched_priority = 98;

    n4.thread_rd_sched_params.sched_priority = 95;
    n4.port                                  = pfcp::default_port;

    enable_5g_features  = true;
    enable_bpf_datapath = false;
    enable_fr           = false;
    enable_eth_pdu      = false;
    enable_qos          = false;
    enable_urr          = false;
    enable_bar          = false;
    enable_mar          = false;
    enable_snat         = false;

    // Values from basic_nrf_config_ebpf.yaml
    max_upf_interfaces                            = 4;
    n3_rx_threads                                 = 1;
    dl_rx_queues                                  = 1;
    tun_backpressure                              = false;
    qos_burst_ms                                  = 400;
    qos_shape_ms                                  = 0;
    qos_shape_ul_ms                               = 0;
    enable_dl_buffering                           = false;
    dl_buffer_max_pkts_per_session                = 64;
    dl_buffer_max_kib_per_session                 = 128;
    dl_buffer_max_pkts_total                      = 16384;
    dl_buffer_max_kib_total                       = 32768;
    dl_buffer_max_hold_ms                         = 20000;
    xsk_frame_size                                = 4096;
    xsk_frames_per_queue                          = 2048;
    xsk_umem_max_mib_total                        = 256;
    max_upf_redirect_interfaces                   = 2;
    max_pdu_sessions                              = 1000;
    max_pdrs_per_pdu_session                      = 8;
    max_fars_per_pdu_session                      = 8;
    max_qers_per_pdu_session                      = 8;
    max_qos_flows_per_pdu_session                 = 8;
    max_urrs_per_pdu_session                      = 4;
    max_bars_per_pdu_session                      = 2;
    max_sdf_filters_per_pdu_session               = 8;
    max_sdf_filter_string_length                  = 512;
    max_arp_entries                               = 256;
    max_application_ids_per_session               = 8;
    max_traffic_endpoints_per_session             = 2;
    max_ethernet_packet_filters_per_session       = 4;
    max_redundant_transmission_params_per_session = 0;
    register_nrf                                  = false;
    upf_info                                      = {};

    log_level            = spdlog::level::debug;
    http_version         = 2;
    http_request_timeout = oai::common::sbi::kNfDefaultHttpRequestTimeout;
  };

  void lock() { m_rw_lock.lock(); };
  void unlock() { m_rw_lock.unlock(); };
  int execute();
  int get_pfcp_node_id(pfcp::node_id_t& node_id);
  int get_pfcp_fseid(pfcp::fseid_t& fseid);
};
}  // namespace oai::config

#endif /* FILE_UPF_CONFIG_HPP_SEEN */

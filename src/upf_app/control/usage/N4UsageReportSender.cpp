/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "N4UsageReportSender.h"

#include <cinttypes>

#include "UsageReportEncoder.h"
#include "common_root_types.h"
#include "logger.hpp"
#include "upf_n4.hpp"

extern oai::upf::app::upf_n4* upf_n4_inst;

namespace upf::usage {

//------------------------------------------------------------------------------
N4UsageReportSender::N4UsageReportSender(CpFseidLookup lookup)
    : lookup_(std::move(lookup)) {}

//------------------------------------------------------------------------------
void N4UsageReportSender::SendUsageReport(
    uint64_t seid, const model::UsageReport& report) {
  const auto cp_fseid = lookup_ ? lookup_(seid) : std::nullopt;
  if (!cp_fseid) {
    Logger::upf_n4().warn(
        "Usage report for unknown session " SEID_FMT " (URR %u) dropped", seid,
        report.urr_id);
    return;
  }
  Send(*cp_fseid, report);
}

//------------------------------------------------------------------------------
void N4UsageReportSender::Send(
    const pfcp::fseid_t& cp_fseid, const model::UsageReport& report,
    const std::optional<pfcp::query_urr_reference_t>& query_ref) {
  if (upf_n4_inst == nullptr) return;

  pfcp::pfcp_session_report_request request;
  pfcp::report_type_t type{};
  type.usar = 1;
  request.set(type);

  pfcp::usage_report_within_pfcp_session_report_request ie;
  EncodeUsageReport(report, ie);
  if (query_ref) ie.set(*query_ref);
  request.set(ie);

  Logger::upf_n4().info(
      "Usage report to CP SEID " SEID_FMT " URR %u UR-SEQN %u: UL %" PRIu64
      " B, DL %" PRIu64 " B",
      cp_fseid.seid, report.urr_id, report.ur_seqn,
      report.volume ? report.volume->uplink_bytes : uint64_t{0},
      report.volume ? report.volume->downlink_bytes : uint64_t{0});

  upf_n4_inst->send_n4_msg(cp_fseid, request);
}

}  // namespace upf::usage

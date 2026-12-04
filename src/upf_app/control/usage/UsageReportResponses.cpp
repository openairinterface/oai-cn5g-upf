/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "UsageReportResponses.h"

#include <algorithm>

#include "UsageReportEncoder.h"

namespace upf::usage {

//------------------------------------------------------------------------------
void AddToModificationResponse(
    const std::vector<model::UsageReport>& reports,
    const std::optional<pfcp::query_urr_reference_t>& query_ref,
    pfcp::pfcp_session_modification_response& resp,
    const ExtraReportSender& send_extra) {
  if (reports.empty()) return;

  pfcp::usage_report_within_pfcp_session_modification_response ie;
  EncodeUsageReport(reports.front(), ie);
  if (query_ref) ie.set(*query_ref);
  resp.usage_report = {true, ie};

  if (reports.size() == 1) return;

  pfcp::additional_usage_reports_information_t auri{};
  auri.auri = 0;
  auri.number_of_additional_usage_reports_value =
      static_cast<uint16_t>(std::min<size_t>(reports.size() - 1, 0x7fff));
  resp.additional_usage_reports_information = {true, auri};

  if (send_extra)
    for (size_t i = 1; i < reports.size(); ++i)
      send_extra(reports[i], query_ref);
}

//------------------------------------------------------------------------------
void AddToDeletionResponse(
    const std::vector<model::UsageReport>& reports,
    pfcp::pfcp_session_deletion_response& resp,
    const ExtraReportSender& send_extra) {
  if (reports.empty()) return;

  pfcp::usage_report_within_pfcp_session_deletion_response ie;
  EncodeUsageReport(reports.front(), ie);
  resp.usage_report = {true, ie};

  if (send_extra)
    for (size_t i = 1; i < reports.size(); ++i)
      send_extra(reports[i], std::nullopt);
}

}  // namespace upf::usage

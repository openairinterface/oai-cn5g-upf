/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include <gtest/gtest.h>

#include <vector>

#include "UsageReportResponses.h"

using upf::model::UsageReport;
using upf::usage::AddToDeletionResponse;
using upf::usage::AddToModificationResponse;

namespace {

UsageReport Report(uint32_t urr_id) {
  UsageReport r;
  r.urr_id        = urr_id;
  r.trigger.immer = 1;
  return r;
}

struct Extra {
  std::vector<uint32_t> urr_ids;
  std::vector<bool> had_ref;
  upf::usage::ExtraReportSender Sender() {
    return [this](const UsageReport& r, const auto& ref) {
      urr_ids.push_back(r.urr_id);
      had_ref.push_back(ref.has_value());
    };
  }
};

}  // namespace

TEST(UsageReportResponses, NoReportLeavesResponseUntouched) {
  pfcp::pfcp_session_modification_response resp;
  Extra extra;
  AddToModificationResponse({}, std::nullopt, resp, extra.Sender());
  EXPECT_FALSE(resp.usage_report.first);
  EXPECT_FALSE(resp.additional_usage_reports_information.first);
  EXPECT_TRUE(extra.urr_ids.empty());
}

TEST(UsageReportResponses, ModificationFirstInResponseRestAnnounced) {
  pfcp::pfcp_session_modification_response resp;
  pfcp::query_urr_reference_t ref{};
  ref.query_urr_reference = 42;
  Extra extra;
  AddToModificationResponse(
      {Report(1), Report(2), Report(3)}, ref, resp, extra.Sender());

  ASSERT_TRUE(resp.usage_report.first);
  EXPECT_EQ(resp.usage_report.second.urr_id.second.urr_id, 1u);
  ASSERT_TRUE(resp.usage_report.second.query_urr_reference.first);
  EXPECT_EQ(
      resp.usage_report.second.query_urr_reference.second.query_urr_reference,
      42u);

  ASSERT_TRUE(resp.additional_usage_reports_information.first);
  EXPECT_EQ(resp.additional_usage_reports_information.second.auri, 0);
  EXPECT_EQ(
      resp.additional_usage_reports_information.second
          .number_of_additional_usage_reports_value,
      2u);

  EXPECT_EQ(extra.urr_ids, (std::vector<uint32_t>{2, 3}));
  EXPECT_EQ(extra.had_ref, (std::vector<bool>{true, true}));
}

TEST(UsageReportResponses, SingleModificationReportHasNoAuri) {
  pfcp::pfcp_session_modification_response resp;
  Extra extra;
  AddToModificationResponse({Report(7)}, std::nullopt, resp, extra.Sender());
  ASSERT_TRUE(resp.usage_report.first);
  EXPECT_FALSE(resp.usage_report.second.query_urr_reference.first);
  EXPECT_FALSE(resp.additional_usage_reports_information.first);
  EXPECT_TRUE(extra.urr_ids.empty());
}

TEST(UsageReportResponses, DeletionFirstInResponseRestSent) {
  pfcp::pfcp_session_deletion_response resp;
  Extra extra;
  AddToDeletionResponse({Report(1), Report(2)}, resp, extra.Sender());
  ASSERT_TRUE(resp.usage_report.first);
  EXPECT_EQ(resp.usage_report.second.urr_id.second.urr_id, 1u);
  EXPECT_EQ(extra.urr_ids, (std::vector<uint32_t>{2}));
  EXPECT_EQ(extra.had_ref, (std::vector<bool>{false}));
}

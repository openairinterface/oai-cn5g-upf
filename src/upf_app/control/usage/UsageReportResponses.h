/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file UsageReportResponses.h
 * @brief Put Usage Reports in PFCP Session Modification / Deletion
 *        Responses (TS 29.244 §7.5.5, §7.5.7).
 *
 * The PFCP library holds one Usage Report IE per response. The first
 * report goes in the response; the others are handed to @p send_extra,
 * which sends each in a Session Report Request (§7.5.8). A Modification
 * Response then announces them with Additional Usage Reports Information
 * (§8.2.91: AURI = 0, number = count).
 */

#pragma once

#include <functional>
#include <optional>
#include <vector>

#include "model/UsageReport.h"
#include "msg_pfcp.hpp"

namespace upf::usage {

/// Sends one report outside the response, with the Query URR Reference
/// of the request if any.
using ExtraReportSender = std::function<void(
    const model::UsageReport&,
    const std::optional<pfcp::query_urr_reference_t>&)>;

/**
 * @brief Modification Response: removed URRs (TERMR) and Query URR /
 *        QAURR results (IMMER).
 * @param query_ref Query URR Reference of the request (§8.2.90), echoed
 *        in every report.
 */
void AddToModificationResponse(
    const std::vector<model::UsageReport>& reports,
    const std::optional<pfcp::query_urr_reference_t>& query_ref,
    pfcp::pfcp_session_modification_response& resp,
    const ExtraReportSender& send_extra);

/** @brief Deletion Response: final report of every URR (TERMR). */
void AddToDeletionResponse(
    const std::vector<model::UsageReport>& reports,
    pfcp::pfcp_session_deletion_response& resp,
    const ExtraReportSender& send_extra);

}  // namespace upf::usage

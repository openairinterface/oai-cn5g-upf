/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file N4UsageReportSender.h
 * @brief Sends triggered usage reports to the SMF in a PFCP Session Report
 *        Request (§7.5.8, Report Type USAR) over N4.
 *
 * The PFCP library holds one Usage Report IE per message, so each report
 * goes in its own Session Report Request.
 */

#pragma once

#include <functional>
#include <optional>

#include "3gpp_29.244.h"
#include "UsageReportingService.h"

namespace upf::usage {

class N4UsageReportSender final : public IUsageReportSink {
 public:
  /// Returns the CP F-SEID of the session with this UP SEID, if it exists.
  using CpFseidLookup =
      std::function<std::optional<pfcp::fseid_t>(uint64_t up_seid)>;

  explicit N4UsageReportSender(CpFseidLookup lookup);

  void SendUsageReport(
      uint64_t seid, const model::UsageReport& report) override;

 private:
  CpFseidLookup lookup_;
};

}  // namespace upf::usage

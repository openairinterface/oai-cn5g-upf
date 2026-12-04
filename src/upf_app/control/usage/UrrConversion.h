/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

/**
 * @file UrrConversion.h
 * @brief pfcp::pfcp_urr (the N4 session store) -> upf::model::Urr.
 *
 * pfcp::pfcp_urr still lives in simpleswitch/ although every flavour's N4
 * handling uses it; it moves to model/ with phase 3 of
 * docs/REFACTORING_PLAN.md. Until then this file is the only place in
 * control/usage that knows it.
 */

#pragma once

#include "model/Urr.h"

namespace pfcp {
class pfcp_urr;
}

namespace upf::usage {

/** @brief Convert a URR as stored after Create / Update URR. */
model::Urr ToModelUrr(const pfcp::pfcp_urr& urr);

}  // namespace upf::usage

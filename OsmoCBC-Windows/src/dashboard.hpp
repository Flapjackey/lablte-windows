// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "alert_link.hpp"
#include <string>

namespace cbc {
class Service;
std::string render_dashboard(Service& service, const std::optional<AlertOverview>& alerts, bool overview_only = false);
std::string render_alerts_dashboard();
}

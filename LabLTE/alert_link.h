#pragma once

#include "alert_wire.h"

namespace lablte {
struct AlertEndpoint {
    std::wstring host;
    alert_wire::Key key;
};

enum class AlertState { offline, connecting, connected, unreachable, rejected, invalid_response };

struct AlertResult {
    AlertState state;
    std::wstring text;
    std::uint64_t emission{};
};

AlertResult poll_alert(const AlertEndpoint& endpoint);
}

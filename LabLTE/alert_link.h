#pragma once

#include "alert_wire.h"
#include "pws_reference.h"

namespace lablte {
struct AlertEndpoint {
    std::wstring host;
    alert_wire::Key key;
    std::string client;
};

enum class AlertState { offline, connecting, connected, unreachable, rejected, invalid_response };

struct AlertResult {
    AlertState state;
    std::wstring text;
    std::uint64_t emission{};
    std::uint64_t job{};
    const offline_pws::Reference* reference{};
};

struct DiagnosticReport {
    std::uint64_t job{};
    char outcome{'-'};
};

AlertResult poll_alert(const AlertEndpoint& endpoint, DiagnosticReport report);
}

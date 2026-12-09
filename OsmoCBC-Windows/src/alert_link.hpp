// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <memory>
#include <cstdint>
#include <optional>
#include <string>

namespace httplib { class Server; struct Request; }

namespace cbc {
struct AlertOverview {
    bool listening{};
    bool connected{};
    bool polled{};
    std::string alert;
    std::size_t completed{};
    std::uint64_t emission{};
};

class AlertLink {
public:
    AlertLink();
    ~AlertLink();
    void setup(httplib::Server& server);
    std::optional<AlertOverview> overview(const httplib::Request& request) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}

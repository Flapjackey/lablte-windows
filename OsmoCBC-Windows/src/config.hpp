// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "protocol.hpp"
#include <filesystem>

namespace cbc {
enum class Mode { server, client, disabled };

struct Endpoint {
    std::vector<std::string> ips;
    std::uint16_t port{};
};

struct PeerConfig {
    std::string name;
    Protocol protocol{};
    Mode mode{Mode::disabled};
    Endpoint remote;
    std::uint16_t udp_port{};
};

struct Config {
    Endpoint ecbe{{"127.0.0.1"}, 12345};
    Endpoint vty{{"127.0.0.1"}, 4264};
    Endpoint cbsp{{"127.0.0.1"}, 48049};
    Endpoint sbcap{{"127.0.0.1"}, 29168};
    bool unknown_peers{};
    std::uint16_t sctp_udp_port{};
    std::vector<PeerConfig> peers;
};

Config read_config(const std::filesystem::path& path);
std::string render_config(const Config& config);
std::string_view protocol_name(Protocol protocol);
std::string_view mode_name(Mode mode);
}

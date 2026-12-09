// SPDX-License-Identifier: AGPL-3.0-or-later
#include "config.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace cbc {
namespace {
std::string canonical_ip(const std::string& value)
{
    for (const int family : {AF_INET, AF_INET6}) {
        std::array<unsigned char, 16> binary{};
        std::array<char, INET6_ADDRSTRLEN> text{};
        if (InetPtonA(family, value.c_str(), binary.data()) == 1 &&
            InetNtopA(family, binary.data(), text.data(), text.size()))
            return text.data();
    }
    throw std::invalid_argument("Invalid IP address " + value);
}

void add_ip(Endpoint& endpoint, const std::string& value, bool multiple)
{
    auto address = canonical_ip(value);
    if (!multiple)
        endpoint.ips.clear();
    if (std::ranges::find(endpoint.ips, address) == endpoint.ips.end())
        endpoint.ips.push_back(std::move(address));
    if (endpoint.ips.size() > 8)
        throw std::invalid_argument("An SCTP endpoint permits up to eight configured addresses");
}

std::uint16_t config_port(const std::string& value)
{
    const auto port = parse_id(value);
    if (!port)
        throw std::invalid_argument("Invalid port " + value);
    return *port;
}

Protocol config_protocol(const std::string& value)
{
    if (value == "cbsp") return Protocol::cbsp;
    if (value == "sbcap") return Protocol::sbcap;
    throw std::invalid_argument("Unknown peer protocol " + value);
}

Mode config_mode(const std::string& value)
{
    if (value == "server") return Mode::server;
    if (value == "client") return Mode::client;
    if (value == "disabled") return Mode::disabled;
    throw std::invalid_argument("Unknown peer mode " + value);
}

enum class Section { cbc, ecbe, vty, cbsp, sbcap, peer, logging };

struct Parser {
    Config config;
    Section section{Section::cbc};
    bool sbcap_address_set{};

    void line(const std::vector<std::string>& words)
    {
        const auto& key = words.front();
        if (words.size() == 1) {
            if (key == "cbc") { section = Section::cbc; return; }
            if (key == "ecbe") { section = Section::ecbe; return; }
            if (key == "vty" || key == "line") { section = Section::vty; return; }
            if (key == "cbsp") { section = Section::cbsp; return; }
            if (key == "sbcap") { section = Section::sbcap; return; }
        }
        if (key == "hostname")
            return;
        if (words.size() == 2 && key == "log" && words[1] == "stderr") {
            section = Section::logging;
            return;
        }
        if (words.size() == 2 && key == "line" && words[1] == "vty") {
            section = Section::vty;
            return;
        }
        if (section == Section::logging && key == "logging")
            return;
        if (words.size() == 2 && key == "unknown-peers") {
            if (words[1] != "accept" && words[1] != "reject")
                throw std::invalid_argument("unknown-peers requires accept or reject");
            config.unknown_peers = words[1] == "accept";
            return;
        }
        if (words.size() == 3 && key == "peer") {
            const auto protocol = config_protocol(words[1]);
            if (config.peers.size() == 64 ||
                std::ranges::any_of(config.peers, [&](const PeerConfig& peer) { return peer.name == words[2]; }))
                throw std::invalid_argument("Too many peers or duplicate peer name");
            config.peers.push_back(PeerConfig{words[2], protocol, Mode::disabled, {}, 0});
            section = Section::peer;
            return;
        }
        if (words.size() != 2)
            throw std::invalid_argument("Unknown configuration directive " + key);
        const auto& value = words[1];
        if (section == Section::peer) {
            auto& peer = config.peers.back();
            if (key == "mode") { peer.mode = config_mode(value); return; }
            if (key == "remote-ip") { add_ip(peer.remote, value, peer.protocol == Protocol::sbcap); return; }
            if (key == "remote-port") { peer.remote.port = config_port(value); return; }
            if (key == "remote-udp-port" && peer.protocol == Protocol::sbcap) {
                peer.udp_port = config_port(value);
                return;
            }
        }
        Endpoint* endpoint{};
        switch (section) {
        case Section::ecbe: endpoint = &config.ecbe; break;
        case Section::vty: endpoint = &config.vty; break;
        case Section::cbsp: endpoint = &config.cbsp; break;
        case Section::sbcap: endpoint = &config.sbcap; break;
        default: break;
        }
        if (section == Section::sbcap && key == "local-udp-port") {
            config.sctp_udp_port = config_port(value);
            return;
        }
        if (endpoint && (key == "local-ip" || (section == Section::vty && key == "bind"))) {
            if (section == Section::sbcap && !sbcap_address_set) {
                config.sbcap.ips.clear();
                sbcap_address_set = true;
            }
            add_ip(*endpoint, value, section == Section::sbcap);
            return;
        }
        if (endpoint && key == "local-port") {
            endpoint->port = config_port(value);
            return;
        }
        throw std::invalid_argument("Unknown configuration directive " + key);
    }

    Config finish()
    {
        if (!config.ecbe.port)
            throw std::invalid_argument("ECBE requires a nonzero port");
        for (auto& peer : config.peers) {
            if (peer.mode == Mode::disabled)
                continue;
            if (peer.remote.ips.empty())
                throw std::invalid_argument("Peer " + peer.name + " requires remote-ip");
            if (peer.mode == Mode::client && !peer.remote.port)
                peer.remote.port = peer.protocol == Protocol::cbsp ? 48049 : 29168;
            if (peer.mode == Mode::server &&
                !(peer.protocol == Protocol::cbsp ? config.cbsp.port : config.sbcap.port))
                throw std::invalid_argument("Listener disabled for peer " + peer.name);
            if (peer.udp_port && !config.sctp_udp_port)
                throw std::invalid_argument("remote-udp-port requires sbcap local-udp-port");
        }
        return std::move(config);
    }
};
}

Config read_config(const std::filesystem::path& path)
{
    std::ifstream input(path);
    if (!input)
        throw std::runtime_error("Unable to read configuration file");
    Parser parser;
    std::size_t line_no{};
    for (std::string line; std::getline(input, line);) {
        if (++line_no == 1 && line.starts_with("\xef\xbb\xbf"))
            line.erase(0, 3);
        if (const auto symbol = line.find_first_of("!#"); symbol != std::string::npos)
            line.resize(symbol);
        std::istringstream parts(line);
        std::vector<std::string> words;
        for (std::string word; parts >> word;)
            words.push_back(std::move(word));
        if (words.empty())
            continue;
        try {
            parser.line(words);
        } catch (const std::invalid_argument& error) {
            throw std::runtime_error("Configuration line " + std::to_string(line_no) + ": " + error.what());
        }
    }
    if (input.bad())
        throw std::runtime_error("Error reading configuration file");
    return parser.finish();
}

std::string_view protocol_name(Protocol protocol)
{
    return protocol == Protocol::cbsp ? "cbsp" : "sbcap";
}

std::string_view mode_name(Mode mode)
{
    switch (mode) {
    case Mode::server: return "server";
    case Mode::client: return "client";
    default: return "disabled";
    }
}

std::string render_config(const Config& config)
{
    std::ostringstream result;
    result << "cbc\n unknown-peers " << (config.unknown_peers ? "accept" : "reject") << '\n';
    const auto section = [&](std::string_view name, const Endpoint& endpoint) {
        result << ' ' << name << '\n';
        for (const auto& ip : endpoint.ips)
            result << "  local-ip " << ip << '\n';
        result << "  local-port " << endpoint.port << '\n';
    };
    section("ecbe", config.ecbe);
    section("vty", config.vty);
    section("cbsp", config.cbsp);
    section("sbcap", config.sbcap);
    if (config.sctp_udp_port)
        result << "  local-udp-port " << config.sctp_udp_port << '\n';
    for (const auto& peer : config.peers) {
        result << " peer " << protocol_name(peer.protocol) << ' ' << peer.name
               << "\n  mode " << mode_name(peer.mode) << '\n';
        for (const auto& ip : peer.remote.ips)
            result << "  remote-ip " << ip << '\n';
        if (peer.remote.port)
            result << "  remote-port " << peer.remote.port << '\n';
        if (peer.udp_port)
            result << "  remote-udp-port " << peer.udp_port << '\n';
    }
    return result.str();
}
}

// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "config.hpp"
#include <winsock2.h>
#include <stop_token>

struct socket;

namespace cbc {
class Winsock {
public:
    Winsock();
    ~Winsock();
    Winsock(const Winsock&) = delete;
    Winsock& operator=(const Winsock&) = delete;
};

class SctpRuntime {
public:
    SctpRuntime(std::uint16_t udp_port, bool loopback_only);
    ~SctpRuntime();
    SctpRuntime(const SctpRuntime&) = delete;
    SctpRuntime& operator=(const SctpRuntime&) = delete;
};

class Socket {
public:
    Socket() = default;
    ~Socket();
    Socket(Socket&& other) noexcept;
    Socket& operator=(Socket&& other) noexcept;

    static Socket listen(Protocol protocol, const Endpoint& local);
    static Socket connect(const PeerConfig& peer, std::stop_token stop);
    Socket accept(std::string& ip, std::uint16_t& port);
    void send(std::span<const std::uint8_t> data, std::stop_token stop);
    Bytes receive();
    explicit operator bool() const;

private:
    explicit Socket(SOCKET native);
    explicit Socket(struct ::socket* native);
    static Socket create(Protocol protocol, int family);
    void close() noexcept;

    SOCKET tcp_{INVALID_SOCKET};
    struct ::socket* sctp_{};
    Bytes fragments_;
};
}

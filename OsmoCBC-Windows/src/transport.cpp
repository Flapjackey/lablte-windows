// SPDX-License-Identifier: AGPL-3.0-or-later
#include "transport.hpp"

#include <ws2tcpip.h>
#include <usrsctp.h>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <utility>

extern "C" void osmo_sctp_configure_transport(int loopback, int udp_only);

namespace cbc {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr std::uint32_t sbcap_ppid = 24;

[[noreturn]] void network_error(const char* operation, int error)
{
    throw std::runtime_error(std::string(operation) + " (socket error " + std::to_string(error) + ")");
}

bool sctp_would_block()
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == WSAEWOULDBLOCK;
}

struct Address {
    sockaddr_storage storage{};
    int size{};
    const sockaddr* native() const { return reinterpret_cast<const sockaddr*>(&storage); }
    sockaddr* native() { return reinterpret_cast<sockaddr*>(&storage); }
    int family() const { return storage.ss_family; }
};

Address address(const std::string& ip, std::uint16_t port)
{
    Address value;
    auto* v4 = reinterpret_cast<sockaddr_in*>(&value.storage);
    if (InetPtonA(AF_INET, ip.c_str(), &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        value.size = sizeof(*v4);
    } else {
        auto* v6 = reinterpret_cast<sockaddr_in6*>(&value.storage);
        if (InetPtonA(AF_INET6, ip.c_str(), &v6->sin6_addr) != 1)
            throw std::invalid_argument("Invalid IP address " + ip);
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        value.size = sizeof(*v6);
    }
    return value;
}

struct AddressList {
    alignas(sockaddr_storage) std::array<char, 8 * sizeof(sockaddr_storage)> bytes{};
    int count{};
    int family{AF_INET};

    explicit AddressList(const Endpoint& endpoint)
    {
        if (endpoint.ips.empty() || endpoint.ips.size() > 8)
            throw std::invalid_argument("Invalid endpoint addresses");
        std::size_t offset{};
        for (const auto& ip : endpoint.ips) {
            const auto entry = address(ip, endpoint.port);
            std::memcpy(bytes.data() + offset, &entry.storage, entry.size);
            offset += static_cast<std::size_t>(entry.size);
            if (entry.family() == AF_INET6)
                family = AF_INET6;
            ++count;
        }
    }

    sockaddr* native() { return reinterpret_cast<sockaddr*>(bytes.data()); }
};

void describe_address(const sockaddr_storage& storage, std::string& ip, std::uint16_t& port)
{
    char name[INET6_ADDRSTRLEN]{};
    if (storage.ss_family == AF_INET6) {
        const auto& value = reinterpret_cast<const sockaddr_in6&>(storage);
        if (IN6_IS_ADDR_V4MAPPED(&value.sin6_addr))
            InetNtopA(AF_INET, const_cast<unsigned char*>(&value.sin6_addr.u.Byte[12]), name, sizeof(name));
        else
            InetNtopA(AF_INET6, const_cast<in6_addr*>(&value.sin6_addr), name, sizeof(name));
        port = ntohs(value.sin6_port);
    } else {
        const auto& value = reinterpret_cast<const sockaddr_in&>(storage);
        InetNtopA(AF_INET, const_cast<in_addr*>(&value.sin_addr), name, sizeof(name));
        port = ntohs(value.sin_port);
    }
    ip = name;
}

void ready_for_sctp(struct socket* socket)
{
    const int value = 1;
    if (usrsctp_set_non_blocking(socket, 1) != 0 ||
        usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_RECVRCVINFO, &value, sizeof(value)) != 0 ||
        usrsctp_setsockopt(socket, IPPROTO_SCTP, SCTP_NODELAY, &value, sizeof(value)) != 0)
        network_error("Configure SCTP socket", errno);
}
}

Winsock::Winsock()
{
    WSADATA data{};
    if (const auto error = WSAStartup(MAKEWORD(2, 2), &data))
        network_error("Initialize Winsock", error);
}

Winsock::~Winsock()
{
    WSACleanup();
}

SctpRuntime::SctpRuntime(std::uint16_t udp_port, bool loopback_only)
{
    if (!udp_port) {
        const auto check = ::socket(AF_INET, SOCK_RAW, IPPROTO_SCTP);
        if (check == INVALID_SOCKET)
            network_error("Raw SCTP requires an elevated Windows process", WSAGetLastError());
        closesocket(check);
    }
    osmo_sctp_configure_transport(loopback_only, udp_port != 0);
    usrsctp_init(udp_port, nullptr, nullptr);
    usrsctp_sysctl_set_sctp_asconf_enable(0);
    usrsctp_sysctl_set_sctp_ecn_enable(0);
}

SctpRuntime::~SctpRuntime()
{
    const auto deadline = Clock::now() + 2s;
    while (usrsctp_finish() != 0 && Clock::now() < deadline)
        std::this_thread::sleep_for(20ms);
}

Socket::Socket(SOCKET native) : tcp_(native) {}
Socket::Socket(struct socket* native) : sctp_(native) {}
Socket::~Socket() { close(); }
Socket::Socket(Socket&& other) noexcept { *this = std::move(other); }

Socket& Socket::operator=(Socket&& other) noexcept
{
    if (this != &other) {
        close();
        tcp_ = std::exchange(other.tcp_, INVALID_SOCKET);
        sctp_ = std::exchange(other.sctp_, nullptr);
        fragments_ = std::move(other.fragments_);
    }
    return *this;
}

void Socket::close() noexcept
{
    if (tcp_ != INVALID_SOCKET)
        closesocket(std::exchange(tcp_, INVALID_SOCKET));
    if (sctp_)
        usrsctp_close(std::exchange(sctp_, nullptr));
}

Socket::operator bool() const
{
    return tcp_ != INVALID_SOCKET || sctp_;
}

Socket Socket::create(Protocol protocol, int family)
{
    if (protocol == Protocol::sbcap) {
        Socket result(usrsctp_socket(family, SOCK_STREAM, IPPROTO_SCTP, nullptr, nullptr, 0, nullptr));
        if (!result)
            network_error("Create SCTP socket", errno);
        ready_for_sctp(result.sctp_);
        return result;
    }
    Socket result(::socket(family, SOCK_STREAM, IPPROTO_TCP));
    if (!result)
        network_error("Create TCP socket", WSAGetLastError());
    u_long nonblocking = 1;
    if (ioctlsocket(result.tcp_, FIONBIO, &nonblocking) != 0)
        network_error("Set TCP nonblocking mode", WSAGetLastError());
    return result;
}

Socket Socket::listen(Protocol protocol, const Endpoint& local)
{
    AddressList addresses(local);
    auto result = create(protocol, addresses.family);
    if (protocol == Protocol::sbcap) {
        if (usrsctp_bindx(result.sctp_, addresses.native(), addresses.count, SCTP_BINDX_ADD_ADDR) != 0 ||
            usrsctp_listen(result.sctp_, 32) != 0)
            network_error("Bind/listen SCTP port", errno);
    } else {
        const auto addr = address(local.ips.front(), local.port);
        const BOOL exclusive = TRUE;
        if (setsockopt(result.tcp_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0 ||
            ::bind(result.tcp_, addr.native(), addr.size) != 0 ||
            ::listen(result.tcp_, 32) != 0)
            network_error("Bind/listen TCP port", WSAGetLastError());
    }
    return result;
}

Socket Socket::connect(const PeerConfig& peer, std::stop_token stop)
{
    AddressList addresses(peer.remote);
    auto result = create(peer.protocol, addresses.family);
    const auto deadline = Clock::now() + 4s;
    if (result.sctp_) {
        if (peer.udp_port) {
            sctp_udpencaps encaps{};
            encaps.sue_address.ss_family = static_cast<ADDRESS_FAMILY>(addresses.family);
            encaps.sue_port = htons(peer.udp_port);
            if (usrsctp_setsockopt(result.sctp_, IPPROTO_SCTP, SCTP_REMOTE_UDP_ENCAPS_PORT, &encaps, sizeof(encaps)) != 0)
                network_error("Configure SCTP UDP encapsulation", errno);
        }
        const auto rc = usrsctp_connectx(result.sctp_, addresses.native(), addresses.count, nullptr);
        if (rc != 0 && errno != EINPROGRESS && errno != WSAEINPROGRESS && !sctp_would_block())
            network_error("Connect SCTP", errno);
        while (!stop.stop_requested() && Clock::now() < deadline) {
            sctp_status status{};
            socklen_t size = sizeof(status);
            if (usrsctp_getsockopt(result.sctp_, IPPROTO_SCTP, SCTP_STATUS, &status, &size) == 0 &&
                status.sstat_state == SCTP_ESTABLISHED)
                return result;
            std::this_thread::sleep_for(20ms);
        }
    } else {
        const auto addr = address(peer.remote.ips.front(), peer.remote.port);
        if (::connect(result.tcp_, addr.native(), addr.size) == 0)
            return result;
        if (const auto error = WSAGetLastError(); error != WSAEWOULDBLOCK)
            network_error("Connect TCP", error);
        while (!stop.stop_requested() && Clock::now() < deadline) {
            fd_set write{};
            fd_set failed{};
            FD_SET(result.tcp_, &write);
            FD_SET(result.tcp_, &failed);
            timeval interval{0, 50000};
            const auto rc = select(0, nullptr, &write, &failed, &interval);
            if (rc == SOCKET_ERROR)
                network_error("Wait for TCP connection", WSAGetLastError());
            if (rc > 0) {
                int error{};
                int length = sizeof(error);
                if (getsockopt(result.tcp_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) != 0)
                    network_error("Read TCP connection status", WSAGetLastError());
                if (error || FD_ISSET(result.tcp_, &failed))
                    network_error("Connect TCP", error);
                return result;
            }
        }
    }
    throw std::runtime_error("Connection did not complete");
}

Socket Socket::accept(std::string& ip, std::uint16_t& port)
{
    sockaddr_storage remote{};
    if (sctp_) {
        socklen_t size = sizeof(remote);
        Socket result(usrsctp_accept(sctp_, reinterpret_cast<sockaddr*>(&remote), &size));
        if (!result) {
            if (sctp_would_block())
                return {};
            network_error("Accept SCTP", errno);
        }
        ready_for_sctp(result.sctp_);
        describe_address(remote, ip, port);
        return result;
    }
    int size = sizeof(remote);
    Socket result(::accept(tcp_, reinterpret_cast<sockaddr*>(&remote), &size));
    if (!result) {
        if (WSAGetLastError() == WSAEWOULDBLOCK)
            return {};
        network_error("Accept TCP", WSAGetLastError());
    }
    u_long nonblocking = 1;
    if (ioctlsocket(result.tcp_, FIONBIO, &nonblocking) != 0)
        network_error("Set accepted TCP socket nonblocking", WSAGetLastError());
    describe_address(remote, ip, port);
    return result;
}

void Socket::send(std::span<const std::uint8_t> data, std::stop_token stop)
{
    const auto deadline = Clock::now() + 2s;
    while (!stop.stop_requested() && Clock::now() < deadline && !data.empty()) {
        if (sctp_) {
            sctp_sndinfo info{};
            info.snd_ppid = htonl(sbcap_ppid);
            const auto count = usrsctp_sendv(sctp_, data.data(), data.size(), nullptr, 0,
                                             &info, sizeof(info), SCTP_SENDV_SNDINFO, 0);
            if (count == static_cast<ssize_t>(data.size()))
                return;
            if (count >= 0 || !sctp_would_block())
                network_error("Send SCTP message", errno);
        } else {
            const auto count = ::send(tcp_, reinterpret_cast<const char*>(data.data()), static_cast<int>(data.size()), 0);
            if (count > 0) {
                data = data.subspan(static_cast<std::size_t>(count));
                continue;
            }
            if (count == 0 || WSAGetLastError() != WSAEWOULDBLOCK)
                network_error("Send TCP data", WSAGetLastError());
        }
        std::this_thread::sleep_for(10ms);
    }
    if (!data.empty())
        throw std::runtime_error("Socket send timed out");
}

Bytes Socket::receive()
{
    std::array<std::uint8_t, 8192> buffer;
    if (sctp_) {
        sctp_rcvinfo info{};
        socklen_t length = sizeof(info);
        unsigned type{};
        int flags{};
        const auto count = usrsctp_recvv(sctp_, buffer.data(), buffer.size(), nullptr, nullptr,
                                         &info, &length, &type, &flags);
        if (count < 0 && sctp_would_block())
            return {};
        if (count <= 0)
            network_error("SCTP connection closed", count == 0 ? 0 : errno);
        if ((flags & MSG_NOTIFICATION) != 0)
            return {};
        if (type != SCTP_RECVV_RCVINFO || ntohl(info.rcv_ppid) != sbcap_ppid)
            throw std::runtime_error("Unexpected SCTP payload protocol ID");
        if (fragments_.size() + static_cast<std::size_t>(count) > max_pdu_size)
            throw std::runtime_error("SBc-AP message exceeds the PDU limit");
        fragments_.insert(fragments_.end(), buffer.begin(), buffer.begin() + count);
        if ((flags & MSG_EOR) != 0)
            return std::exchange(fragments_, {});
        return {};
    }
    const auto count = recv(tcp_, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
    if (count < 0 && WSAGetLastError() == WSAEWOULDBLOCK)
        return {};
    if (count <= 0)
        network_error("TCP connection closed", count == 0 ? 0 : WSAGetLastError());
    return Bytes(buffer.begin(), buffer.begin() + count);
}
}

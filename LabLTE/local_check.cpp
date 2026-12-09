#include "local_check.h"

#include <ws2tcpip.h>
#include <string_view>

namespace lablte {
namespace {
constexpr std::string_view response =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "Cache-Control: no-store\r\n"
    "Content-Length: 32\r\n"
    "Connection: close\r\n\r\n"
    "LabLTE local data connection OK\n";

bool nonblocking(SOCKET socket)
{
    unsigned long mode = 1;
    return ioctlsocket(socket, FIONBIO, &mode) == 0;
}
}

LocalCheck::~LocalCheck()
{
    stop();
}

int LocalCheck::start(const char* address, unsigned short port)
{
    stop();
    WSADATA data{};
    const int init_error = WSAStartup(MAKEWORD(2, 2), &data);
    if (init_error) return init_error;
    winsock_ = true;

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(port);
    if (inet_pton(AF_INET, address, &local.sin_addr) != 1) {
        stop();
        return WSAEINVAL;
    }

    listener_ = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    const BOOL exclusive = TRUE;
    if (listener_ == INVALID_SOCKET ||
        setsockopt(listener_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) ||
        bind(listener_, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) ||
        listen(listener_, 8) || !nonblocking(listener_)) {
        const int error = WSAGetLastError();
        stop();
        return error;
    }
    return 0;
}

void LocalCheck::close_client()
{
    if (client_ != INVALID_SOCKET) closesocket(client_);
    client_ = INVALID_SOCKET;
    peer_.clear();
    request_.clear();
    sent_ = 0;
}

void LocalCheck::stop()
{
    close_client();
    if (listener_ != INVALID_SOCKET) closesocket(listener_);
    listener_ = INVALID_SOCKET;
    if (winsock_) WSACleanup();
    winsock_ = false;
}

std::string LocalCheck::tick(const std::function<bool(const std::string&)>& registered)
{
    if (listener_ == INVALID_SOCKET) return {};
    if (client_ != INVALID_SOCKET && GetTickCount64() >= deadline_) close_client();
    if (client_ == INVALID_SOCKET) {
        sockaddr_in remote{};
        int size = sizeof(remote);
        client_ = accept(listener_, reinterpret_cast<sockaddr*>(&remote), &size);
        if (client_ == INVALID_SOCKET) return {};
        char address[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &remote.sin_addr, address, sizeof(address)) ||
            !registered(address) || !nonblocking(client_)) {
            close_client();
            return {};
        }
        peer_ = address;
        deadline_ = GetTickCount64() + 2500;
    }

    if (sent_ == 0 && request_.find("\r\n\r\n") == std::string::npos) {
        char buffer[2048];
        const int bytes = recv(client_, buffer, sizeof(buffer), 0);
        if (bytes == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) return {};
        if (bytes <= 0 || request_.size() + static_cast<size_t>(bytes) > 8192) {
            close_client();
            return {};
        }
        request_.append(buffer, bytes);
        if (request_.find("\r\n\r\n") == std::string::npos) return {};
        if (request_.compare(0, 4, "GET ") != 0) {
            close_client();
            return {};
        }
    }

    const int bytes = send(client_, response.data() + sent_, static_cast<int>(response.size() - sent_), 0);
    if (bytes == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) return {};
    if (bytes <= 0) {
        close_client();
        return {};
    }
    sent_ += static_cast<size_t>(bytes);
    if (sent_ != response.size()) return {};

    auto peer = peer_;
    shutdown(client_, SD_SEND);
    close_client();
    return peer;
}
}

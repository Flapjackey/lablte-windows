// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsran/common/windows_sctp_udp.h"
#include <array>
#include <cerrno>
#include <chrono>
#include <mutex>
#include <vector>

namespace srsran {

struct windows_sctp_udp::stack_context {
  std::mutex mutex;
  bool initialized = false;
  unsigned active = 0;
  std::chrono::steady_clock::time_point last_tick;
  // SCTP may hold an address until closing timers finish.
  std::vector<std::unique_ptr<peer>> retired_peers;
};

windows_sctp_udp::stack_context& windows_sctp_udp::stack()
{
  static stack_context context;
  return context;
}

windows_sctp_udp::~windows_sctp_udp()
{
  close();
}

int windows_sctp_udp::open(const sockaddr_in& bind_address)
{
  if (udp != INVALID_SOCKET) {
    return WSAEALREADY;
  }
  udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (udp == INVALID_SOCKET) {
    return WSAGetLastError();
  }
  u_long nonblocking = 1;
  const int exclusive = 1;
  if (setsockopt(udp, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                 reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) == SOCKET_ERROR ||
      bind(udp, reinterpret_cast<const sockaddr*>(&bind_address), sizeof(bind_address)) == SOCKET_ERROR ||
      ioctlsocket(udp, FIONBIO, &nonblocking) == SOCKET_ERROR) {
    const int error = WSAGetLastError();
    closesocket(udp);
    udp = INVALID_SOCKET;
    return error;
  }
  auto& state = stack();
  std::lock_guard<std::mutex> lock(state.mutex);
  if (!state.initialized) {
    usrsctp_init_nothreads(0, transmit, nullptr);
    state.last_tick = std::chrono::steady_clock::now();
    state.initialized = true;
  }
  ++state.active;
  return 0;
}

void* windows_sctp_udp::register_peer(const sockaddr_in& address)
{
  const auto key = std::make_pair(address.sin_addr.s_addr, address.sin_port);
  auto existing = peers.find(key);
  if (existing != peers.end()) {
    return existing->second.get();
  }
  // usrsctp keeps the registered pointer for the lifetime of an association.
  constexpr size_t max_peers = 256;
  if (peers.size() >= max_peers) {
    return nullptr;
  }
  auto& endpoint = peers.emplace(key, std::make_unique<peer>(udp, address)).first->second;
  usrsctp_register_address(endpoint.get());
  return endpoint.get();
}

int windows_sctp_udp::transmit(void* endpoint, void* data, size_t size, uint8_t, uint8_t)
{
  const auto& remote = *static_cast<const peer*>(endpoint);
  const SOCKET socket = remote.udp.load();
  if (socket == INVALID_SOCKET) {
    return ENOTCONN;
  }
  const int sent = sendto(socket, static_cast<const char*>(data), static_cast<int>(size), 0,
                          reinterpret_cast<const sockaddr*>(&remote.address), sizeof(remote.address));
  if (sent == static_cast<int>(size)) {
    return 0;
  }
  return WSAGetLastError() == WSAEWOULDBLOCK ? EWOULDBLOCK : EIO;
}

int windows_sctp_udp::poll()
{
  // Bound the amount of work per wakeup so S11 and NAS timers are serviced as well.
  for (unsigned packet = 0; packet < 64; ++packet) {
    std::array<char, 65536> datagram;
    sockaddr_in remote{};
    int remote_size = sizeof(remote);
    const int size = recvfrom(udp, datagram.data(), datagram.size(), 0,
                              reinterpret_cast<sockaddr*>(&remote), &remote_size);
    if (size == SOCKET_ERROR) {
      const int error = WSAGetLastError();
      if (error != WSAEWOULDBLOCK && error != WSAECONNRESET) {
        return error;
      }
      break;
    }
    if (size >= 16) {
      if (void* endpoint = register_peer(remote)) {
        usrsctp_conninput(endpoint, datagram.data(), size, 0);
      }
    }
  }
  auto& state = stack();
  std::lock_guard<std::mutex> lock(state.mutex);
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - state.last_tick);
  if (elapsed.count() > 0) {
    usrsctp_handle_timers(static_cast<uint32_t>(elapsed.count()));
    state.last_tick += elapsed;
  }
  return 0;
}

void windows_sctp_udp::close()
{
  if (udp == INVALID_SOCKET) {
    return;
  }
  auto& state = stack();
  std::lock_guard<std::mutex> lock(state.mutex);
  for (auto& entry : peers) {
    usrsctp_deregister_address(entry.second.get());
    entry.second->udp = INVALID_SOCKET;
    state.retired_peers.push_back(std::move(entry.second));
  }
  if (--state.active == 0) {
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
      if (usrsctp_finish() == 0) {
        state.initialized = false;
        state.retired_peers.clear();
        break;
      }
      usrsctp_handle_timers(100);
    }
  }
  peers.clear();
  closesocket(udp);
  udp = INVALID_SOCKET;
}

} // namespace srsran

// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_WINDOWS_SCTP_UDP_H
#define SRSRAN_WINDOWS_SCTP_UDP_H

#include "srsran/support/sctp_headers.h"
#include <atomic>
#include <map>
#include <memory>
#include <utility>

namespace srsran {

constexpr uint16_t sctp_udp_port = 9899;

// Owns a UDP endpoint in the shared userspace SCTP stack.
// The caller closes all SCTP sockets before closing this transport.
class windows_sctp_udp
{
public:
  windows_sctp_udp() = default;
  ~windows_sctp_udp();
  windows_sctp_udp(const windows_sctp_udp&) = delete;
  windows_sctp_udp& operator=(const windows_sctp_udp&) = delete;

  int open(const sockaddr_in& bind_address);
  void close();
  int poll();
  void* register_peer(const sockaddr_in& address);
  SOCKET native_socket() const { return udp; }

private:
  struct peer {
    peer(SOCKET socket, const sockaddr_in& endpoint) : udp(socket), address(endpoint) {}
    std::atomic<SOCKET> udp;
    sockaddr_in address;
  };
  struct stack_context;
  static stack_context& stack();
  static int transmit(void* endpoint, void* data, size_t size, uint8_t, uint8_t);
  SOCKET udp = INVALID_SOCKET;
  std::map<std::pair<uint32_t, uint16_t>, std::unique_ptr<peer>> peers;
};

} // namespace srsran

#endif

// SPDX-License-Identifier: AGPL-3.0-or-later

#include "ipv4_udp_fixture.h"
#include "srsepc/hdr/spgw/windows_sgi.h"
#include <array>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

constexpr char payload[] = "srsEPC SGi verification";
constexpr uint16_t peer_port = 35486;

bool exchange_datagram(srsepc::windows_sgi& adapter, SOCKET host, sockaddr_in& local, sockaddr_in& peer)
{
  if (bind(host, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR ||
      connect(host, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)) == SOCKET_ERROR) {
    return false;
  }
  const DWORD timeout = 2000;
  if (setsockopt(host, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == SOCKET_ERROR ||
      send(host, payload, sizeof(payload), 0) != sizeof(payload)) {
    return false;
  }

  const ULONGLONG deadline = GetTickCount64() + timeout;
  std::array<uint8_t, 1500> packet{};
  size_t size = 0;
  size_t ip_header_size = 0;
  bool matched = false;
  while (GetTickCount64() < deadline) {
    const DWORD result = adapter.receive(packet.data(), packet.size(), size);
    if (result == ERROR_NO_MORE_ITEMS) {
      WaitForSingleObject(adapter.read_event(), 20);
      continue;
    }
    if (result != ERROR_SUCCESS) {
      std::fprintf(stderr, "FAIL: read SGi packet (Windows error %lu)\n", static_cast<unsigned long>(result));
      return false;
    }
    ip_header_size = (packet[0] & 0x0f) * 4;
    if (size >= 20 && (packet[0] >> 4) == 4 && ip_header_size >= 20 &&
        size == ip_header_size + 8 + sizeof(payload) && packet[9] == IPPROTO_UDP &&
        std::memcmp(&packet[16], &peer.sin_addr.s_addr, 4) == 0 &&
        std::memcmp(&packet[ip_header_size + 2], &peer.sin_port, 2) == 0 &&
        std::memcmp(&packet[ip_header_size + 8], payload, sizeof(payload)) == 0) {
      matched = true;
      break;
    }
  }
  if (!matched) {
    return false;
  }
  std::puts("PASS: capture a UDP datagram sent by Windows through the SGi interface");

  epc_test::reverse_udp_packet(packet.data(), ip_header_size);

  char received[sizeof(payload)]{};
  return adapter.send(packet.data(), size) == ERROR_SUCCESS &&
         recv(host, received, sizeof(received), 0) == sizeof(received) &&
         std::memcmp(received, payload, sizeof(payload)) == 0;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
  if (argc != 2) {
    std::fputs("Usage: windows_sgi_smoke_test <absolute wintun.dll path>\n", stderr);
    return 2;
  }

  WSADATA winsock{};
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
    return 1;
  }
  sockaddr_in local{}, peer{};
  local.sin_family = peer.sin_family = AF_INET;
  inet_pton(AF_INET, "198.18.143.1", &local.sin_addr);
  inet_pton(AF_INET, "198.18.143.2", &peer.sin_addr);
  peer.sin_port = htons(peer_port);
  const std::wstring name = L"srsEPC-verify-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());

  srsepc::windows_sgi adapter;
  const DWORD status = adapter.open(argv[1], name.c_str(), local.sin_addr, 30);
  if (status != ERROR_SUCCESS) {
    std::fprintf(stderr, "FAIL: create temporary SGi adapter (Windows error %lu)\n", static_cast<unsigned long>(status));
    WSACleanup();
    return 1;
  }
  std::puts("PASS: create temporary Wintun SGi adapter and assign its IPv4 address");

  const SOCKET host = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  const bool passed = host != INVALID_SOCKET && exchange_datagram(adapter, host, local, peer);
  if (host != INVALID_SOCKET) {
    closesocket(host);
  }
  adapter.close();
  WSACleanup();
  if (!passed) {
    std::fputs("FAIL: complete the UDP packet round trip through SGi\n", stderr);
    return 1;
  }
  std::puts("PASS: inject the return datagram from SGi and receive it in Winsock");
  return 0;
}

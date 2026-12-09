// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/spgw/spgw.h"
#include "srsepc/hdr/spgw/windows_s11.h"
#include "srsran/adt/scope_exit.h"
#include "srsran/upper/gtpu.h"
#include <cstdio>

namespace {

constexpr uint64_t test_imsi = 1001000000001;

bool exchange(SOCKET endpoint, const srsran::gtpc_pdu& request, srsran::gtpc_pdu& response)
{
  return send(endpoint, reinterpret_cast<const char*>(&request), sizeof(request), 0) == sizeof(request) &&
         recv(endpoint, reinterpret_cast<char*>(&response), sizeof(response), 0) == sizeof(response);
}

bool test_session(srsepc::windows_s11& channel, uint32_t enb_address)
{
  const SOCKET mme = channel.mme_socket();
  const DWORD timeout = 2000;
  if (setsockopt(mme, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == SOCKET_ERROR) {
    return false;
  }
  srsran::gtpc_pdu create{}, reply{};
  create.header.version = srsran::GTPC_V2;
  create.header.type = srsran::GTPC_MSG_TYPE_CREATE_SESSION_REQUEST;
  create.choice.create_session_request.imsi_present = true;
  create.choice.create_session_request.imsi = test_imsi;
  create.choice.create_session_request.sender_f_teid.teid = 0x1234;
  if (!exchange(mme, create, reply) || reply.header.type != srsran::GTPC_MSG_TYPE_CREATE_SESSION_RESPONSE ||
      reply.header.teid != 0x1234 || reply.choice.create_session_response.cause.cause_value != srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED) {
    return false;
  }
  const auto session = reply.choice.create_session_response;
  in_addr expected_ip{};
  inet_pton(AF_INET, "198.18.143.2", &expected_ip);
  if (!session.paa_present || session.paa.ipv4 != expected_ip.s_addr ||
      session.eps_bearer_context_created.ebi != 5 || session.sender_f_teid.teid == 0) {
    return false;
  }
  std::puts("PASS: native SPGW accepts Create Session, allocates a UE IPv4 address and assigns TEIDs");

  srsran::gtpc_pdu modify{};
  modify.header.version = srsran::GTPC_V2;
  modify.header.type = srsran::GTPC_MSG_TYPE_MODIFY_BEARER_REQUEST;
  modify.header.teid_present = true;
  modify.header.teid = session.sender_f_teid.teid;
  auto& bear = modify.choice.modify_bearer_request.eps_bearer_context_to_modify;
  bear.ebi = 5;
  bear.s1_u_enb_f_teid.ipv4 = enb_address;
  bear.s1_u_enb_f_teid.teid = 0x7890;
  if (!exchange(mme, modify, reply) || reply.header.type != srsran::GTPC_MSG_TYPE_MODIFY_BEARER_RESPONSE ||
      reply.choice.modify_bearer_response.cause.cause_value != srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED) {
    return false;
  }
  std::puts("PASS: native SPGW installs the S1-U bearer from the Modify Bearer Request");

  const SOCKET enb = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  const SOCKET host = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  auto socket_cleanup = srsran::make_scope_exit([&]() {
    if (enb != INVALID_SOCKET) { closesocket(enb); }
    if (host != INVALID_SOCKET) { closesocket(host); }
  });
  sockaddr_in enb_socket{}, host_socket{}, ue_socket{};
  enb_socket.sin_family = host_socket.sin_family = ue_socket.sin_family = AF_INET;
  enb_socket.sin_addr.s_addr = enb_address;
  enb_socket.sin_port = htons(srsepc::GTPU_RX_PORT);
  inet_pton(AF_INET, "198.18.143.1", &host_socket.sin_addr);
  ue_socket.sin_addr = expected_ip;
  ue_socket.sin_port = htons(34567);
  const char payload[] = "srsEPC SPGW downlink";
  if (enb == INVALID_SOCKET || host == INVALID_SOCKET ||
      setsockopt(enb, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == SOCKET_ERROR ||
      bind(enb, reinterpret_cast<const sockaddr*>(&enb_socket), sizeof(enb_socket)) == SOCKET_ERROR ||
      bind(host, reinterpret_cast<const sockaddr*>(&host_socket), sizeof(host_socket)) == SOCKET_ERROR ||
      sendto(host, payload, sizeof(payload), 0, reinterpret_cast<const sockaddr*>(&ue_socket), sizeof(ue_socket)) != sizeof(payload)) {
    return false;
  }
  srsran::byte_buffer_t packet;
  const int bytes = recv(enb, reinterpret_cast<char*>(packet.msg), packet.get_tailroom(), 0);
  if (bytes <= 0) {
    return false;
  }
  packet.N_bytes = static_cast<uint32_t>(bytes);
  srsran::gtpu_header_t header{};
  const size_t ip_udp_header = 28;
  return srsran::gtpu_read_header(&packet, &header, srslog::fetch_basic_logger("SPGW-TEST")) &&
         header.teid == 0x7890 && packet.N_bytes == ip_udp_header + sizeof(payload) &&
         std::memcmp(packet.msg + ip_udp_header, payload, sizeof(payload)) == 0;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
  if (argc != 2) {
    std::fputs("Usage: windows_spgw_smoke_test <absolute wintun.dll path>\n", stderr);
    return 2;
  }
  srslog::init();
  srsepc::windows_s11 channel;
  if (channel.open() != 0) {
    std::fputs("FAIL: open Windows S11 endpoints\n", stderr);
    return 1;
  }
  srsepc::spgw_args_t config{};
  config.gtpu_bind_addr = "127.0.0.23";
  config.sgi_if_addr = "198.18.143.1";
  config.sgi_if_name = "srsEPC-SPGW-verify-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64());
  config.max_paging_queue = 8;
  config.s11_socket = channel.spgw_socket();
  config.wintun_dll = argv[1];

  auto* spgw = srsepc::spgw::get_instance();
  auto gateway_cleanup = srsran::make_scope_exit([&]() {
    spgw->stop();
    srsepc::spgw::cleanup();
    srslog::flush();
  });
  if (spgw->init(&config, {}) != 0 || !spgw->start()) {
    std::fputs("FAIL: initialize and start the Windows SPGW\n", stderr);
    return 1;
  }
  in_addr enb{};
  inet_pton(AF_INET, "127.0.0.24", &enb);
  if (!test_session(channel, enb.s_addr)) {
    std::fprintf(stderr, "FAIL: Windows SPGW session/bearer test (Winsock error %d)\n", WSAGetLastError());
    return 1;
  }
  std::puts("PASS: forward a Windows UDP datagram from Wintun SGi over S1-U using the assigned bearer");
  return 0;
}

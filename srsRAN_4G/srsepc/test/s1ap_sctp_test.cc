// SPDX-License-Identifier: AGPL-3.0-or-later

#include "s1_setup_fixture.h"
#include "srsran/asn1/s1ap.h"
#include "srsran/support/socket_headers.h"
#include <usrsctp.h>
#include <array>
#include <cerrno>
#include <cstdio>
#include <deque>
#include <memory>
#include <vector>

namespace {

struct endpoint {
  endpoint*                        peer = nullptr;
  std::deque<std::vector<uint8_t>>  pending;
};

int queue_packet(void* addr, void* buffer, size_t size, uint8_t, uint8_t)
{
  auto*       remote = static_cast<endpoint*>(addr)->peer;
  const auto* bytes  = static_cast<const uint8_t*>(buffer);
  remote->pending.emplace_back(bytes, bytes + size);
  return 0;
}

class sctp_loopback
{
public:
  sctp_loopback()
  {
    client.peer = &server;
    server.peer = &client;
    usrsctp_init_nothreads(0, queue_packet, nullptr);
    usrsctp_register_address(&client);
    usrsctp_register_address(&server);
  }

  ~sctp_loopback()
  {
    usrsctp_deregister_address(&client);
    usrsctp_deregister_address(&server);
    for (unsigned i = 0; usrsctp_finish() != 0 && i < 100; ++i) {
      usrsctp_handle_timers(100);
    }
  }

  void deliver()
  {
    for (auto* receiver : {&client, &server}) {
      while (!receiver->pending.empty()) {
        auto packet = std::move(receiver->pending.front());
        receiver->pending.pop_front();
        usrsctp_conninput(receiver, packet.data(), packet.size(), 0);
      }
    }
    usrsctp_handle_timers(10);
  }

  endpoint client;
  endpoint server;
};

sockaddr_conn address(endpoint& link, uint16_t port)
{
  sockaddr_conn result{};
  result.sconn_family = AF_CONN;
  result.sconn_port   = htons(port);
  result.sconn_addr   = &link;
  return result;
}

bool exchange_s1_setup()
{
  using sctp_socket = std::unique_ptr<struct socket, decltype(&usrsctp_close)>;
  sctp_loopback link;
  const auto make_socket = [] {
    return sctp_socket(usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, nullptr, nullptr, 0, nullptr), usrsctp_close);
  };
  auto listener = make_socket();
  auto client = make_socket();
  if (!listener || !client) {
    return false;
  }

  auto listener_addr = address(link.server, 36412);
  auto client_addr = address(link.client, 5000);
  if (usrsctp_set_non_blocking(listener.get(), 1) != 0 || usrsctp_set_non_blocking(client.get(), 1) != 0 ||
      usrsctp_bind(listener.get(), reinterpret_cast<sockaddr*>(&listener_addr), sizeof(listener_addr)) != 0 ||
      usrsctp_listen(listener.get(), 1) != 0 ||
      usrsctp_bind(client.get(), reinterpret_cast<sockaddr*>(&client_addr), sizeof(client_addr)) != 0) {
    return false;
  }

  auto destination = address(link.client, 36412);
  if (usrsctp_connect(client.get(), reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) != 0 &&
      errno != EINPROGRESS && errno != EWOULDBLOCK) {
    return false;
  }

  sctp_socket accepted(nullptr, usrsctp_close);
  for (unsigned i = 0; i < 100 && !accepted; ++i) {
    link.deliver();
    accepted.reset(usrsctp_accept(listener.get(), nullptr, nullptr));
  }
  if (!accepted || usrsctp_set_non_blocking(accepted.get(), 1) != 0) {
    return false;
  }
  std::puts("PASS: establish an SCTP association on the in-process link");

  const int enable = 1;
  if (usrsctp_setsockopt(accepted.get(), IPPROTO_SCTP, SCTP_RECVRCVINFO, &enable, sizeof(enable)) != 0) {
    return false;
  }

  const auto& request = epc_test::s1_setup_request;
  sctp_sndinfo send_info{};
  send_info.snd_ppid = htonl(18);
  link.deliver();
  if (usrsctp_sendv(client.get(), request, sizeof(request), nullptr, 0, &send_info,
                    sizeof(send_info), SCTP_SENDV_SNDINFO, 0) != sizeof(request)) {
    return false;
  }

  std::array<uint8_t, sizeof(request)> received{};
  sctp_rcvinfo                        receive_info{};
  socklen_t                           info_len = sizeof(receive_info);
  unsigned                            info_type = SCTP_RECVV_NOINFO;
  int                                 flags = 0;
  link.deliver();
  const auto length = usrsctp_recvv(accepted.get(), received.data(), received.size(), nullptr, nullptr,
                                    &receive_info, &info_len, &info_type, &flags);
  if (length != sizeof(request) || info_type != SCTP_RECVV_RCVINFO || ntohl(receive_info.rcv_ppid) != 18 ||
      !(flags & MSG_EOR) || std::memcmp(received.data(), request, sizeof(request)) != 0) {
    return false;
  }

  asn1::s1ap::s1ap_pdu_c pdu;
  asn1::cbit_ref          bits(received.data(), received.size());
  return pdu.unpack(bits) == asn1::SRSASN_SUCCESS &&
         pdu.type().value == asn1::s1ap::s1ap_pdu_c::types_opts::init_msg && pdu.init_msg().proc_code == 17;
}

} // namespace

int main()
{
  if (!exchange_s1_setup()) {
    std::fprintf(stderr, "FAIL: SCTP transport or S1 Setup decoding (errno %d)\n", errno);
    return 1;
  }
  std::puts("PASS: transmit and decode S1 Setup Request with the S1AP PPID and end-of-record flag");
  return 0;
}

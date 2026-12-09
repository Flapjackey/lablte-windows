// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/spgw/windows_s11.h"
#include "srsran/asn1/gtpc.h"
#include <cstdio>

namespace {

bool transfer(SOCKET sender, SOCKET receiver, const srsran::gtpc_pdu& pdu, srsran::gtpc_pdu& received)
{
  fd_set readers{};
  FD_SET(receiver, &readers);
  timeval timeout{1, 0};
  return send(sender, reinterpret_cast<const char*>(&pdu), sizeof(pdu), 0) == sizeof(pdu) &&
         select(0, &readers, nullptr, nullptr, &timeout) == 1 &&
         recv(receiver, reinterpret_cast<char*>(&received), sizeof(received), 0) == sizeof(received);
}

} // namespace

int main()
{
  srsepc::windows_s11 channel;
  const int status = channel.open();
  if (status != 0) {
    std::fprintf(stderr, "FAIL: start both S11 endpoints (Winsock error %d)\n", status);
    return 1;
  }

  srsran::gtpc_pdu request{}, received{};
  request.header.version = srsran::GTPC_V2;
  request.header.type = srsran::GTPC_MSG_TYPE_CREATE_SESSION_REQUEST;
  request.header.sequence = 42;
  request.choice.create_session_request.imsi_present = true;
  request.choice.create_session_request.imsi = 1001000000001;
  if (!transfer(channel.mme_socket(), channel.spgw_socket(), request, received) ||
      received.header.type != request.header.type || received.header.sequence != request.header.sequence ||
      !received.choice.create_session_request.imsi_present ||
      received.choice.create_session_request.imsi != request.choice.create_session_request.imsi) {
    std::fputs("FAIL: transfer the Create Session Request from MME to SPGW\n", stderr);
    return 1;
  }
  std::puts("PASS: transfer the internal Create Session Request from the MME endpoint to the SPGW endpoint");

  srsran::gtpc_pdu response{};
  response.header.version = srsran::GTPC_V2;
  response.header.type = srsran::GTPC_MSG_TYPE_CREATE_SESSION_RESPONSE;
  response.header.sequence = received.header.sequence;
  response.choice.create_session_response.cause.cause_value = srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED;
  if (!transfer(channel.spgw_socket(), channel.mme_socket(), response, received) ||
      received.header.type != response.header.type || received.header.sequence != request.header.sequence ||
      received.choice.create_session_response.cause.cause_value != srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED) {
    std::fputs("FAIL: transfer the Create Session Response from SPGW to MME\n", stderr);
    return 1;
  }
  std::puts("PASS: return the internal Create Session Response with its original transaction sequence");

  channel.close();
  if (channel.mme_socket() != INVALID_SOCKET || channel.spgw_socket() != INVALID_SOCKET || channel.open() != 0) {
    std::fputs("FAIL: close and reopen the internal S11 endpoints\n", stderr);
    return 1;
  }
  std::puts("PASS: close and reopen the internal S11 channel");
}

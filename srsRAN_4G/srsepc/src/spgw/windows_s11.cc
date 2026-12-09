// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/spgw/windows_s11.h"

namespace srsepc {

namespace {

int bind_loopback(SOCKET& endpoint, sockaddr_in& address)
{
  endpoint = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (endpoint == INVALID_SOCKET) {
    return WSAGetLastError();
  }

  const int exclusive = 1;
  if (setsockopt(endpoint, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive),
                 sizeof(exclusive)) == SOCKET_ERROR) {
    return WSAGetLastError();
  }

  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(0);
  int size = sizeof(address);
  if (bind(endpoint, reinterpret_cast<const sockaddr*>(&address), size) == SOCKET_ERROR ||
      getsockname(endpoint, reinterpret_cast<sockaddr*>(&address), &size) == SOCKET_ERROR) {
    return WSAGetLastError();
  }
  return 0;
}

} // namespace

windows_s11::~windows_s11()
{
  close();
}

int windows_s11::open()
{
  if (winsock_started) {
    return WSAEALREADY;
  }

  WSADATA winsock{};
  int status = WSAStartup(MAKEWORD(2, 2), &winsock);
  if (status != 0) {
    return status;
  }
  winsock_started = true;

  sockaddr_in mme_address{}, spgw_address{};
  status = bind_loopback(mme, mme_address);
  if (status == 0) {
    status = bind_loopback(spgw, spgw_address);
  }
  if (status == 0 &&
      (connect(mme, reinterpret_cast<const sockaddr*>(&spgw_address), sizeof(spgw_address)) == SOCKET_ERROR ||
       connect(spgw, reinterpret_cast<const sockaddr*>(&mme_address), sizeof(mme_address)) == SOCKET_ERROR)) {
    status = WSAGetLastError();
  }
  if (status != 0) {
    close();
  }
  return status;
}

void windows_s11::close()
{
  if (mme != INVALID_SOCKET) {
    closesocket(mme);
    mme = INVALID_SOCKET;
  }
  if (spgw != INVALID_SOCKET) {
    closesocket(spgw);
    spgw = INVALID_SOCKET;
  }
  if (winsock_started) {
    WSACleanup();
    winsock_started = false;
  }
}

} // namespace srsepc

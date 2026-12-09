// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_WINDOWS_S11_H
#define SRSEPC_WINDOWS_S11_H

#include "srsran/support/socket_headers.h"

namespace srsepc {

/// Connected datagram sockets for the S11 link inside one EPC process.
class windows_s11
{
public:
  windows_s11() = default;
  windows_s11(const windows_s11&) = delete;
  windows_s11& operator=(const windows_s11&) = delete;
  ~windows_s11();

  /// Opens both endpoints, returning zero or a Winsock error code.
  int open();
  void close();

  SOCKET mme_socket() const { return mme; }
  SOCKET spgw_socket() const { return spgw; }

private:
  SOCKET mme = INVALID_SOCKET;
  SOCKET spgw = INVALID_SOCKET;
  bool winsock_started = false;
};

} // namespace srsepc

#endif

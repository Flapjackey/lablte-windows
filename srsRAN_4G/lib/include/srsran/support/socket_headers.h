// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_SOCKET_HEADERS_H
#define SRSRAN_SOCKET_HEADERS_H

#ifdef _WIN32
#pragma push_macro("ERROR")
#undef ERROR
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma pop_macro("ERROR")
#else
#include <arpa/inet.h>
#endif

#endif

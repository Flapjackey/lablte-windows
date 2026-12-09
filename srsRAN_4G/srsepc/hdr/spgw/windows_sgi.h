// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_WINDOWS_SGI_H
#define SRSEPC_WINDOWS_SGI_H

#include "srsran/support/socket_headers.h"
#include <windows.h>
#include <netioapi.h>
#include <wintun.h>
#include <cstddef>
#include <cstdint>

namespace srsepc {

/// A layer-3 adapter and packet ring for the Windows SGi interface.
class windows_sgi
{
public:
  windows_sgi() = default;
  windows_sgi(const windows_sgi&) = delete;
  windows_sgi& operator=(const windows_sgi&) = delete;
  ~windows_sgi();

  DWORD open(const wchar_t* dll_path, const wchar_t* adapter_name, IN_ADDR ipv4, UINT8 prefix_length);
  void close();
  HANDLE read_event() const;
  DWORD receive(uint8_t* buffer, size_t capacity, size_t& size);
  DWORD send(const uint8_t* buffer, size_t size);

private:
  HMODULE                library = nullptr;
  WINTUN_ADAPTER_HANDLE  adapter = nullptr;
  WINTUN_SESSION_HANDLE  session = nullptr;
  MIB_UNICASTIPADDRESS_ROW ip_address{};
  bool address_added = false;

  WINTUN_CLOSE_ADAPTER_FUNC*     close_adapter = nullptr;
  WINTUN_END_SESSION_FUNC*       end_session = nullptr;
  WINTUN_GET_READ_WAIT_EVENT_FUNC* get_read_event = nullptr;
  WINTUN_RECEIVE_PACKET_FUNC*    receive_packet = nullptr;
  WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release_packet = nullptr;
  WINTUN_ALLOCATE_SEND_PACKET_FUNC* allocate_packet = nullptr;
  WINTUN_SEND_PACKET_FUNC*       send_packet = nullptr;
};

} // namespace srsepc

#endif

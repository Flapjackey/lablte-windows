// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/spgw/windows_sgi.h"
#include <cstring>

namespace srsepc {

namespace {

template <typename Function>
Function* load_function(HMODULE library, const char* name)
{
  return reinterpret_cast<Function*>(GetProcAddress(library, name));
}

} // namespace

windows_sgi::~windows_sgi()
{
  close();
}

DWORD windows_sgi::open(const wchar_t* dll_path, const wchar_t* adapter_name, IN_ADDR ipv4, UINT8 prefix_length)
{
  if (library) {
    return ERROR_ALREADY_INITIALIZED;
  }
  if (prefix_length > 32) {
    return ERROR_INVALID_PARAMETER;
  }

  library = LoadLibraryExW(dll_path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!library) {
    return GetLastError();
  }

  auto* create_adapter = load_function<WINTUN_CREATE_ADAPTER_FUNC>(library, "WintunCreateAdapter");
  auto* get_luid = load_function<WINTUN_GET_ADAPTER_LUID_FUNC>(library, "WintunGetAdapterLUID");
  auto* start_session = load_function<WINTUN_START_SESSION_FUNC>(library, "WintunStartSession");
  close_adapter = load_function<WINTUN_CLOSE_ADAPTER_FUNC>(library, "WintunCloseAdapter");
  end_session = load_function<WINTUN_END_SESSION_FUNC>(library, "WintunEndSession");
  get_read_event = load_function<WINTUN_GET_READ_WAIT_EVENT_FUNC>(library, "WintunGetReadWaitEvent");
  receive_packet = load_function<WINTUN_RECEIVE_PACKET_FUNC>(library, "WintunReceivePacket");
  release_packet = load_function<WINTUN_RELEASE_RECEIVE_PACKET_FUNC>(library, "WintunReleaseReceivePacket");
  allocate_packet = load_function<WINTUN_ALLOCATE_SEND_PACKET_FUNC>(library, "WintunAllocateSendPacket");
  send_packet = load_function<WINTUN_SEND_PACKET_FUNC>(library, "WintunSendPacket");
  if (!create_adapter || !get_luid || !start_session || !close_adapter || !end_session || !get_read_event ||
      !receive_packet || !release_packet || !allocate_packet || !send_packet) {
    close();
    return ERROR_PROC_NOT_FOUND;
  }

  adapter = create_adapter(adapter_name, L"srsEPC", nullptr);
  if (!adapter) {
    const DWORD status = GetLastError();
    close();
    return status;
  }

  InitializeUnicastIpAddressEntry(&ip_address);
  get_luid(adapter, &ip_address.InterfaceLuid);
  ip_address.Address.Ipv4.sin_family = AF_INET;
  ip_address.Address.Ipv4.sin_addr = ipv4;
  ip_address.OnLinkPrefixLength = prefix_length;
  ip_address.DadState = IpDadStatePreferred;
  const DWORD status = CreateUnicastIpAddressEntry(&ip_address);
  if (status != NO_ERROR) {
    close();
    return status;
  }
  address_added = true;

  session = start_session(adapter, 0x400000);
  if (!session) {
    const DWORD start_status = GetLastError();
    close();
    return start_status;
  }
  return ERROR_SUCCESS;
}

void windows_sgi::close()
{
  if (session) {
    end_session(session);
    session = nullptr;
  }
  if (address_added) {
    DeleteUnicastIpAddressEntry(&ip_address);
    address_added = false;
  }
  if (adapter) {
    close_adapter(adapter);
    adapter = nullptr;
  }
  if (library) {
    FreeLibrary(library);
    library = nullptr;
  }
}

HANDLE windows_sgi::read_event() const
{
  return session ? get_read_event(session) : nullptr;
}

DWORD windows_sgi::receive(uint8_t* buffer, size_t capacity, size_t& size)
{
  size = 0;
  if (!session) {
    return ERROR_INVALID_HANDLE;
  }
  DWORD packet_size = 0;
  const uint8_t* packet = receive_packet(session, &packet_size);
  if (!packet) {
    return GetLastError();
  }
  if (packet_size > capacity) {
    release_packet(session, packet);
    return ERROR_INSUFFICIENT_BUFFER;
  }
  std::memcpy(buffer, packet, packet_size);
  release_packet(session, packet);
  size = packet_size;
  return ERROR_SUCCESS;
}

DWORD windows_sgi::send(const uint8_t* buffer, size_t size)
{
  if (!session) {
    return ERROR_INVALID_HANDLE;
  }
  if (size == 0 || size > WINTUN_MAX_IP_PACKET_SIZE) {
    return ERROR_INVALID_PARAMETER;
  }
  uint8_t* packet = allocate_packet(session, static_cast<DWORD>(size));
  if (!packet) {
    return GetLastError();
  }
  std::memcpy(packet, buffer, size);
  send_packet(session, packet);
  return ERROR_SUCCESS;
}

} // namespace srsepc

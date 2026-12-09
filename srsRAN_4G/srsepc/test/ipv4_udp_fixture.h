// SPDX-License-Identifier: AGPL-3.0-or-later

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace epc_test {

inline void update_ipv4_checksum(uint8_t* packet, std::size_t ip_header_size)
{
  packet[10] = packet[11] = 0;
  uint32_t checksum = 0;
  for (std::size_t i = 0; i < ip_header_size; i += 2) {
    checksum += (static_cast<uint32_t>(packet[i]) << 8) | packet[i + 1];
  }
  checksum = (checksum & 0xffff) + (checksum >> 16);
  checksum = (checksum & 0xffff) + (checksum >> 16);
  packet[10] = static_cast<uint8_t>(~checksum >> 8);
  packet[11] = static_cast<uint8_t>(~checksum);
}

inline void update_ipv4_udp_checksums(uint8_t* packet, std::size_t ip_header_size)
{
  update_ipv4_checksum(packet, ip_header_size);
  packet[ip_header_size + 6] = packet[ip_header_size + 7] = 0;
}

// Turn an IPv4/UDP fixture packet into a reply without changing its payload.
inline void reverse_udp_packet(uint8_t* packet, std::size_t ip_header_size)
{
  std::swap_ranges(packet + 12, packet + 16, packet + 16);
  std::swap_ranges(packet + ip_header_size, packet + ip_header_size + 2, packet + ip_header_size + 2);
  update_ipv4_udp_checksums(packet, ip_header_size);
}

} // namespace epc_test

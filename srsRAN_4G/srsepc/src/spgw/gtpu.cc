// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/spgw/gtpu.h"
#include "srsran/common/string_helpers.h"
#include "srsran/upper/gtpu.h"
#include <algorithm>
#include <cstring>
#include <inttypes.h> // for printing uint64_t
#ifndef _WIN32
#include "srsran/common/network_utils.h"
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif

namespace srsepc {

/**************************************
 *
 * GTP-U class that handles the packet
 * forwarding to and from eNBs
 *
 **************************************/

spgw::gtpu::gtpu() : m_sgi_up(false), m_s1u_up(false)
{
  return;
}

spgw::gtpu::~gtpu()
{
  return;
}

int spgw::gtpu::init(spgw_args_t* args, spgw* spgw, gtpc_interface_gtpu* gtpc)
{
  int err;

  // Store interfaces
  m_spgw = spgw;
  m_gtpc = gtpc;

  // Init SGi interface
  err = init_sgi(args);
  if (err != SRSRAN_SUCCESS) {
    srsran::console("Could not initialize the SGi interface.\n");
    return err;
  }

  // Init S1-U
  err = init_s1u(args);
  if (err != SRSRAN_SUCCESS) {
    srsran::console("Could not initialize the S1-U interface.\n");
    return err;
  }

  m_logger.info("SPGW GTP-U Initialized.");
  srsran::console("SPGW GTP-U Initialized.\n");
  return SRSRAN_SUCCESS;
}

void spgw::gtpu::stop()
{
  // Clean up SGi interface
  if (m_sgi_up) {
#ifdef _WIN32
    m_sgi.close();
#else
    close(m_sgi);
#endif
    m_sgi_up = false;
  }
  // Clean up S1-U socket
  if (m_s1u_up) {
#ifdef _WIN32
    closesocket(m_s1u);
#else
    close(m_s1u);
#endif
    m_s1u_up = false;
  }
}

int spgw::gtpu::init_sgi(spgw_args_t* args)
{
  if (m_sgi_up) {
    return SRSRAN_ERROR_ALREADY_STARTED;
  }

#ifdef _WIN32
  IN_ADDR ipv4{};
  if (inet_pton(AF_INET, args->sgi_if_addr.c_str(), &ipv4) != 1 || args->wintun_dll.empty()) {
    m_logger.error("SGi requires a valid IPv4 address and an absolute Wintun DLL path.");
    return SRSRAN_ERROR_INVALID_INPUTS;
  }
  const int name_size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, args->sgi_if_name.c_str(), -1, nullptr, 0);
  if (name_size <= 1) {
    m_logger.error("SGi adapter name must be nonempty UTF-8.");
    return SRSRAN_ERROR_INVALID_INPUTS;
  }
  std::wstring name(name_size, L'\0');
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, args->sgi_if_name.c_str(), -1, &name[0], name_size) == 0) {
    return SRSRAN_ERROR_INVALID_INPUTS;
  }
  const DWORD status = m_sgi.open(args->wintun_dll.c_str(), name.c_str(), ipv4, 24);
  if (status != ERROR_SUCCESS) {
    m_logger.error("Could not initialize Wintun SGi interface (Windows error %lu).", status);
    return SRSRAN_ERROR_CANT_START;
  }
  m_sgi_ingress_filter = args->sgi_ingress_filter;
#else
  struct ifreq ifr;
  int          sgi_sock;

  // Construct the TUN device
  m_sgi = open("/dev/net/tun", O_RDWR);
  m_logger.info("TUN file descriptor = %d", m_sgi);
  if (m_sgi < 0) {
    m_logger.error("Failed to open TUN device: %s", strerror(errno));
    return SRSRAN_ERROR_CANT_START;
  }

  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(
      ifr.ifr_ifrn.ifrn_name, args->sgi_if_name.c_str(), std::min(args->sgi_if_name.length(), (size_t)(IFNAMSIZ - 1)));
  ifr.ifr_ifrn.ifrn_name[IFNAMSIZ - 1] = '\0';

  if (ioctl(m_sgi, TUNSETIFF, &ifr) < 0) {
    m_logger.error("Failed to set TUN device name: %s", strerror(errno));
    close(m_sgi);
    return SRSRAN_ERROR_CANT_START;
  }

  // Bring up the interface
  sgi_sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (ioctl(sgi_sock, SIOCGIFFLAGS, &ifr) < 0) {
    m_logger.error("Failed to bring up socket: %s", strerror(errno));
    close(sgi_sock);
    close(m_sgi);
    return SRSRAN_ERROR_CANT_START;
  }

  ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
  if (ioctl(sgi_sock, SIOCSIFFLAGS, &ifr) < 0) {
    m_logger.error("Failed to set socket flags: %s", strerror(errno));
    close(sgi_sock);
    close(m_sgi);
    return SRSRAN_ERROR_CANT_START;
  }

  // Set IP of the interface
  struct sockaddr_in* addr = (struct sockaddr_in*)&ifr.ifr_addr;
  if (not srsran::net_utils::set_sockaddr(addr, args->sgi_if_addr.c_str(), 0)) {
    m_logger.error("Invalid sgi_if_addr: %s", args->sgi_if_addr.c_str());
    srsran::console("Invalid sgi_if_addr: %s\n", args->sgi_if_addr.c_str());
    return SRSRAN_ERROR_CANT_START;
  }

  if (ioctl(sgi_sock, SIOCSIFADDR, &ifr) < 0) {
    m_logger.error(
        "Failed to set TUN interface IP. Address: %s, Error: %s", args->sgi_if_addr.c_str(), strerror(errno));
    close(m_sgi);
    close(sgi_sock);
    return SRSRAN_ERROR_CANT_START;
  }

  ifr.ifr_netmask.sa_family = AF_INET;
  if (inet_pton(ifr.ifr_netmask.sa_family , "255.255.255.0", &((struct sockaddr_in*)&ifr.ifr_netmask)->sin_addr.s_addr) != 1) {
    perror("inet_pton");
    return false;
  }
  if (ioctl(sgi_sock, SIOCSIFNETMASK, &ifr) < 0) {
    m_logger.error("Failed to set TUN interface Netmask. Error: %s", strerror(errno));
    close(m_sgi);
    close(sgi_sock);
    return SRSRAN_ERROR_CANT_START;
  }

  close(sgi_sock);
#endif
  m_sgi_up = true;
  m_logger.info("Initialized SGi interface");
  return SRSRAN_SUCCESS;
}

#ifdef _WIN32
int spgw::gtpu::read_sgi(uint8_t* buffer, size_t capacity)
{
  size_t size = 0;
  const DWORD status = m_sgi.receive(buffer, capacity, size);
  if (status == ERROR_NO_MORE_ITEMS) {
    return 0;
  }
  if (status != ERROR_SUCCESS) {
    m_logger.warning("Could not read the SGi packet (Windows error %lu).", status);
    return -1;
  }
  return static_cast<int>(size);
}
#endif

int spgw::gtpu::init_s1u(spgw_args_t* args)
{
  // Open S1-U socket
  m_s1u = socket(AF_INET, SOCK_DGRAM, 0);
  if (m_s1u == decltype(m_s1u)(-1)) {
    m_logger.error("Failed to open socket: %s", strerror(errno));
    return SRSRAN_ERROR_CANT_START;
  }
  m_s1u_up = true;

  // Bind the socket
  m_s1u_addr.sin_family      = AF_INET;
  if (inet_pton(m_s1u_addr.sin_family, args->gtpu_bind_addr.c_str(), &m_s1u_addr.sin_addr.s_addr) != 1) {
    m_logger.error("Invalid gtpu_bind_addr: %s", args->gtpu_bind_addr.c_str());
    srsran::console("Invalid gtpu_bind_addr: %s\n", args->gtpu_bind_addr.c_str());
    return SRSRAN_ERROR_CANT_START;
  }
  m_s1u_addr.sin_port        = htons(GTPU_RX_PORT);

  if (bind(m_s1u, (struct sockaddr*)&m_s1u_addr, sizeof(struct sockaddr_in))) {
    m_logger.error("Failed to bind socket: %s", strerror(errno));
    return SRSRAN_ERROR_CANT_START;
  }
  m_logger.info("S1-U socket = %llu", static_cast<unsigned long long>(m_s1u));
  m_logger.info("S1-U IP = %s, Port = %d ", inet_ntoa(m_s1u_addr.sin_addr), ntohs(m_s1u_addr.sin_port));

  m_logger.info("Initialized S1-U interface");
  return SRSRAN_SUCCESS;
}

void spgw::gtpu::handle_sgi_pdu(srsran::unique_byte_buffer_t msg)
{
  bool usr_found = false;
  bool ctr_found = false;

  std::map<uint32_t, srsran::gtpc_f_teid_ie>::iterator gtpu_fteid_it;
  std::map<uint32_t, uint32_t>::iterator              gtpc_teid_it;
  srsran::gtpc_f_teid_ie                               enb_fteid;
  uint32_t                                             spgw_teid;
  m_logger.debug("Received SGi PDU. Bytes %d", msg->N_bytes);

  if (msg->N_bytes < 20) {
    m_logger.warning("Truncated SGi IP packet.");
    return;
  }
  const uint8_t version = msg->msg[0] >> 4;
  if (version != 4) {
    m_logger.debug("Ignoring IPv6 packet on the IPv4 SGi interface.");
    return;
  }
  const uint32_t header_length = (msg->msg[0] & 0x0f) * 4;
  const uint32_t packet_length = (uint32_t(msg->msg[2]) << 8) | msg->msg[3];
  if (header_length < 20 || packet_length < header_length || packet_length > msg->N_bytes) {
    m_logger.warning("Invalid SGi IPv4 packet length %u.", packet_length);
    return;
  }
  uint32_t source, destination;
  std::memcpy(&source, msg->msg + 12, sizeof(source));
  std::memcpy(&destination, msg->msg + 16, sizeof(destination));

  // Logging PDU info
  m_logger.debug("SGi PDU -- IP version %d, Total length %u", int(version), packet_length);
  fmt::memory_buffer buffer;
  srsran::gtpu_ntoa(buffer, source);
  m_logger.debug("SGi PDU -- IP src addr %s", srsran::to_c_str(buffer));
  buffer.clear();
  srsran::gtpu_ntoa(buffer, destination);
  m_logger.debug("SGi PDU -- IP dst addr %s", srsran::to_c_str(buffer));

  // Find user and control tunnel
  gtpu_fteid_it = m_ip_to_usr_teid.find(destination);
  if (gtpu_fteid_it != m_ip_to_usr_teid.end()) {
    usr_found = true;
    enb_fteid = gtpu_fteid_it->second;
  }
  gtpc_teid_it = m_ip_to_ctr_teid.find(destination);
  if (gtpc_teid_it != m_ip_to_ctr_teid.end()) {
    ctr_found = true;
    spgw_teid = gtpc_teid_it->second;
  }

  // Handle SGi packet
  if (usr_found == false && ctr_found == false) {
    m_logger.debug("Packet for unknown UE.");
  } else if (usr_found == false && ctr_found == true) {
    m_logger.debug("Packet for attached UE that is not ECM connected.");
    m_logger.debug("Triggering Donwlink Notification Requset.");
    m_gtpc->send_downlink_data_notification(spgw_teid);
    m_gtpc->queue_downlink_packet(spgw_teid, std::move(msg));
    return;
  } else if (usr_found == true && ctr_found == false) {
    m_logger.error("User plane tunnel found without a control plane tunnel present.");
  } else {
    send_s1u_pdu(enb_fteid, msg.get());
  }
}

void spgw::gtpu::handle_s1u_pdu(srsran::byte_buffer_t* msg)
{
  srsran::gtpu_header_t header;
  if (not srsran::gtpu_read_header(msg, &header, m_logger)) {
    m_logger.warning("Dropping malformed S1-U GTP-U PDU.");
    return;
  }

  m_logger.debug("Received PDU from S1-U. Bytes=%d", msg->N_bytes);
  m_logger.debug("TEID 0x%x. Bytes=%d", header.teid, msg->N_bytes);
#ifdef _WIN32
  if (m_sgi_ingress_filter && !m_sgi_ingress_filter(msg->msg, msg->N_bytes)) {
    return;
  }
  const DWORD status = m_sgi.send(msg->msg, msg->N_bytes);
  const int n = status == ERROR_SUCCESS ? static_cast<int>(msg->N_bytes) : -1;
#else
  const int n = write(m_sgi, msg->msg, msg->N_bytes);
#endif
  if (n < 0) {
    m_logger.error("Could not write to TUN interface.");
  } else {
    m_logger.debug("Forwarded packet to TUN interface. Bytes= %d/%d", n, msg->N_bytes);
  }
  return;
}

void spgw::gtpu::send_s1u_pdu(srsran::gtp_fteid_t enb_fteid, srsran::byte_buffer_t* msg)
{
  // Set eNB destination address
  struct sockaddr_in enb_addr;
  enb_addr.sin_family      = AF_INET;
  enb_addr.sin_port        = htons(GTPU_RX_PORT);
  enb_addr.sin_addr.s_addr = enb_fteid.ipv4;

  // Setup GTP-U header
  srsran::gtpu_header_t header;
  header.flags        = GTPU_FLAGS_VERSION_V1 | GTPU_FLAGS_GTP_PROTOCOL;
  header.message_type = GTPU_MSG_DATA_PDU;
  header.length       = msg->N_bytes;
  header.teid         = enb_fteid.teid;

  m_logger.debug("User plane tunnel found SGi PDU. Forwarding packet to S1-U.");
  m_logger.debug("eNB F-TEID -- eNB IP %s, eNB TEID 0x%x.", inet_ntoa(enb_addr.sin_addr), enb_fteid.teid);

  // Write header into packet
  int n;
  if (!srsran::gtpu_write_header(&header, msg, m_logger)) {
    m_logger.error("Error writing GTP-U header on PDU");
    goto out;
  }

  // Send packet to destination
  n = sendto(m_s1u, reinterpret_cast<const char*>(msg->msg), msg->N_bytes, 0, (struct sockaddr*)&enb_addr, sizeof(enb_addr));
  if (n < 0) {
    m_logger.error("Error sending packet to eNB");
  } else if ((unsigned int)n != msg->N_bytes) {
    m_logger.error("Mis-match between packet bytes and sent bytes: Sent: %d/%d", n, msg->N_bytes);
  }

out:
  m_logger.debug("Deallocating packet after sending S1-U message");
  return;
}

void spgw::gtpu::send_all_queued_packets(srsran::gtp_fteid_t                       dw_user_fteid,
                                         std::queue<srsran::unique_byte_buffer_t>& pkt_queue)
{
  m_logger.debug("Sending all queued packets");
  while (!pkt_queue.empty()) {
    srsran::unique_byte_buffer_t msg = std::move(pkt_queue.front());
    send_s1u_pdu(dw_user_fteid, msg.get());
    pkt_queue.pop();
  }
  return;
}

/*
 * Tunnel managment
 */
bool spgw::gtpu::modify_gtpu_tunnel(uint32_t ue_ipv4, srsran::gtpc_f_teid_ie dw_user_fteid, uint32_t up_ctrl_teid)
{
  m_logger.info("Modifying GTP-U Tunnel.");
  fmt::memory_buffer buffer;
  srsran::gtpu_ntoa(buffer, ue_ipv4);
  m_logger.info("UE IP %s", srsran::to_c_str(buffer));
  buffer.clear();
  srsran::gtpu_ntoa(buffer, dw_user_fteid.ipv4);
  m_logger.info("Downlink eNB addr %s, U-TEID 0x%x", srsran::to_c_str(buffer), dw_user_fteid.teid);
  m_logger.info("Uplink C-TEID: 0x%x", up_ctrl_teid);
  m_ip_to_usr_teid[ue_ipv4] = dw_user_fteid;
  m_ip_to_ctr_teid[ue_ipv4] = up_ctrl_teid;
  return true;
}

bool spgw::gtpu::delete_gtpu_tunnel(uint32_t ue_ipv4)
{
  // Remove GTP-U connections, if any.
  if (m_ip_to_usr_teid.count(ue_ipv4)) {
    m_ip_to_usr_teid.erase(ue_ipv4);
  } else {
    m_logger.error("Could not find GTP-U Tunnel to delete.");
    return false;
  }
  return true;
}

bool spgw::gtpu::delete_gtpc_tunnel(uint32_t ue_ipv4)
{
  // Remove Ctrl TEID from IP mapping.
  if (m_ip_to_ctr_teid.count(ue_ipv4)) {
    m_ip_to_ctr_teid.erase(ue_ipv4);
  } else {
    m_logger.error("Could not find GTP-C Tunnel info to delete.");
    return false;
  }
  return true;
}

} // namespace srsepc

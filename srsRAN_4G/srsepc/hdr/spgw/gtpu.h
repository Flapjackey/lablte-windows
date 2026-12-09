// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_GTPU_H
#define SRSEPC_GTPU_H

#include "srsepc/hdr/spgw/spgw.h"
#include "srsran/asn1/gtpc.h"
#include "srsran/common/buffer_pool.h"
#include "srsran/common/standard_streams.h"
#include "srsran/interfaces/epc_interfaces.h"
#include "srsran/srslog/srslog.h"
#include <cstddef>
#include <queue>
#ifdef _WIN32
#include "srsepc/hdr/spgw/windows_sgi.h"
#endif

namespace srsepc {

class spgw::gtpu : public gtpu_interface_gtpc
{
public:
  gtpu();
  virtual ~gtpu();
  int  init(spgw_args_t* args, spgw* spgw, gtpc_interface_gtpu* gtpc);
  void stop();

  int init_sgi(spgw_args_t* args);
  int init_s1u(spgw_args_t* args);
#ifdef _WIN32
  HANDLE get_sgi_event() const { return m_sgi.read_event(); }
  int read_sgi(uint8_t* buffer, size_t capacity);
  SOCKET get_s1u() const { return m_s1u; }
#else
  int get_sgi() const { return m_sgi; }
  int get_s1u() const { return m_s1u; }
#endif

  void handle_sgi_pdu(srsran::unique_byte_buffer_t msg);
  void handle_s1u_pdu(srsran::byte_buffer_t* msg);
  void send_s1u_pdu(srsran::gtp_fteid_t enb_fteid, srsran::byte_buffer_t* msg);

  uint32_t get_s1u_addr() override;

  bool modify_gtpu_tunnel(uint32_t ue_ipv4, srsran::gtp_fteid_t dw_user_fteid, uint32_t up_ctr_fteid) override;
  bool delete_gtpu_tunnel(uint32_t ue_ipv4) override;
  bool delete_gtpc_tunnel(uint32_t ue_ipv4) override;
  virtual void send_all_queued_packets(srsran::gtp_fteid_t                       dw_user_fteid,
                                       std::queue<srsran::unique_byte_buffer_t>& pkt_queue);

  spgw*                m_spgw;
  gtpc_interface_gtpu* m_gtpc;

  bool m_sgi_up;
#ifdef _WIN32
  windows_sgi m_sgi;
  SOCKET m_s1u = INVALID_SOCKET;
  std::function<bool(const uint8_t*, std::size_t)> m_sgi_ingress_filter;
#else
  int  m_sgi;
  int  m_s1u;
#endif

  bool        m_s1u_up;
  sockaddr_in m_s1u_addr;

  std::map<uint32_t, srsran::gtp_fteid_t> m_ip_to_usr_teid; // Map IP to User-plane TEID for downlink traffic
  std::map<uint32_t, uint32_t>            m_ip_to_ctr_teid; // IP to control TEID map. Important to check if
                                                             // UE is attached without an active user-plane
                                                             // for downlink notifications.

  srslog::basic_logger& m_logger = srslog::fetch_basic_logger("GTPU");
};

inline uint32_t spgw::gtpu::get_s1u_addr()
{
  return m_s1u_addr.sin_addr.s_addr;
}

} // namespace srsepc
#endif // SRSEPC_GTPU_H

// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_MME_GTPC_H
#define SRSEPC_MME_GTPC_H

#include "nas.h"
#include "srsran/asn1/gtpc.h"
#include "srsran/common/buffer_pool.h"
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#endif

namespace srsepc {

class spgw;
class s1ap;

class mme_gtpc : public gtpc_interface_nas
{
public:
  typedef struct gtpc_ctx {
    srsran::gtp_fteid_t mme_ctr_fteid;
    srsran::gtp_fteid_t sgw_ctr_fteid;
  } gtpc_ctx_t;

  virtual ~mme_gtpc() = default;

  static mme_gtpc* get_instance();

#ifdef _WIN32
  bool init(SOCKET s11_socket);
#else
  bool init();
#endif
  bool send_s11_pdu(const srsran::gtpc_pdu& pdu);
  void handle_s11_pdu(srsran::byte_buffer_t* msg);

  virtual bool send_create_session_request(uint64_t imsi);
  bool         send_create_ims_session(uint64_t imsi) override;
  bool         send_delete_ims_session(uint64_t imsi) override;
  bool         handle_create_session_response(srsran::gtpc_pdu* cs_resp_pdu);
  virtual bool send_modify_bearer_request(uint64_t imsi, uint16_t erab_to_modify, srsran::gtp_fteid_t* enb_fteid);
  void         handle_modify_bearer_response(srsran::gtpc_pdu* mb_resp_pdu);
  void         send_release_access_bearers_request(uint64_t imsi);
  virtual bool send_delete_session_request(uint64_t imsi);
  bool         handle_downlink_data_notification(srsran::gtpc_pdu* dl_not_pdu);
  virtual bool send_downlink_data_notification_failure_indication(uint64_t imsi, enum srsran::gtpc_cause_value cause);

#ifdef _WIN32
  SOCKET get_s11() const { return m_s11; }
#else
  int get_s11() const { return m_s11; }
#endif

private:
  mme_gtpc() = default;
  using session_id = std::pair<uint64_t, uint8_t>;
  bool create_session(session_id session, const char* apn);
  bool delete_session(session_id session);

  srslog::basic_logger& m_logger = srslog::fetch_basic_logger("MME GTPC");
  s1ap*                 m_s1ap;

  uint32_t                            m_next_ctrl_teid;
  std::map<uint32_t, session_id> m_sessions_by_teid;
  std::map<session_id, gtpc_ctx_t> m_sessions;

#ifdef _WIN32
  SOCKET m_s11 = INVALID_SOCKET;
#else
  int                m_s11;
  struct sockaddr_un m_mme_addr, m_spgw_addr;
  bool init_s11();
#endif

  uint32_t get_new_ctrl_teid();
};

inline uint32_t mme_gtpc::get_new_ctrl_teid()
{
  return m_next_ctrl_teid++;
}

} // namespace srsepc
#endif // SRSEPC_MME_GTPC_H

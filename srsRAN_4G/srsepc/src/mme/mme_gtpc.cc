// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/mme_gtpc.h"
#include "srsepc/hdr/mme/s1ap.h"
#include "srsepc/hdr/mme/s1ap_erab_mngmt_proc.h"
#include "srsepc/hdr/spgw/spgw.h"
#include "srsran/asn1/gtpc.h"
#include <inttypes.h> // for printing uint64_t

namespace srsepc {

mme_gtpc* mme_gtpc::get_instance()
{
  static std::unique_ptr<mme_gtpc> instance = std::unique_ptr<mme_gtpc>(new mme_gtpc);
  return instance.get();
}

#ifdef _WIN32
bool mme_gtpc::init(SOCKET s11_socket)
#else
bool mme_gtpc::init()
#endif
{
  m_next_ctrl_teid = 1;

  m_s1ap = s1ap::get_instance();

#ifdef _WIN32
  m_s11 = s11_socket;
  if (m_s11 == INVALID_SOCKET) {
#else
  if (!init_s11()) {
#endif
    m_logger.error("Error Initializing MME S11 Interface");
    return false;
  }

  m_logger.info("MME GTP-C Initialized");
  srsran::console("MME GTP-C Initialized\n");
  return true;
}

#ifndef _WIN32
bool mme_gtpc::init_s11()
{

  socklen_t sock_len;
  char      mme_addr_name[]  = "@mme_s11";
  char      spgw_addr_name[] = "@spgw_s11";

  // Logs
  m_logger.info("Initializing MME S11 interface.");

  // Open Socket
  m_s11 = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (m_s11 < 0) {
    m_logger.error("Error opening UNIX socket. Error %s", strerror(errno));
    return false;
  }

  // Set MME Address
  memset(&m_mme_addr, 0, sizeof(struct sockaddr_un));
  m_mme_addr.sun_family = AF_UNIX;
  snprintf(m_mme_addr.sun_path, sizeof(m_mme_addr.sun_path), "%s", mme_addr_name);
  m_mme_addr.sun_path[0] = '\0';

  // Bind socket to address
  if (bind(m_s11, (const struct sockaddr*)&m_mme_addr, sizeof(m_mme_addr)) == -1) {
    m_logger.error("Error binding UNIX socket. Error %s", strerror(errno));
    return false;
  }

  // Set SPGW Address for later use
  memset(&m_spgw_addr, 0, sizeof(struct sockaddr_un));
  m_spgw_addr.sun_family = AF_UNIX;
  snprintf(m_spgw_addr.sun_path, sizeof(m_spgw_addr.sun_path), "%s", spgw_addr_name);
  m_spgw_addr.sun_path[0] = '\0';

  m_logger.info("MME S11 Initialized");
  srsran::console("MME S11 Initialized\n");
  return true;
}
#endif

bool mme_gtpc::send_s11_pdu(const srsran::gtpc_pdu& pdu)
{
  int n;
  m_logger.debug("Sending S-11 GTP-C PDU");

  // TODO Add GTP-C serialization code
  // Send S11 message to SPGW
#ifdef _WIN32
  n = send(m_s11, reinterpret_cast<const char*>(&pdu), sizeof(pdu), 0);
  if (n != sizeof(pdu)) {
    m_logger.error("Error sending MME S11 datagram: %d", WSAGetLastError());
    return false;
  }
#else
  n = sendto(m_s11, &pdu, sizeof(pdu), 0, (const sockaddr*)&m_spgw_addr, sizeof(m_spgw_addr));
  if (n < 0) {
    m_logger.error("Error sending to socket. Error %s", strerror(errno));
    srsran::console("Error sending to socket. Error %s\n", strerror(errno));
    return false;
  }
#endif
  m_logger.debug("MME S11 Sent %d Bytes.", n);
  return true;
}

void mme_gtpc::handle_s11_pdu(srsran::byte_buffer_t* msg)
{
  m_logger.debug("Received S11 message");

  if (msg->N_bytes != sizeof(srsran::gtpc_pdu)) {
    m_logger.warning("Discarded S11 datagram of %u bytes", msg->N_bytes);
    return;
  }
  srsran::gtpc_pdu decoded;
  std::memcpy(&decoded, msg->msg, sizeof(decoded));
  auto* pdu = &decoded;
  m_logger.debug("MME Received GTP-C PDU. Message type %s", srsran::gtpc_msg_type_to_str(pdu->header.type));
  switch (pdu->header.type) {
    case srsran::GTPC_MSG_TYPE_CREATE_SESSION_RESPONSE:
      handle_create_session_response(pdu);
      break;
    case srsran::GTPC_MSG_TYPE_MODIFY_BEARER_RESPONSE:
      handle_modify_bearer_response(pdu);
      break;
    case srsran::GTPC_MSG_TYPE_DOWNLINK_DATA_NOTIFICATION:
      handle_downlink_data_notification(pdu);
      break;
    default:
      m_logger.error("Unhandled GTP-C Message type");
  }
  return;
}

bool mme_gtpc::send_create_session_request(uint64_t imsi)
{
  delete_session({imsi, ims_bearer_id});
  delete_session({imsi, data_bearer_id});
  return create_session({imsi, data_bearer_id}, m_s1ap->m_s1ap_args.mme_apn.c_str());
}

bool mme_gtpc::send_create_ims_session(uint64_t imsi)
{
  return m_sessions.count({imsi, data_bearer_id}) != 0 && create_session({imsi, ims_bearer_id}, "ims");
}

bool mme_gtpc::create_session(session_id session, const char* apn)
{
  if (m_sessions.count(session) != 0) {
    return false;
  }
  srsran::gtpc_pdu pdu{};
  pdu.header.teid_present = true;
  pdu.header.type = srsran::GTPC_MSG_TYPE_CREATE_SESSION_REQUEST;
  auto& request = pdu.choice.create_session_request;
  request.imsi_present = true;
  request.imsi = session.first;
  request.sender_f_teid.teid = get_new_ctrl_teid();
  request.eps_bearer_context_created.ebi = session.second;
  strncpy(request.apn, apn, sizeof(request.apn) - 1);
  if (!send_s11_pdu(pdu)) {
    return false;
  }
  gtpc_ctx_t ctx{};
  ctx.mme_ctr_fteid = request.sender_f_teid;
  m_sessions.emplace(session, ctx);
  m_sessions_by_teid.emplace(ctx.mme_ctr_fteid.teid, session);
  m_logger.info("Requested S11 session for APN %s, EBI %u, MME TEID %u", request.apn, session.second,
                ctx.mme_ctr_fteid.teid);
  return true;
}

bool mme_gtpc::handle_create_session_response(srsran::gtpc_pdu* pdu)
{
  const auto& response = pdu->choice.create_session_response;
  const auto reply = m_sessions_by_teid.find(pdu->header.teid);
  if (reply == m_sessions_by_teid.end()) {
    if (response.cause.cause_value == srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED &&
        response.sender_f_teid_present && response.sender_f_teid.teid != 0) {
      // The UE was released while Create Session was in flight.
      srsran::gtpc_pdu cleanup{};
      cleanup.header.teid_present = true;
      cleanup.header.teid = response.sender_f_teid.teid;
      cleanup.header.type = srsran::GTPC_MSG_TYPE_DELETE_SESSION_REQUEST;
      send_s11_pdu(cleanup);
    }
    return false;
  }
  const session_id session = reply->second;
  auto ctx = m_sessions.find(session);
  if (ctx == m_sessions.end() || ctx->second.sgw_ctr_fteid.teid != 0) {
    return false;
  }
  if (response.sender_f_teid_present) {
    ctx->second.sgw_ctr_fteid = response.sender_f_teid;
  }
  nas* ue = m_s1ap->find_nas_ctx_from_imsi(session.first);
  const auto& bearer = response.eps_bearer_context_created;
  if (response.cause.cause_value == srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED && ctx->second.sgw_ctr_fteid.teid != 0 &&
      bearer.ebi == session.second && bearer.s1_u_sgw_f_teid_present && response.paa_present &&
      response.paa.ipv4_present && response.paa.ipv4 != 0 && ue != nullptr) {
    auto& esm = ue->m_esm_ctx[session.second];
    esm.pdn_addr_alloc = response.paa;
    esm.sgw_s1u_fteid  = bearer.s1_u_sgw_f_teid;
    if (session.second == data_bearer_id) {
      ue->m_emm_ctx.ue_ip.s_addr = response.paa.ipv4;
      ue->m_emm_ctx.sgw_ctrl_fteid = ctx->second.sgw_ctr_fteid;
      if (m_s1ap->send_initial_context_setup_request(session.first, data_bearer_id)) {
        return true;
      }
    } else if (m_s1ap->m_s1ap_erab_mngmt_proc->send_ims_erab_setup(*ue)) {
      return true;
    }
    esm.pdn_addr_alloc = {};
    esm.sgw_s1u_fteid = {};
  }
  m_logger.warning("Could not establish S11 session for EBI %u; cause %u", session.second, response.cause.cause_value);
  delete_session(session);
  if (session.second == ims_bearer_id && ue != nullptr) {
    ue->fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
  }
  return false;
}

bool mme_gtpc::send_modify_bearer_request(uint64_t imsi, uint16_t erab_to_modify, srsran::gtp_fteid_t* enb_fteid)
{
  m_logger.info("Sending GTP-C Modify bearer request");
  srsran::gtpc_pdu mb_req_pdu;
  std::memset(&mb_req_pdu, 0, sizeof(mb_req_pdu));

  const auto it = m_sessions.find({imsi, static_cast<uint8_t>(erab_to_modify)});
  if (it == m_sessions.end() || it->second.sgw_ctr_fteid.teid == 0) {
    m_logger.error("Modify bearer request for UE without GTP-C connection");
    return false;
  }
  srsran::gtp_fteid_t sgw_ctr_fteid = it->second.sgw_ctr_fteid;

  srsran::gtpc_header* header = &mb_req_pdu.header;
  header->teid_present        = true;
  header->teid                = sgw_ctr_fteid.teid;
  header->type                = srsran::GTPC_MSG_TYPE_MODIFY_BEARER_REQUEST;

  srsran::gtpc_modify_bearer_request* mb_req                = &mb_req_pdu.choice.modify_bearer_request;
  mb_req->eps_bearer_context_to_modify.ebi                  = erab_to_modify;
  mb_req->eps_bearer_context_to_modify.s1_u_enb_f_teid.ipv4 = enb_fteid->ipv4;
  mb_req->eps_bearer_context_to_modify.s1_u_enb_f_teid.teid = enb_fteid->teid;

  m_logger.info("GTP-C Modify bearer request -- S-GW Control TEID %d", sgw_ctr_fteid.teid);
  struct in_addr addr;
  addr.s_addr = enb_fteid->ipv4;
  m_logger.info("GTP-C Modify bearer request -- S1-U TEID 0x%x, IP %s", enb_fteid->teid, inet_ntoa(addr));

  // Send msg to SPGW
  return send_s11_pdu(mb_req_pdu);
}

void mme_gtpc::handle_modify_bearer_response(srsran::gtpc_pdu* pdu)
{
  const auto session = m_sessions_by_teid.find(pdu->header.teid);
  if (session == m_sessions_by_teid.end()) {
    return;
  }
  const auto& response = pdu->choice.modify_bearer_response;
  const auto ebi = response.eps_bearer_context_modified.ebi;
  if (ebi != session->second.second || response.cause.cause_value != srsran::GTPC_CAUSE_VALUE_REQUEST_ACCEPTED) {
    m_logger.warning("Modify Bearer failed for EBI %u", session->second.second);
    if (session->second.second == ims_bearer_id) {
      auto* ue = m_s1ap->find_nas_ctx_from_imsi(session->second.first);
      if (ue != nullptr) {
        ue->fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
      }
    }
    return;
  }
  m_s1ap->activate_eps_bearer(session->second.first, ebi);
}

bool mme_gtpc::send_delete_session_request(uint64_t imsi)
{
  const bool ims_released = send_delete_ims_session(imsi);
  return delete_session({imsi, data_bearer_id}) && ims_released;
}

bool mme_gtpc::send_delete_ims_session(uint64_t imsi)
{
  return delete_session({imsi, ims_bearer_id});
}

bool mme_gtpc::delete_session(session_id session)
{
  const auto ctx = m_sessions.find(session);
  if (ctx == m_sessions.end()) {
    return true;
  }
  bool sent = true;
  if (ctx->second.sgw_ctr_fteid.teid != 0) {
    srsran::gtpc_pdu pdu{};
    pdu.header.teid_present = true;
    pdu.header.teid = ctx->second.sgw_ctr_fteid.teid;
    pdu.header.type = srsran::GTPC_MSG_TYPE_DELETE_SESSION_REQUEST;
    pdu.choice.delete_session_request.cause.cause_value = srsran::GTPC_CAUSE_VALUE_ISR_DEACTIVATION;
    sent = send_s11_pdu(pdu);
  }
  m_sessions_by_teid.erase(ctx->second.mme_ctr_fteid.teid);
  m_sessions.erase(ctx);
  return sent;
}

void mme_gtpc::send_release_access_bearers_request(uint64_t imsi)
{
  for (const auto ebi : {data_bearer_id, ims_bearer_id}) {
    const auto ctx = m_sessions.find({imsi, ebi});
    if (ctx != m_sessions.end() && ctx->second.sgw_ctr_fteid.teid != 0) {
      srsran::gtpc_pdu pdu{};
      pdu.header.teid_present = true;
      pdu.header.teid = ctx->second.sgw_ctr_fteid.teid;
      pdu.header.type = srsran::GTPC_MSG_TYPE_RELEASE_ACCESS_BEARERS_REQUEST;
      send_s11_pdu(pdu);
    }
  }
}

bool mme_gtpc::handle_downlink_data_notification(srsran::gtpc_pdu* pdu)
{
  const auto session = m_sessions_by_teid.find(pdu->header.teid);
  const auto& notification = pdu->choice.downlink_data_notification;
  if (session == m_sessions_by_teid.end() || !notification.eps_bearer_id_present ||
      notification.eps_bearer_id != session->second.second) {
    m_logger.warning("Downlink data notification did not match an EPS session");
    return false;
  }
  return m_s1ap->send_paging(session->second.first, session->second.second);
}

bool mme_gtpc::send_downlink_data_notification_failure_indication(uint64_t imsi, enum srsran::gtpc_cause_value cause)
{
  bool sent = false;
  for (const auto ebi : {data_bearer_id, ims_bearer_id}) {
    const auto ctx = m_sessions.find({imsi, ebi});
    if (ctx != m_sessions.end() && ctx->second.sgw_ctr_fteid.teid != 0) {
      srsran::gtpc_pdu pdu{};
      pdu.header.teid_present = true;
      pdu.header.teid = ctx->second.sgw_ctr_fteid.teid;
      pdu.header.type = srsran::GTPC_MSG_TYPE_DOWNLINK_DATA_NOTIFICATION_FAILURE_INDICATION;
      pdu.choice.downlink_data_notification_failure_indication.cause.cause_value = cause;
      sent = send_s11_pdu(pdu) || sent;
    }
  }
  return sent;
}

} // namespace srsepc

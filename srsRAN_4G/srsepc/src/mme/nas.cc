// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/s1ap.h"
#include "srsepc/hdr/mme/s1ap_nas_transport.h"
#include "srsepc/hdr/mme/sms_service.h"
#include "srsran/common/liblte_security.h"
#include "srsran/common/security.h"
#include <cmath>
#include <inttypes.h> // for printing uint64_t
#include <time.h>

namespace srsepc {
namespace {

void save_attach_capabilities(emm_ctx_t& context, const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT& request)
{
  context.attach_type = request.eps_attach_type;
  context.voice_centric = request.voice_domain_pref_and_ue_usage_setting_present &&
                          request.voice_domain_pref_and_ue_usage_setting.ue_usage_setting ==
                              LIBLTE_MME_UE_USAGE_SETTING_VOICE_CENTRIC;
  context.sms_only_requested = request.additional_update_type_present &&
                               request.additional_update_type == LIBLTE_MME_ADDITIONAL_UPDATE_TYPE_SMS_ONLY;
}

struct local_tau_request {
  LIBLTE_MME_EPS_MOBILE_ID_GUTI_STRUCT guti{};
  bool active = false;
};

bool decode_local_tau(srsran::byte_buffer_t* pdu, local_tau_request& request)
{
  // The caller handles security before decoding ciphered uplink NAS. A local TAU
  // identifies a current EPS context by its old GUTI (11 byte value).
  constexpr size_t guti_offset = 9;
  constexpr uint8_t guti_length = 11;
  if (pdu->N_bytes < guti_offset + 1 + guti_length || pdu->msg[6] != LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT ||
      pdu->msg[7] != LIBLTE_MME_MSG_TYPE_TRACKING_AREA_UPDATE_REQUEST || pdu->msg[guti_offset] != guti_length ||
      (pdu->msg[guti_offset + 1] & 7) != LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
    return false;
  }
  uint8_t* update = pdu->msg + 8;
  LIBLTE_MME_EPS_UPDATE_TYPE_STRUCT type{};
  liblte_mme_unpack_eps_update_type_ie(&update, 0, &type);
  if (type.type != LIBLTE_MME_EPS_UPDATE_TYPE_PERIODIC_UPDATING && type.type != LIBLTE_MME_EPS_UPDATE_TYPE_TA_UPDATING) {
    return false;
  }
  uint8_t* identity = pdu->msg + guti_offset;
  LIBLTE_MME_EPS_MOBILE_ID_STRUCT id{};
  if (liblte_mme_unpack_eps_mobile_id_ie(&identity, &id) != LIBLTE_SUCCESS) {
    return false;
  }
  request.guti = id.guti;
  request.active = type.active_flag;
  return true;
}

bool same_guti(const LIBLTE_MME_EPS_MOBILE_ID_GUTI_STRUCT& a, const LIBLTE_MME_EPS_MOBILE_ID_GUTI_STRUCT& b)
{
  return a.mcc == b.mcc && a.mnc == b.mnc && a.mme_group_id == b.mme_group_id && a.mme_code == b.mme_code &&
         a.m_tmsi == b.m_tmsi;
}

} // namespace

nas::nas(const nas_init_t& args, const nas_if_t& itf) :
  m_gtpc(itf.gtpc),
  m_s1ap(itf.s1ap),
  m_hss(itf.hss),
  m_mme(itf.mme),
  m_sms(itf.sms),
  m_mcc(args.mcc),
  m_mnc(args.mnc),
  m_mme_group(args.mme_group),
  m_mme_code(args.mme_code),
  m_tac(args.tac),
  m_apn(args.apn),
  m_dns(args.dns),
  m_full_net_name(args.full_net_name),
  m_short_net_name(args.short_net_name),
  m_send_emm_information(args.send_emm_information),
  m_t3413(args.paging_timer),
  m_tau_minutes(args.tau_minutes),
  m_pcscf_ipv4(args.ims_pcscf_ipv4),
  m_ims_lab_vops_probe_imsi(args.ims_lab_vops_probe_imsi),
  m_lab_vops_compatibility(args.lab_vops_compatibility),
  m_request_imeisv(args.request_imeisv),
  m_lac(args.lac)
{
  m_sec_ctx.integ_algo  = args.integ_algo;
  m_sec_ctx.cipher_algo = args.cipher_algo;
  m_logger.debug("NAS Context Initialized. MCC: 0x%x, MNC 0x%x", m_mcc, m_mnc);
}

void nas::reset()
{
  reset_esm_contexts();
  m_emm_ctx = {};
  m_ecm_ctx = {};

  srsran::INTEGRITY_ALGORITHM_ID_ENUM integ_algo  = m_sec_ctx.integ_algo;
  srsran::CIPHERING_ALGORITHM_ID_ENUM cipher_algo = m_sec_ctx.cipher_algo;
  m_sec_ctx                                       = {};
  m_sec_ctx.integ_algo                            = integ_algo;
  m_sec_ctx.cipher_algo                           = cipher_algo;
}

void nas::reset_esm_contexts()
{
  finish_ims_setup();
  for (size_t i = 0; i < MAX_ERABS_PER_UE; ++i) {
    m_esm_ctx[i] = {};
    m_esm_ctx[i].erab_id = i;
  }
}

/**********************************
 *
 * Handle UE Initiating Messages
 *
 ********************************/
bool nas::handle_attach_request(uint32_t                enb_ue_s1ap_id,
                                struct sctp_sndrcvinfo* enb_sri,
                                srsran::byte_buffer_t*  nas_rx,
                                const nas_init_t&       args,
                                const nas_if_t&         itf)
{
  uint32_t                                       m_tmsi      = 0;
  uint64_t                                       imsi        = 0;
  LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT           attach_req  = {};
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};
  auto&                                          nas_logger  = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Get NAS Attach Request and PDN connectivity request messages
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Error unpacking NAS attach request. Error: %s", liblte_error_text[err]);
    return false;
  }
  // Get PDN Connectivity Request*/
  err = liblte_mme_unpack_pdn_connectivity_request_msg(&attach_req.esm_msg, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Error unpacking NAS PDN Connectivity Request. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Get UE IMSI
  if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }
    srsran::console("Attach request -- IMSI: %015" PRIu64 "\n", imsi);
    nas_logger.info("Attach request -- IMSI: %015" PRIu64 "", imsi);
  } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
    m_tmsi = attach_req.eps_mobile_id.guti.m_tmsi;
    imsi   = s1ap->find_imsi_from_m_tmsi(m_tmsi);
    srsran::console("Attach request -- M-TMSI: 0x%x\n", m_tmsi);
    nas_logger.info("Attach request -- M-TMSI: 0x%x", m_tmsi);
  } else {
    nas_logger.error("Unhandled Mobile Id type in attach request");
    return false;
  }

  // Log Attach Request Information
  srsran::console("Attach request -- eNB-UE S1AP Id: %d\n", enb_ue_s1ap_id);
  nas_logger.info("Attach request -- eNB-UE S1AP Id: %d", enb_ue_s1ap_id);
  srsran::console("Attach request -- Attach type: %d\n", attach_req.eps_attach_type);
  nas_logger.info("Attach request -- Attach type: %d", attach_req.eps_attach_type);
  if (attach_req.voice_domain_pref_and_ue_usage_setting_present) {
    const auto& preference = attach_req.voice_domain_pref_and_ue_usage_setting;
    nas_logger.info("Attach request -- UE usage setting: %s, voice preference: %s",
                    liblte_mme_ue_usage_setting_text[preference.ue_usage_setting],
                    liblte_mme_voice_domain_pref_text[preference.voice_domain_pref]);
  }
  if (attach_req.additional_update_type_present) {
    nas_logger.info("Attach request -- SMS-only requested: %s",
                    attach_req.additional_update_type == LIBLTE_MME_ADDITIONAL_UPDATE_TYPE_SMS_ONLY ? "yes" : "no");
  }
  srsran::console("Attach Request -- UE Network Capabilities EEA: %d%d%d%d%d%d%d%d\n",
                  attach_req.ue_network_cap.eea[0],
                  attach_req.ue_network_cap.eea[1],
                  attach_req.ue_network_cap.eea[2],
                  attach_req.ue_network_cap.eea[3],
                  attach_req.ue_network_cap.eea[4],
                  attach_req.ue_network_cap.eea[5],
                  attach_req.ue_network_cap.eea[6],
                  attach_req.ue_network_cap.eea[7]);
  nas_logger.info("Attach Request -- UE Network Capabilities EEA: %d%d%d%d%d%d%d%d",
                  attach_req.ue_network_cap.eea[0],
                  attach_req.ue_network_cap.eea[1],
                  attach_req.ue_network_cap.eea[2],
                  attach_req.ue_network_cap.eea[3],
                  attach_req.ue_network_cap.eea[4],
                  attach_req.ue_network_cap.eea[5],
                  attach_req.ue_network_cap.eea[6],
                  attach_req.ue_network_cap.eea[7]);
  srsran::console("Attach Request -- UE Network Capabilities EIA: %d%d%d%d%d%d%d%d\n",
                  attach_req.ue_network_cap.eia[0],
                  attach_req.ue_network_cap.eia[1],
                  attach_req.ue_network_cap.eia[2],
                  attach_req.ue_network_cap.eia[3],
                  attach_req.ue_network_cap.eia[4],
                  attach_req.ue_network_cap.eia[5],
                  attach_req.ue_network_cap.eia[6],
                  attach_req.ue_network_cap.eia[7]);
  nas_logger.info("Attach Request -- UE Network Capabilities EIA: %d%d%d%d%d%d%d%d",
                  attach_req.ue_network_cap.eia[0],
                  attach_req.ue_network_cap.eia[1],
                  attach_req.ue_network_cap.eia[2],
                  attach_req.ue_network_cap.eia[3],
                  attach_req.ue_network_cap.eia[4],
                  attach_req.ue_network_cap.eia[5],
                  attach_req.ue_network_cap.eia[6],
                  attach_req.ue_network_cap.eia[7]);
  srsran::console("Attach Request -- MS Network Capabilities Present: %s\n",
                  attach_req.ms_network_cap_present ? "true" : "false");
  nas_logger.info("Attach Request -- MS Network Capabilities Present: %s",
                  attach_req.ms_network_cap_present ? "true" : "false");
  srsran::console("PDN Connectivity Request -- EPS Bearer Identity requested: %d\n", pdn_con_req.eps_bearer_id);
  nas_logger.info("PDN Connectivity Request -- EPS Bearer Identity requested: %d", pdn_con_req.eps_bearer_id);
  srsran::console("PDN Connectivity Request -- Procedure Transaction Id: %d\n", pdn_con_req.proc_transaction_id);
  nas_logger.info("PDN Connectivity Request -- Procedure Transaction Id: %d", pdn_con_req.proc_transaction_id);
  srsran::console("PDN Connectivity Request -- ESM Information Transfer requested: %s\n",
                  pdn_con_req.esm_info_transfer_flag_present ? "true" : "false");
  nas_logger.info("PDN Connectivity Request -- ESM Information Transfer requested: %s",
                  pdn_con_req.esm_info_transfer_flag_present ? "true" : "false");

  // Get NAS Context if UE is known
  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL) {
    // Get attach type from attach request
    if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
      nas::handle_imsi_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
    } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
      nas::handle_guti_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
    } else {
      return false;
    }
  } else {
    nas_logger.info("Attach Request -- Found previously attached UE.");
    srsran::console("Attach Request -- Found previously attach UE.\n");
    if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
      nas::handle_imsi_attach_request_known_ue(
          nas_ctx, enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, nas_rx, args, itf);
    } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
      nas::handle_guti_attach_request_known_ue(
          nas_ctx, enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, nas_rx, args, itf);
    } else {
      return false;
    }
  }
  return true;
}

bool nas::handle_imsi_attach_request_unknown_ue(uint32_t                                              enb_ue_s1ap_id,
                                                struct sctp_sndrcvinfo*                               enb_sri,
                                                const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                                const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                                const nas_init_t&                                     args,
                                                const nas_if_t&                                       itf)
{
  nas*                         nas_ctx;
  srsran::unique_byte_buffer_t nas_tx;
  auto&                        nas_logger = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Get IMSI
  uint64_t imsi = 0;
  for (int i = 0; i <= 14; i++) {
    imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
  }

  // Create UE context
  nas_ctx = new nas(args, itf);

  // Save IMSI, eNB UE S1AP Id, MME UE S1AP Id and make sure UE is EMM_DEREGISTERED
  nas_ctx->m_emm_ctx.imsi           = imsi;
  nas_ctx->m_emm_ctx.state          = EMM_STATE_DEREGISTERED;
  nas_ctx->m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_ctx->m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  // Save UE network capabilities
  memcpy(
      &nas_ctx->m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
  nas_ctx->m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
  if (attach_req.ms_network_cap_present) {
    memcpy(&nas_ctx->m_sec_ctx.ms_network_cap,
           &attach_req.ms_network_cap,
           sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
  }

  uint8_t eps_bearer_id                       = pdn_con_req.eps_bearer_id; // TODO: Unused
  nas_ctx->m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

  // Initialize NAS count
  nas_ctx->m_sec_ctx.ul_nas_count = 0;
  nas_ctx->m_sec_ctx.dl_nas_count = 0;

  // Set eNB information
  memcpy(&nas_ctx->m_ecm_ctx.enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

  // Save whether secure ESM information transfer is necessary
  nas_ctx->m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

  nas_ctx->reset_esm_contexts();

  // Save attach request type
  save_attach_capabilities(nas_ctx->m_emm_ctx, attach_req);

  // Get Authentication Vectors from HSS
  if (!hss->gen_auth_info_answer(nas_ctx->m_emm_ctx.imsi,
                                 nas_ctx->m_sec_ctx.k_asme,
                                 nas_ctx->m_sec_ctx.autn,
                                 nas_ctx->m_sec_ctx.rand,
                                 nas_ctx->m_sec_ctx.xres)) {
    srsran::console("User not found. IMSI %015" PRIu64 "\n", nas_ctx->m_emm_ctx.imsi);
    nas_logger.info("User not found. IMSI %015" PRIu64 "", nas_ctx->m_emm_ctx.imsi);
    return false;
  }

  // Allocate eKSI for this authentication vector
  // Here we assume a new security context thus a new eKSI
  nas_ctx->m_sec_ctx.eksi = 0;

  // Save the UE context
  s1ap->add_nas_ctx_to_imsi_map(nas_ctx);
  s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
  s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);

  // Pack NAS Authentication Request in Downlink NAS Transport msg
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_ctx->pack_authentication_request(nas_tx.get());

  // Send reply to eNB
  s1ap->send_downlink_nas_transport(
      nas_ctx->m_ecm_ctx.enb_ue_s1ap_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), nas_ctx->m_ecm_ctx.enb_sri);

  nas_logger.info("Downlink NAS: Sending Authentication Request");
  srsran::console("Downlink NAS: Sending Authentication Request\n");
  return true;
}

bool nas::handle_imsi_attach_request_known_ue(nas*                                                  nas_ctx,
                                              uint32_t                                              enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo*                               enb_sri,
                                              const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                              const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                              srsran::byte_buffer_t*                                nas_rx,
                                              const nas_init_t&                                     args,
                                              const nas_if_t&                                       itf)
{
  bool  err;
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Delete previous GTP-U session
  gtpc->send_delete_session_request(nas_ctx->m_emm_ctx.imsi);

  // Release previous context in the eNB, if present
  if (nas_ctx->m_ecm_ctx.mme_ue_s1ap_id != 0) {
    s1ap->send_ue_context_release_command(nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);
  }
  // Delete previous NAS context
  s1ap->delete_ue_ctx(nas_ctx->m_emm_ctx.imsi);

  // Handle new attach
  err = nas::handle_imsi_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
  return err;
}

bool nas::handle_guti_attach_request_unknown_ue(uint32_t                                              enb_ue_s1ap_id,
                                                struct sctp_sndrcvinfo*                               enb_sri,
                                                const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                                const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                                const nas_init_t&                                     args,
                                                const nas_if_t&                                       itf)

{
  nas*                         nas_ctx;
  srsran::unique_byte_buffer_t nas_tx;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Create new NAS context.
  nas_ctx = new nas(args, itf);

  // Could not find IMSI from M-TMSI, send Id request
  // The IMSI will be set when the identity response is received
  // Set EMM ctx
  nas_ctx->m_emm_ctx.imsi  = 0;
  nas_ctx->m_emm_ctx.state = EMM_STATE_DEREGISTERED;

  // Save UE network capabilities
  memcpy(
      &nas_ctx->m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
  nas_ctx->m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
  if (attach_req.ms_network_cap_present) {
    memcpy(&nas_ctx->m_sec_ctx.ms_network_cap,
           &attach_req.ms_network_cap,
           sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
  }
  // Initialize NAS count
  nas_ctx->m_sec_ctx.ul_nas_count             = 0;
  nas_ctx->m_sec_ctx.dl_nas_count             = 0;
  nas_ctx->m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

  // Set ECM context
  nas_ctx->m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_ctx->m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  uint8_t eps_bearer_id = pdn_con_req.eps_bearer_id;

  // Save attach request type
  save_attach_capabilities(nas_ctx->m_emm_ctx, attach_req);

  // Save whether ESM information transfer is necessary
  nas_ctx->m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

  // Add eNB info to UE ctxt
  memcpy(&nas_ctx->m_ecm_ctx.enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

  nas_ctx->reset_esm_contexts();

  // Store temporary ue context
  s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
  s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);

  // Send Identity Request
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    srslog::fetch_basic_logger("NAS").error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_ctx->pack_identity_request(nas_tx.get());
  s1ap->send_downlink_nas_transport(
      nas_ctx->m_ecm_ctx.enb_ue_s1ap_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), nas_ctx->m_ecm_ctx.enb_sri);

  return true;
}

bool nas::handle_guti_attach_request_known_ue(nas*                                                  nas_ctx,
                                              uint32_t                                              enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo*                               enb_sri,
                                              const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                              const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                              srsran::byte_buffer_t*                                nas_rx,
                                              const nas_init_t&                                     args,
                                              const nas_if_t&                                       itf)
{
  srsran::unique_byte_buffer_t nas_tx;
  auto&                        nas_logger = srslog::fetch_basic_logger("NAS");

  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  srsran::console("Found UE context. IMSI: %015" PRIu64 ", old eNB UE S1ap Id %d, old MME UE S1AP Id %d\n",
                  emm_ctx->imsi,
                  ecm_ctx->enb_ue_s1ap_id,
                  ecm_ctx->mme_ue_s1ap_id);

  const bool     msg_valid             = nas_ctx->integrity_check(nas_rx);
  const bool     previously_registered = emm_ctx->state != EMM_STATE_DEREGISTERED;
  const uint32_t previous_mme_ue_id    = ecm_ctx->mme_ue_s1ap_id;

  if (previous_mme_ue_id != 0) {
    s1ap->send_ue_context_release_command(previous_mme_ue_id);
    if (!s1ap->release_ue_ecm_ctx(previous_mme_ue_id)) {
      return false;
    }
  }
  if (previously_registered) {
    nas_logger.info("Received a new GUTI Attach Request from a registered UE");
    gtpc->send_delete_session_request(emm_ctx->imsi);
  }

  // Both attach branches answer the PDN transaction carried by this request.
  emm_ctx->state                    = EMM_STATE_DEREGISTERED;
  emm_ctx->procedure_transaction_id = pdn_con_req.proc_transaction_id;
  save_attach_capabilities(*emm_ctx, attach_req);
  ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
  ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
  ecm_ctx->enb_sri       = *enb_sri;
  ecm_ctx->eit           = pdn_con_req.esm_info_transfer_flag_present;
  nas_ctx->reset_esm_contexts();
  s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
  s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, ecm_ctx->mme_ue_s1ap_id);

  if (msg_valid && !previously_registered) {
    srsran::console(
        "GUTI Attach -- NAS Integrity OK. UL count %d, DL count %d\n", sec_ctx->ul_nas_count, sec_ctx->dl_nas_count);
    nas_logger.info(
        "GUTI Attach -- NAS Integrity OK. UL count %d, DL count %d", sec_ctx->ul_nas_count, sec_ctx->dl_nas_count);

    // Re-generate K_eNB
    srsran::security_generate_k_enb(sec_ctx->k_asme, sec_ctx->ul_nas_count, sec_ctx->k_enb);
    nas_logger.info("Generating KeNB with UL NAS COUNT: %d", sec_ctx->ul_nas_count);
    srsran::console("Generating KeNB with UL NAS COUNT: %d\n", sec_ctx->ul_nas_count);

    // Send reply
    nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    if (ecm_ctx->eit) {
      srsran::console("Secure ESM information transfer requested.\n");
      nas_logger.info("Secure ESM information transfer requested.");
      nas_ctx->pack_esm_information_request(nas_tx.get());
      s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    } else {
      // Get subscriber info from HSS
      uint8_t default_bearer = 5;
      hss->gen_update_loc_answer(emm_ctx->imsi, &nas_ctx->m_esm_ctx[default_bearer].qci);
      nas_logger.debug("Getting subscription information -- QCI %d", nas_ctx->m_esm_ctx[default_bearer].qci);
      srsran::console("Getting subscription information -- QCI %d\n", nas_ctx->m_esm_ctx[default_bearer].qci);
      gtpc->send_create_session_request(emm_ctx->imsi);
    }
    sec_ctx->ul_nas_count++;
    return true;
  } else {
    sec_ctx->ul_nas_count = 0;
    sec_ctx->dl_nas_count = 0;
    nas_logger.info("Restarting GUTI attach authentication: %s",
                    msg_valid ? "new attach from registered UE" : "NAS integrity check failed");

    // Get Authentication Vectors from HSS
    if (!hss->gen_auth_info_answer(emm_ctx->imsi, sec_ctx->k_asme, sec_ctx->autn, sec_ctx->rand, sec_ctx->xres)) {
      srsran::console("User not found. IMSI %015" PRIu64 "\n", emm_ctx->imsi);
      nas_logger.info("User not found. IMSI %015" PRIu64 "", emm_ctx->imsi);
      return false;
    }

    // Restarting security context. Reseting eKSI to 0.
    sec_ctx->eksi = 0;
    nas_tx        = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_ctx->pack_authentication_request(nas_tx.get());

    // Send reply to eNB
    s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    nas_logger.info("Downlink NAS: Sent Authentication Request");
    srsran::console("Downlink NAS: Sent Authentication Request\n");
    return true;
  }
}

// Service Requests
bool nas::handle_service_request(uint32_t                m_tmsi,
                                 uint32_t                enb_ue_s1ap_id,
                                 struct sctp_sndrcvinfo* enb_sri,
                                 srsran::byte_buffer_t*  nas_rx,
                                 const nas_init_t&       args,
                                 const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  nas_logger.info("Service request -- S-TMSI 0x%x", m_tmsi);
  srsran::console("Service request -- S-TMSI 0x%x\n", m_tmsi);
  nas_logger.info("Service request -- eNB UE S1AP Id %d", enb_ue_s1ap_id);
  srsran::console("Service request -- eNB UE S1AP Id %d\n", enb_ue_s1ap_id);

  bool                                  mac_valid = false;
  LIBLTE_MME_SERVICE_REQUEST_MSG_STRUCT service_req;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;
  mme_interface_nas*  mme  = itf.mme;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_service_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &service_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Could not unpack service request");
    return false;
  }

  uint64_t imsi = s1ap->find_imsi_from_m_tmsi(m_tmsi);
  if (imsi == 0) {
    srsran::console("Could not find IMSI from M-TMSI. M-TMSI 0x%x\n", m_tmsi);
    nas_logger.error("Could not find IMSI from M-TMSI. M-TMSI 0x%x", m_tmsi);
    nas nas_tmp(args, itf);
    nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
    nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_tmp.pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    return true;
  }

  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL || nas_ctx->m_emm_ctx.state != EMM_STATE_REGISTERED) {
    srsran::console("UE is not EMM-Registered.\n");
    nas_logger.error("UE is not EMM-Registered.");
    nas nas_tmp(args, itf);
    nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
    nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_tmp.pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    return true;
  }
  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  mac_valid = nas_ctx->short_integrity_check(nas_rx);
  if (mac_valid) {
    srsran::console("Service Request -- Short MAC valid\n");
    nas_logger.info("Service Request -- Short MAC valid");
    if (ecm_ctx->state == ECM_STATE_CONNECTED) {
      // Release previous context
      nas_logger.info("Service Request -- Releasing previouse ECM context. eNB S1AP Id %d, MME UE S1AP Id %d",
                      ecm_ctx->enb_ue_s1ap_id,
                      ecm_ctx->mme_ue_s1ap_id);
      s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
    }

    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;

    // UE not connect. Connect normally.
    srsran::console("Service Request -- User is ECM DISCONNECTED\n");
    nas_logger.info("Service Request -- User is ECM DISCONNECTED");

    // Create ECM context
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    // Set eNB information
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

    // Save whether secure ESM information transfer is necessary
    ecm_ctx->eit = false;

    // Get UE IP, and uplink F-TEID
    if (emm_ctx->ue_ip.s_addr == 0) {
      nas_logger.error("UE has no valid IP assigned upon reception of service request");
    }

    srsran::console("UE previously assigned IP: %s\n", inet_ntoa(emm_ctx->ue_ip));

    // Re-generate K_eNB
    srsran::security_generate_k_enb(sec_ctx->k_asme, sec_ctx->ul_nas_count, sec_ctx->k_enb);
    nas_logger.info("Generating KeNB with UL NAS COUNT: %d", sec_ctx->ul_nas_count);
    srsran::console("Generating KeNB with UL NAS COUNT: %d\n", sec_ctx->ul_nas_count);
    srsran::console("UE Ctr TEID %d\n", emm_ctx->sgw_ctrl_fteid.teid);

    // Stop T3413 if running
    if (mme->is_nas_timer_running(T_3413, emm_ctx->imsi)) {
      mme->remove_nas_timer(T_3413, emm_ctx->imsi);
    }

    // Track the resumed UE on the new association as well as by S1AP id.
    if (!s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx)) {
      return false;
    }
    if (!s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, ecm_ctx->mme_ue_s1ap_id) ||
        !s1ap->send_initial_context_setup_request(imsi, data_bearer_id)) {
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
      return false;
    }
    sec_ctx->ul_nas_count++;
  } else {
    srsran::console("Service Request -- Short MAC invalid\n");
    nas_logger.info("Service Request -- Short MAC invalid");
    if (ecm_ctx->state == ECM_STATE_CONNECTED) {
      // Release previous context
      nas_logger.info("Service Request -- Releasing previouse ECM context. eNB S1AP Id %d, MME UE S1AP Id %d",
                      ecm_ctx->enb_ue_s1ap_id,
                      ecm_ctx->mme_ue_s1ap_id);
      s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
    }

    // Reset and store context with new mme s1ap id
    nas_ctx->reset();
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
    s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
    s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_ctx->pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_UE_IDENTITY_CANNOT_BE_DERIVED_BY_THE_NETWORK);
    s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);

    srsran::console("Service Request -- Short MAC invalid. Sending service reject.\n");
    nas_logger.warning("Service Request -- Short MAC invalid. Sending service reject.");
    nas_logger.info("Service Reject -- eNB_UE_S1AP_ID %d MME_UE_S1AP_ID %d.", enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id);
  }
  return true;
}

bool nas::handle_detach_request(uint32_t                m_tmsi,
                                uint32_t                enb_ue_s1ap_id,
                                struct sctp_sndrcvinfo* enb_sri,
                                srsran::byte_buffer_t*  nas_rx,
                                const nas_init_t&       args,
                                const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  nas_logger.info("Detach Request -- S-TMSI 0x%x", m_tmsi);
  srsran::console("Detach Request -- S-TMSI 0x%x\n", m_tmsi);
  nas_logger.info("Detach Request -- eNB UE S1AP Id %d", enb_ue_s1ap_id);
  srsran::console("Detach Request -- eNB UE S1AP Id %d\n", enb_ue_s1ap_id);

  bool                                 mac_valid = false;
  LIBLTE_MME_DETACH_REQUEST_MSG_STRUCT detach_req;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_detach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &detach_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Could not unpack detach request");
    return false;
  }

  uint64_t imsi = s1ap->find_imsi_from_m_tmsi(m_tmsi);
  if (imsi == 0) {
    srsran::console("Could not find IMSI from M-TMSI. M-TMSI 0x%x\n", m_tmsi);
    nas_logger.error("Could not find IMSI from M-TMSI. M-TMSI 0x%x", m_tmsi);
    return true;
  }

  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL) {
    srsran::console("Could not find UE context from IMSI\n");
    nas_logger.error("Could not find UE context from IMSI");
    return true;
  }

  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  // TS 24.301, Sec 5.5.2.2.1, UE initiated detach request
  if (detach_req.detach_type.switch_off == 0) {
    // UE expects detach accept
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }

    LIBLTE_MME_DETACH_ACCEPT_MSG_STRUCT detach_accept = {};
    err                                               = liblte_mme_pack_detach_accept_msg(&detach_accept,
                                            LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS,
                                            sec_ctx->dl_nas_count,
                                            (LIBLTE_BYTE_MSG_STRUCT*)nas_tx.get());
    if (err != LIBLTE_SUCCESS) {
      nas_logger.error("Error packing Detach Accept\n");
    }

    nas_logger.info("Sending detach accept.\n");
    sec_ctx->dl_nas_count++;
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, s1ap->get_next_mme_ue_s1ap_id(), nas_tx.get(), *enb_sri);
  } else {
    nas_logger.info("UE is switched off\n");
  }

  gtpc->send_delete_session_request(emm_ctx->imsi);
  emm_ctx->state = EMM_STATE_DEREGISTERED;
  sec_ctx->ul_nas_count++;

  nas_ctx->reset_esm_contexts();

  srsran::console("Received. M-TMSI 0x%x\n", m_tmsi);
  // Received detach request as an initial UE message
  // eNB created new ECM context to send the detach request; this needs to be cleared.
  ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
  ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
  s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
  return true;
}

bool nas::handle_tracking_area_update_request(uint32_t                m_tmsi,
                                              uint32_t                enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo* enb_sri,
                                              srsran::byte_buffer_t*  nas_rx,
                                              const nas_init_t&       args,
                                              const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  s1ap_interface_nas* s1ap = itf.s1ap;
  local_tau_request request;
  if (nas_rx->N_bytes < 2) {
    return false;
  }
  const bool protected_request = (nas_rx->msg[0] >> 4) == LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY;
  if (protected_request && decode_local_tau(nas_rx, request)) {
    const uint64_t imsi = s1ap->find_imsi_from_m_tmsi(request.guti.m_tmsi);
    nas*           ue   = imsi == 0 ? nullptr : s1ap->find_nas_ctx_from_imsi(imsi);
    if (ue != nullptr && ue->m_emm_ctx.state == EMM_STATE_REGISTERED && ue->m_emm_ctx.ue_ip.s_addr != 0 &&
        same_guti(request.guti, ue->m_sec_ctx.guti) && (m_tmsi == 0 || m_tmsi == request.guti.m_tmsi)) {
      const auto expected_count = ue->m_sec_ctx.ul_nas_count;
      if (!ue->integrity_check(nas_rx) || ue->m_sec_ctx.ul_nas_count < expected_count) {
        ue->m_sec_ctx.ul_nas_count = expected_count;
        nas_logger.warning("Discarded unauthenticated or repeated initial TAU");
        return false;
      }

      auto reply = srsran::make_byte_buffer();
      if (!reply || !ue->pack_tracking_area_update_accept(reply.get())) {
        return false;
      }

      auto& ecm = ue->m_ecm_ctx;
      if (ecm.mme_ue_s1ap_id != 0) {
        if (ecm.state == ECM_STATE_CONNECTED) {
          s1ap->send_ue_context_release_command(ecm.mme_ue_s1ap_id);
        }
        s1ap->release_ue_ecm_ctx(ecm.mme_ue_s1ap_id);
      }
      ecm.enb_sri = *enb_sri;
      ecm.enb_ue_s1ap_id = enb_ue_s1ap_id;
      ecm.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
      if (!s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(ue)) {
        return false;
      }
      if (!s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, ecm.mme_ue_s1ap_id)) {
        s1ap->release_ue_ecm_ctx(ecm.mme_ue_s1ap_id);
        return false;
      }

      bool sent;
      if (request.active) {
        srsran::security_generate_k_enb(ue->m_sec_ctx.k_asme, ue->m_sec_ctx.ul_nas_count, ue->m_sec_ctx.k_enb);
        ue->protect_downlink_nas(reply.get());
        sent = s1ap->send_initial_context_setup_request(imsi, 5, reply.get());
      } else {
        sent = ue->send_protected_nas(reply.get());
      }
      ++ue->m_sec_ctx.ul_nas_count;
      if (!sent) {
        s1ap->release_ue_ecm_ctx(ecm.mme_ue_s1ap_id);
        return false;
      }
      if (request.active && itf.mme->is_nas_timer_running(T_3413, imsi)) {
        itf.mme->remove_nas_timer(T_3413, imsi);
      }
      if (!request.active) {
        // Only the transient signalling connection is released; PDN and IP survive.
        ecm.state = ECM_STATE_CONNECTED;
        s1ap->send_ue_context_release_command(ecm.mme_ue_s1ap_id);
      }
      nas_logger.info("Accepted local initial TAU; existing EPS session retained, active flag %u", request.active);
      return true;
    }
  }

  // A UE that has lost its MME context must attach again.
  nas_logger.info("No supported local EPS context for initial TAU");

  nas nas_tmp(args, itf);
  nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_tmp.pack_tracking_area_update_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
  s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
  return true;
}

/***************************************
 *
 * Handle Uplink NAS Transport messages
 *
 ***************************************/
bool nas::handle_attach_request(srsran::byte_buffer_t* nas_rx)
{
  uint32_t                                       m_tmsi      = 0;
  uint64_t                                       imsi        = 0;
  LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT           attach_req  = {};
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};

  // Get NAS Attach Request and PDN connectivity request messages
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS attach request. Error: %s", liblte_error_text[err]);
    return false;
  }
  // Get PDN Connectivity Request*/
  err = liblte_mme_unpack_pdn_connectivity_request_msg(&attach_req.esm_msg, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS PDN Connectivity Request. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Get UE IMSI
  if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }
    srsran::console("Attach request -- IMSI: %015" PRIu64 "\n", imsi);
    m_logger.info("Attach request -- IMSI: %015" PRIu64 "", imsi);
  } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
    m_tmsi = attach_req.eps_mobile_id.guti.m_tmsi;
    imsi   = m_s1ap->find_imsi_from_m_tmsi(m_tmsi);
    srsran::console("Attach request -- M-TMSI: 0x%x\n", m_tmsi);
    m_logger.info("Attach request -- M-TMSI: 0x%x", m_tmsi);
  } else {
    m_logger.error("Unhandled Mobile Id type in attach request");
    return false;
  }

  // Is UE known?
  if (m_emm_ctx.imsi == 0) {
    m_logger.info("Attach request from Unkonwn UE");
    // Get IMSI
    uint64_t imsi = 0;
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }

    // Save IMSI, eNB UE S1AP Id, MME UE S1AP Id and make sure UE is EMM_DEREGISTERED
    m_emm_ctx.imsi  = imsi;
    m_emm_ctx.state = EMM_STATE_DEREGISTERED;

    // Save UE network capabilities
    memcpy(&m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
    m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
    if (attach_req.ms_network_cap_present) {
      memcpy(&m_sec_ctx.ms_network_cap, &attach_req.ms_network_cap, sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
    }

    uint8_t eps_bearer_id              = pdn_con_req.eps_bearer_id; // TODO: Unused
    m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

    // Initialize NAS count
    m_sec_ctx.ul_nas_count = 0;
    m_sec_ctx.dl_nas_count = 0;

    // Save whether secure ESM information transfer is necessary
    m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

    reset_esm_contexts();

    // Save attach request type
    save_attach_capabilities(m_emm_ctx, attach_req);

    // Get Authentication Vectors from HSS
    if (!m_hss->gen_auth_info_answer(
            m_emm_ctx.imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
      srsran::console("User not found. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
      m_logger.info("User not found. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
      return false;
    }

    // Allocate eKSI for this authentication vector
    // Here we assume a new security context thus a new eKSI
    m_sec_ctx.eksi = 0;

    // Save the UE context
    m_s1ap->add_nas_ctx_to_imsi_map(this);

    // Pack NAS Authentication Request in Downlink NAS Transport msg
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    pack_authentication_request(nas_tx.get());

    // Send reply to eNB
    m_s1ap->send_downlink_nas_transport(
        m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

    m_logger.info("DL NAS: Sending Authentication Request");
    srsran::console("DL NAS: Sending Authentication Request\n");
    return true;
  } else {
    m_logger.error("Attach request from known UE");
  }
  return true;
}

bool nas::handle_pdn_connectivity_request(srsran::byte_buffer_t* nas_rx)
{
  constexpr size_t security_header_size = 6;
  if (m_emm_ctx.state != EMM_STATE_REGISTERED || nas_rx->N_bytes < security_header_size + 4) {
    return false;
  }

  // The S1AP handler has verified and deciphered the outer NAS envelope.
  LIBLTE_BYTE_MSG_STRUCT                          esm         = {};
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};
  esm.N_bytes = nas_rx->N_bytes - security_header_size;
  if (esm.N_bytes > sizeof(esm.msg)) {
    return false;
  }
  memcpy(esm.msg, nas_rx->msg + security_header_size, esm.N_bytes);
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_pdn_connectivity_request_msg(&esm, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.warning("Malformed additional PDN Connectivity Request");
    return false;
  }
  if (pdn_con_req.eps_bearer_id != 0 || pdn_con_req.proc_transaction_id == 0 ||
      pdn_con_req.proc_transaction_id == 255) {
    m_logger.warning("Discarded additional PDN Connectivity Request with invalid EBI or PTI");
    return false;
  }

  const bool ims_apn = pdn_con_req.apn_present && strcmp(pdn_con_req.apn.apn, "ims") == 0;
  m_logger.info("Additional PDN request: PTI %u, %s, PDN type %u, ESM info transfer %s",
                pdn_con_req.proc_transaction_id,
                ims_apn ? "IMS APN" : (pdn_con_req.apn_present ? "non-IMS APN" : "APN unspecified"),
                pdn_con_req.pdn_type,
      (pdn_con_req.esm_info_transfer_flag_present && pdn_con_req.esm_info_transfer_flag) ? "yes" : "no");

  const uint8_t pti = pdn_con_req.proc_transaction_id;
  const bool request_apn = !pdn_con_req.apn_present && pdn_con_req.esm_info_transfer_flag_present &&
                           pdn_con_req.esm_info_transfer_flag == LIBLTE_MME_ESM_INFO_TRANSFER_FLAG_REQUIRED;
  if ((!ims_apn && !request_apn) || m_pcscf_ipv4 == 0 ||
      pdn_con_req.request_type != LIBLTE_MME_REQUEST_TYPE_INITIAL_REQUEST ||
      m_esm_ctx[data_bearer_id].state != ERAB_ACTIVE) {
    return reject_pdn_request(pti, LIBLTE_MME_ESM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED);
  }
  if (pdn_con_req.pdn_type != LIBLTE_MME_PDN_TYPE_IPV4 && pdn_con_req.pdn_type != LIBLTE_MME_PDN_TYPE_IPV4V6) {
    return reject_pdn_request(pti, LIBLTE_MME_ESM_CAUSE_PDN_TYPE_IPV4_ONLY_ALLOWED);
  }
  return start_ims_session(pti, pdn_con_req.pdn_type, request_apn);
}

bool nas::start_ims_session(uint8_t pti, uint8_t pdn_type, bool request_apn)
{
  auto& ims = m_esm_ctx[ims_bearer_id];
  if (ims.pti != 0) {
    // A repeat of the current establishment transaction waits for the S11 or E-RAB response.
    if (ims.pti == pti && !ims.nas_accepted) {
      return true;
    }
    return reject_pdn_request(pti, LIBLTE_MME_ESM_CAUSE_MULTIPLE_PDN_CONNECTIONS_FOR_A_GIVEN_APN_NOT_ALLOWED);
  }
  ims.erab_id = ims_bearer_id;
  ims.qci = 5;
  ims.pti = pti;
  ims.requested_pdn_type = pdn_type;
  ims.waiting_for_apn = request_apn;
  finish_ims_setup();
  if (!m_mme->add_nas_timer(std::chrono::seconds(15), T_IMS_SETUP, m_emm_ctx.imsi)) {
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
    return false;
  }
  if (request_apn) {
    auto pdu = srsran::make_byte_buffer();
    LIBLTE_MME_ESM_INFORMATION_REQUEST_MSG_STRUCT info{};
    info.proc_transaction_id = pti;
    if (pdu && srsran_mme_pack_esm_information_request_msg(
                   &info, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED, m_sec_ctx.dl_nas_count + 1,
                   reinterpret_cast<LIBLTE_BYTE_MSG_STRUCT*>(pdu.get())) == LIBLTE_SUCCESS && send_protected_nas(pdu.get())) {
      return true;
    }
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
    return false;
  }
  if (!m_gtpc->send_create_ims_session(m_emm_ctx.imsi)) {
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
    return false;
  }
  return true;
}

bool nas::handle_ims_apn_information(const srsran::byte_buffer_t* pdu)
{
  constexpr size_t esm_offset = 6;
  constexpr uint8_t ims_apn[] = {LIBLTE_MME_ACCESS_POINT_NAME_IEI, 4, 3, 'i', 'm', 's'};
  auto& ims = m_esm_ctx[ims_bearer_id];
  if (!ims.waiting_for_apn || pdu->N_bytes < esm_offset + 3 || pdu->msg[esm_offset + 1] != ims.pti ||
      pdu->msg[esm_offset] != LIBLTE_MME_PD_EPS_SESSION_MANAGEMENT) {
    return false;
  }
  if (pdu->N_bytes < esm_offset + 3 + sizeof(ims_apn) || memcmp(pdu->msg + esm_offset + 3, ims_apn, sizeof(ims_apn)) != 0) {
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_UNKNOWN_OR_MISSING_APN);
    return false;
  }
  ims.waiting_for_apn = false;
  if (!m_gtpc->send_create_ims_session(m_emm_ctx.imsi)) {
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
    return false;
  }
  return true;
}

bool nas::reject_pdn_request(uint8_t pti, uint8_t cause)
{
  LIBLTE_BYTE_MSG_STRUCT esm{};
  LIBLTE_MME_PDN_CONNECTIVITY_REJECT_MSG_STRUCT pdn_con_reject = {};
  pdn_con_reject.proc_transaction_id = pti;
  pdn_con_reject.esm_cause = cause;
  auto nas_tx = srsran::make_byte_buffer();
  if (!nas_tx || liblte_mme_pack_pdn_connectivity_reject_msg(&pdn_con_reject, &esm) != LIBLTE_SUCCESS ||
      !wrap_esm(esm, nas_tx.get())) {
    return false;
  }
  m_logger.info("Rejecting additional PDN request PTI %u without releasing the primary bearer", pti);
  return send_protected_nas(nas_tx.get());
}

bool nas::wrap_esm(const LIBLTE_BYTE_MSG_STRUCT& esm, srsran::byte_buffer_t* pdu)
{
  constexpr size_t security_header_size = 6;
  if (pdu->get_tailroom() < security_header_size + esm.N_bytes) {
    return false;
  }
  pdu->msg[0] = (LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED << 4) | LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT;
  memset(pdu->msg + 1, 0, 4);
  pdu->msg[5] = static_cast<uint8_t>(m_sec_ctx.dl_nas_count + 1);
  memcpy(pdu->msg + security_header_size, esm.msg, esm.N_bytes);
  pdu->N_bytes = security_header_size + esm.N_bytes;
  return true;
}

bool nas::pack_ims_bearer_activation(srsran::byte_buffer_t* pdu)
{
  auto& ims = m_esm_ctx[ims_bearer_id];
  if (m_ecm_ctx.state != ECM_STATE_CONNECTED || ims.pti == 0 || !ims.pdn_addr_alloc.ipv4_present) {
    return false;
  }
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT activate{};
  activate.eps_bearer_id = ims_bearer_id;
  activate.proc_transaction_id = ims.pti;
  activate.eps_qos.qci = ims.qci;
  activate.pdn_addr.pdn_type = LIBLTE_MME_PDN_TYPE_IPV4;
  memcpy(activate.pdn_addr.addr, &ims.pdn_addr_alloc.ipv4, sizeof(ims.pdn_addr_alloc.ipv4));
  memcpy(activate.apn.apn, "ims", sizeof("ims"));
  activate.esm_cause_present = ims.requested_pdn_type == LIBLTE_MME_PDN_TYPE_IPV4V6;
  activate.esm_cause = LIBLTE_MME_ESM_CAUSE_PDN_TYPE_IPV4_ONLY_ALLOWED;
  activate.protocol_cnfg_opts_present = true;
  activate.protocol_cnfg_opts.N_opts = 1;
  auto& pcscf = activate.protocol_cnfg_opts.opt[0];
  pcscf.id = LIBLTE_MME_ADDITIONAL_PARAMETERS_DL_P_CSCF_IPV4_ADDRESS;
  pcscf.len = sizeof(m_pcscf_ipv4);
  memcpy(pcscf.contents, &m_pcscf_ipv4, pcscf.len);
  LIBLTE_BYTE_MSG_STRUCT esm{};
  if (liblte_mme_pack_activate_default_eps_bearer_context_request_msg(&activate, &esm) != LIBLTE_SUCCESS ||
      !wrap_esm(esm, pdu)) {
    return false;
  }
  protect_downlink_nas(pdu);
  return true;
}

bool nas::activate_ims_path()
{
  auto& ims = m_esm_ctx[ims_bearer_id];
  if (ims.state != ERAB_CTX_SETUP || !ims.nas_accepted || ims.modify_pending) {
    return true;
  }
  ims.modify_pending = m_gtpc->send_modify_bearer_request(m_emm_ctx.imsi, ims_bearer_id, &ims.enb_fteid);
  if (!ims.modify_pending) {
    fail_ims_setup(LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
    return false;
  }
  return true;
}

void nas::finish_ims_setup()
{
  if (m_esm_ctx[ims_bearer_id].pti != 0 && m_mme->is_nas_timer_running(T_IMS_SETUP, m_emm_ctx.imsi)) {
    m_mme->remove_nas_timer(T_IMS_SETUP, m_emm_ctx.imsi);
  }
}

bool nas::release_ims_bearer(uint8_t pti, uint8_t cause)
{
  finish_ims_setup();
  const auto ims = m_esm_ctx[ims_bearer_id];
  m_esm_ctx[ims_bearer_id] = {};
  const bool removed = m_gtpc->send_delete_ims_session(m_emm_ctx.imsi);
  auto pdu = srsran::make_byte_buffer();
  LIBLTE_MME_DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT deactivate{};
  deactivate.eps_bearer_id = ims_bearer_id;
  deactivate.proc_transaction_id = pti;
  deactivate.esm_cause = cause;
  if (!pdu || liblte_mme_pack_deactivate_eps_bearer_context_request_msg(
                  &deactivate, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED, m_sec_ctx.dl_nas_count + 1,
                  reinterpret_cast<LIBLTE_BYTE_MSG_STRUCT*>(pdu.get())) != LIBLTE_SUCCESS) {
    return false;
  }
  if (ims.state != ERAB_DEACTIVATED) {
    protect_downlink_nas(pdu.get());
    return m_s1ap->send_erab_release_command(m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id,
                                            {ims_bearer_id}, m_ecm_ctx.enb_sri, pdu.get()) && removed;
  }
  return send_protected_nas(pdu.get()) && removed;
}

void nas::fail_ims_setup(uint8_t cause)
{
  const auto ims = m_esm_ctx[ims_bearer_id];
  if (ims.pti == 0) return;
  finish_ims_setup();
  if (ims.nas_accepted) {
    release_ims_bearer(0, cause);
    return;
  }
  m_esm_ctx[ims_bearer_id] = {};
  m_gtpc->send_delete_ims_session(m_emm_ctx.imsi);
  if (ims.state == ERAB_CTX_SETUP) {
    m_s1ap->send_erab_release_command(m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id,
                                      {ims_bearer_id}, m_ecm_ctx.enb_sri);
  }
  if (m_ecm_ctx.state == ECM_STATE_CONNECTED) reject_pdn_request(ims.pti, cause);
}

bool nas::handle_ims_esm(uint8_t type, const srsran::byte_buffer_t* nas_rx)
{
  constexpr size_t esm_offset = 6;
  if (m_emm_ctx.state != EMM_STATE_REGISTERED || nas_rx->N_bytes < esm_offset + 3) return false;
  const auto* esm = nas_rx->msg + esm_offset;
  const uint8_t ebi = esm[0] >> 4;
  const uint8_t pti = esm[1];
  auto& ims = m_esm_ctx[ims_bearer_id];
  switch (type) {
    case LIBLTE_MME_MSG_TYPE_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT:
      if (ebi != ims_bearer_id || pti != ims.pti || !ims.pdn_addr_alloc.ipv4_present ||
          (ims.state != ERAB_CTX_REQUESTED && ims.state != ERAB_CTX_SETUP && ims.state != ERAB_ACTIVE)) return false;
      ims.nas_accepted = true;
      return activate_ims_path();
    case LIBLTE_MME_MSG_TYPE_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT:
      if (ebi != ims_bearer_id || pti != ims.pti || !ims.pdn_addr_alloc.ipv4_present ||
          ims.nas_accepted || nas_rx->N_bytes < esm_offset + 4) return false;
      // The UE already closed this ESM transaction with its reject.
      if (ims.state == ERAB_CTX_SETUP) {
        m_s1ap->send_erab_release_command(m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id,
                                          {ims_bearer_id}, m_ecm_ctx.enb_sri);
      }
      finish_ims_setup();
      ims = {};
      return m_gtpc->send_delete_ims_session(m_emm_ctx.imsi);
    case LIBLTE_MME_MSG_TYPE_PDN_DISCONNECT_REQUEST:
      if (ebi != 0 || pti == 0 || pti == 255 || nas_rx->N_bytes < esm_offset + 4) return false;
      if ((esm[3] & 15) == ims_bearer_id && ims.nas_accepted) {
        return release_ims_bearer(pti, LIBLTE_MME_ESM_CAUSE_REGULAR_DEACTIVATION);
      }
      {
        LIBLTE_MME_PDN_DISCONNECT_REJECT_MSG_STRUCT reject{};
        LIBLTE_BYTE_MSG_STRUCT plain{};
        auto pdu = srsran::make_byte_buffer();
        reject.proc_transaction_id = pti;
        reject.esm_cause = ((esm[3] & 15) == data_bearer_id && !ims.nas_accepted)
                               ? LIBLTE_MME_ESM_CAUSE_LAST_PDN_DISCONNECTION_NOT_ALLOWED
                               : LIBLTE_MME_ESM_CAUSE_REQUEST_REJECTED_UNSPECIFIED;
        return pdu && liblte_mme_pack_pdn_disconnect_reject_msg(&reject, &plain) == LIBLTE_SUCCESS &&
               wrap_esm(plain, pdu.get()) && send_protected_nas(pdu.get());
      }
    case LIBLTE_MME_MSG_TYPE_DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT:
      return ebi == ims_bearer_id;
    default:
      return false;
  }
}

bool nas::handle_authentication_response(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_AUTHENTICATION_RESPONSE_MSG_STRUCT auth_resp = {};
  bool                                          ue_valid  = true;

  // Get NAS authentication response
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_authentication_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &auth_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Log received authentication response
  srsran::console("Authentication Response -- IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
  m_logger.info("Authentication Response -- IMSI %015" PRIu64 "", m_emm_ctx.imsi);

  // Check UE authentication
  for (int i = 0; i < 8; i++) {
    if (auth_resp.res[i] != m_sec_ctx.xres[i]) {
      ue_valid = false;
    }
  }

  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  if (!ue_valid) {
    // Authentication rejected
    srsran::console("UE Authentication Rejected.\n");
    m_logger.warning("UE Authentication Rejected.");

    // Send back Athentication Reject
    pack_authentication_reject(nas_tx.get());
    m_logger.info("Downlink NAS: Sending Authentication Reject.");
  } else {
    // Authentication accepted
    srsran::console("UE Authentication Accepted.\n");
    m_logger.info("UE Authentication Accepted.");

    // Send Security Mode Command
    m_sec_ctx.ul_nas_count = 0; // Reset the NAS uplink counter for the right key k_enb derivation
    pack_security_mode_command(nas_tx.get());
    srsran::console("Downlink NAS: Sending NAS Security Mode Command.\n");
  }

  // Send reply
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);
  return true;
}

bool nas::handle_security_mode_complete(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_SECURITY_MODE_COMPLETE_MSG_STRUCT sm_comp = {};

  // Get NAS security mode complete
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_security_mode_complete_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &sm_comp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Log security mode complete
  m_logger.info("Security Mode Command Complete -- IMSI: %015" PRIu64 "", m_emm_ctx.imsi);
  srsran::console("Security Mode Command Complete -- IMSI: %015" PRIu64 "\n", m_emm_ctx.imsi);

  // Check wether secure ESM information transfer is required
  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  if (m_ecm_ctx.eit == true) {
    // Secure ESM information transfer is required
    srsran::console("Sending ESM information request\n");
    m_logger.info("Sending ESM information request");

    // Packing ESM information request
    pack_esm_information_request(nas_tx.get());
    m_s1ap->send_downlink_nas_transport(
        m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);
  } else {
    // Secure ESM information transfer not necessary
    // Sending create session request to SP-GW.
    uint8_t default_bearer = 5;
    m_hss->gen_update_loc_answer(m_emm_ctx.imsi, &m_esm_ctx[default_bearer].qci);
    m_logger.debug("Getting subscription information -- QCI %d", m_esm_ctx[default_bearer].qci);
    srsran::console("Getting subscription information -- QCI %d\n", m_esm_ctx[default_bearer].qci);
    m_gtpc->send_create_session_request(m_emm_ctx.imsi);
  }
  return true;
}

bool nas::handle_attach_complete(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_ATTACH_COMPLETE_MSG_STRUCT                            attach_comp;
  uint8_t                                                          pd, msg_type;
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_MSG_STRUCT act_bearer;

  // Get NAS authentication response
  std::memset(&attach_comp, 0, sizeof(attach_comp));
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_complete_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_comp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  err = liblte_mme_unpack_activate_default_eps_bearer_context_accept_msg((LIBLTE_BYTE_MSG_STRUCT*)&attach_comp.esm_msg,
                                                                         &act_bearer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking Activate EPS Bearer Context Accept Msg. Error: %s", liblte_error_text[err]);
    return false;
  }

  srsran::console("Unpacked Attached Complete Message. IMSI %" PRIu64 "\n", m_emm_ctx.imsi);
  srsran::console("Unpacked Activate Default EPS Bearer message. EPS Bearer id %d\n", act_bearer.eps_bearer_id);

  if (act_bearer.eps_bearer_id < 5 || act_bearer.eps_bearer_id > 15) {
    m_logger.error("EPS Bearer ID out of range");
    return false;
  }
  if (m_emm_ctx.state == EMM_STATE_DEREGISTERED) {
    // Attach requested from attach request
    m_gtpc->send_modify_bearer_request(
        m_emm_ctx.imsi, act_bearer.eps_bearer_id, &m_esm_ctx[act_bearer.eps_bearer_id].enb_fteid);

    if (m_send_emm_information) {
      srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
      if (nas_tx && pack_emm_information(nas_tx.get()) &&
          m_s1ap->send_downlink_nas_transport(
              m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri)) {
        srsran::console("Sending EMM Information\n");
        m_logger.info("Sending EMM Information");
      } else {
        m_logger.warning("Could not send optional EMM Information");
      }
    } else {
      m_logger.info("Optional EMM Information disabled after attach");
    }
  }
  m_emm_ctx.state = EMM_STATE_REGISTERED;
  return true;
}

bool nas::handle_esm_information_response(srsran::byte_buffer_t* nas_rx)
{
  if (m_emm_ctx.state == EMM_STATE_REGISTERED) {
    return handle_ims_apn_information(nas_rx);
  }
  LIBLTE_MME_ESM_INFORMATION_RESPONSE_MSG_STRUCT esm_info_resp;

  // Get NAS authentication response
  LIBLTE_ERROR_ENUM err =
      srsran_mme_unpack_esm_information_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &esm_info_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  m_logger.info("ESM Info: EPS bearer id %d", esm_info_resp.eps_bearer_id);
  if (esm_info_resp.apn_present) {
    m_logger.info("ESM Info: APN %s", esm_info_resp.apn.apn);
    srsran::console("ESM Info: APN %s\n", esm_info_resp.apn.apn);
  }
  if (esm_info_resp.protocol_cnfg_opts_present) {
    m_logger.info("ESM Info: %d Protocol Configuration Options", esm_info_resp.protocol_cnfg_opts.N_opts);
    srsran::console("ESM Info: %d Protocol Configuration Options\n", esm_info_resp.protocol_cnfg_opts.N_opts);
  }

  // Get subscriber info from HSS
  uint8_t default_bearer = 5;
  m_hss->gen_update_loc_answer(m_emm_ctx.imsi, &m_esm_ctx[default_bearer].qci);
  m_logger.debug("Getting subscription information -- QCI %d", m_esm_ctx[default_bearer].qci);
  srsran::console("Getting subscription information -- QCI %d\n", m_esm_ctx[default_bearer].qci);

  // TODO The packging of GTP-C messages is not ready.
  // This means that GTP-U tunnels are created with function calls, as opposed to GTP-C.
  m_gtpc->send_create_session_request(m_emm_ctx.imsi);
  return true;
}

bool nas::handle_identity_response(srsran::byte_buffer_t* nas_rx)
{
  srsran::unique_byte_buffer_t      nas_tx;
  LIBLTE_MME_ID_RESPONSE_MSG_STRUCT id_resp;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_identity_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &id_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS identity response. Error: %s", liblte_error_text[err]);
    return false;
  }

  uint64_t imsi = 0;
  for (int i = 0; i <= 14; i++) {
    imsi += id_resp.mobile_id.imsi[i] * std::pow(10, 14 - i);
  }

  m_logger.info("ID response -- IMSI: %015" PRIu64 "", imsi);
  srsran::console("ID Response -- IMSI: %015" PRIu64 "\n", imsi);

  // Set UE's IMSI
  m_emm_ctx.imsi = imsi;

  // Get Authentication Vectors from HSS
  if (!m_hss->gen_auth_info_answer(imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
    srsran::console("User not found. IMSI %015" PRIu64 "\n", imsi);
    m_logger.info("User not found. IMSI %015" PRIu64 "", imsi);
    return false;
  }
  // Identity reponse from unknown GUTI atach. Assigning new eKSI.
  m_sec_ctx.eksi = 0;

  // Make sure UE context was not previously stored in IMSI map
  nas* nas_ctx = m_s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx != nullptr) {
    m_logger.warning("UE context already exists.");
    m_s1ap->delete_ue_ctx(imsi);
  }

  // Store UE context im IMSI map
  m_s1ap->add_nas_ctx_to_imsi_map(this);

  // Pack NAS Authentication Request in Downlink NAS Transport msg
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  pack_authentication_request(nas_tx.get());

  // Send reply to eNB
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

  m_logger.info("Downlink NAS: Sent Authentication Request");
  srsran::console("Downlink NAS: Sent Authentication Request\n");
  return true;
}

bool nas::handle_tracking_area_update_request(srsran::byte_buffer_t* nas_rx)
{
  local_tau_request request;
  if (m_emm_ctx.state != EMM_STATE_REGISTERED || m_emm_ctx.ue_ip.s_addr == 0 ||
      !decode_local_tau(nas_rx, request) || !same_guti(request.guti, m_sec_ctx.guti)) {
    m_logger.warning("Discarded connected TAU without a matching local EPS context");
    return false;
  }
  auto reply = srsran::make_byte_buffer();
  if (!reply || !pack_tracking_area_update_accept(reply.get())) {
    return false;
  }
  m_logger.info("Accepted local connected TAU; existing EPS session retained");
  return send_protected_nas(reply.get());
}

bool nas::handle_authentication_failure(srsran::byte_buffer_t* nas_rx)
{
  m_logger.info("Received Authentication Failure");

  srsran::unique_byte_buffer_t                 nas_tx;
  LIBLTE_MME_AUTHENTICATION_FAILURE_MSG_STRUCT auth_fail;
  LIBLTE_ERROR_ENUM                            err;

  err = liblte_mme_unpack_authentication_failure_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &auth_fail);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication failure. Error: %s", liblte_error_text[err]);
    return false;
  }

  switch (auth_fail.emm_cause) {
    case 20:
      srsran::console("MAC code failure\n");
      m_logger.info("MAC code failure");
      break;
    case 26:
      srsran::console("Non-EPS authentication unacceptable\n");
      m_logger.info("Non-EPS authentication unacceptable");
      break;
    case 21:
      srsran::console("Authentication Failure -- Synchronization Failure\n");
      m_logger.info("Authentication Failure -- Synchronization Failure");
      if (auth_fail.auth_fail_param_present == false) {
        m_logger.error("Missing fail parameter");
        return false;
      }
      if (!m_hss->resync_sqn(m_emm_ctx.imsi, auth_fail.auth_fail_param)) {
        srsran::console("Resynchronization failed. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
        m_logger.info("Resynchronization failed. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
        return false;
      }
      // Get Authentication Vectors from HSS
      if (!m_hss->gen_auth_info_answer(
              m_emm_ctx.imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
        srsran::console("User not found. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
        m_logger.info("User not found. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
        return false;
      }

      // Making sure eKSI is different from previous eKSI.
      m_sec_ctx.eksi = (m_sec_ctx.eksi + 1) % 6;

      // Pack NAS Authentication Request in Downlink NAS Transport msg
      nas_tx = srsran::make_byte_buffer();
      if (nas_tx == nullptr) {
        m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
        return false;
      }
      pack_authentication_request(nas_tx.get());

      // Send reply to eNB
      m_s1ap->send_downlink_nas_transport(
          m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

      m_logger.info("Downlink NAS: Sent Authentication Request");
      srsran::console("Downlink NAS: Sent Authentication Request\n");
      // TODO Start T3460 Timer!
      break;
  }
  return true;
}

bool nas::handle_detach_request(srsran::byte_buffer_t* nas_msg)
{
  srsran::console("Detach request -- IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
  m_logger.info("Detach request -- IMSI %015" PRIu64 "", m_emm_ctx.imsi);
  LIBLTE_MME_DETACH_REQUEST_MSG_STRUCT detach_req;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_detach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_msg, &detach_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Could not unpack detach request");
    return false;
  }

  m_gtpc->send_delete_session_request(m_emm_ctx.imsi);
  m_emm_ctx.state = EMM_STATE_DEREGISTERED;

  reset_esm_contexts();

  if (m_ecm_ctx.mme_ue_s1ap_id != 0) {
    m_s1ap->send_ue_context_release_command(m_ecm_ctx.mme_ue_s1ap_id);
  }
  return true;
}

/*Packing/Unpacking helper functions*/
bool nas::pack_authentication_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Authentication Request");

  // Pack NAS msg
  LIBLTE_MME_AUTHENTICATION_REQUEST_MSG_STRUCT auth_req;
  memcpy(auth_req.autn, m_sec_ctx.autn, 16);
  memcpy(auth_req.rand, m_sec_ctx.rand, 16);
  auth_req.nas_ksi.tsc_flag = LIBLTE_MME_TYPE_OF_SECURITY_CONTEXT_FLAG_NATIVE;
  auth_req.nas_ksi.nas_ksi  = m_sec_ctx.eksi;

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_authentication_request_msg(&auth_req, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Authentication Request");
    srsran::console("Error packing Authentication Request\n");
    return false;
  }
  return true;
}

bool nas::pack_authentication_reject(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Authentication Reject");

  LIBLTE_MME_AUTHENTICATION_REJECT_MSG_STRUCT auth_rej;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_authentication_reject_msg(&auth_rej, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Authentication Reject");
    srsran::console("Error packing Authentication Reject\n");
    return false;
  }
  return true;
}

bool nas::pack_security_mode_command(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Security Mode Command");

  // Pack NAS PDU
  LIBLTE_MME_SECURITY_MODE_COMMAND_MSG_STRUCT sm_cmd;

  sm_cmd.selected_nas_sec_algs.type_of_eea = (LIBLTE_MME_TYPE_OF_CIPHERING_ALGORITHM_ENUM)m_sec_ctx.cipher_algo;
  sm_cmd.selected_nas_sec_algs.type_of_eia = (LIBLTE_MME_TYPE_OF_INTEGRITY_ALGORITHM_ENUM)m_sec_ctx.integ_algo;

  sm_cmd.nas_ksi.tsc_flag = LIBLTE_MME_TYPE_OF_SECURITY_CONTEXT_FLAG_NATIVE;
  sm_cmd.nas_ksi.nas_ksi  = m_sec_ctx.eksi;

  // Replay UE security cap
  memcpy(sm_cmd.ue_security_cap.eea, m_sec_ctx.ue_network_cap.eea, 8 * sizeof(bool));
  memcpy(sm_cmd.ue_security_cap.eia, m_sec_ctx.ue_network_cap.eia, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.uea_present = m_sec_ctx.ue_network_cap.uea_present;
  memcpy(sm_cmd.ue_security_cap.uea, m_sec_ctx.ue_network_cap.uea, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.uia_present = m_sec_ctx.ue_network_cap.uia_present;
  memcpy(sm_cmd.ue_security_cap.uia, m_sec_ctx.ue_network_cap.uia, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.gea_present = m_sec_ctx.ms_network_cap_present;
  memcpy(sm_cmd.ue_security_cap.gea, m_sec_ctx.ms_network_cap.gea, 8 * sizeof(bool));

  sm_cmd.imeisv_req_present = m_request_imeisv;
  if (m_request_imeisv) {
    sm_cmd.imeisv_req = LIBLTE_MME_IMEISV_REQUESTED;
  }

  sm_cmd.nonce_ue_present  = false;
  sm_cmd.nonce_mme_present = false;

  uint8_t           sec_hdr_type = 3;
  LIBLTE_ERROR_ENUM err          = liblte_mme_pack_security_mode_command_msg(
      &sm_cmd, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    srsran::console("Error packing Authentication Request\n");
    return false;
  }

  // Generate EPS security context
  srsran::security_generate_k_nas(
      m_sec_ctx.k_asme, m_sec_ctx.cipher_algo, m_sec_ctx.integ_algo, m_sec_ctx.k_nas_enc, m_sec_ctx.k_nas_int);


  uint8_t key_enb[32];
  srsran::security_generate_k_enb(m_sec_ctx.k_asme, m_sec_ctx.ul_nas_count, m_sec_ctx.k_enb);
  m_logger.info("Generating KeNB with UL NAS COUNT: %d", m_sec_ctx.ul_nas_count);
  srsran::console("Generating KeNB with UL NAS COUNT: %d\n", m_sec_ctx.ul_nas_count);

  // Generate MAC for integrity protection
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);
  return true;
}

bool nas::pack_esm_information_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing ESM Information request. PTI=%u", m_emm_ctx.procedure_transaction_id);

  LIBLTE_MME_ESM_INFORMATION_REQUEST_MSG_STRUCT esm_info_req;
  esm_info_req.eps_bearer_id       = 0;
  esm_info_req.proc_transaction_id = m_emm_ctx.procedure_transaction_id;

  uint8_t sec_hdr_type = LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED;

  m_sec_ctx.dl_nas_count++;
  LIBLTE_ERROR_ENUM err = srsran_mme_pack_esm_information_request_msg(
      &esm_info_req, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing ESM information request");
    srsran::console("Error packing ESM information request\n");
    return false;
  }

  cipher_encrypt(nas_buffer);
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  return true;
}

bool nas::pack_attach_accept(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Attach Accept");

  LIBLTE_MME_ATTACH_ACCEPT_MSG_STRUCT                               attach_accept;
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT act_def_eps_bearer_context_req;

  // Get decimal MCC and MNC
  uint32_t mcc = 0;
  mcc += 0x000F & m_mcc;
  mcc += 10 * ((0x00F0 & m_mcc) >> 4);
  mcc += 100 * ((0x0F00 & m_mcc) >> 8);

  uint32_t mnc = 0;
  if (0xFF00 == (m_mnc & 0xFF00)) {
    // Two digit MNC
    mnc += 0x000F & m_mnc;
    mnc += 10 * ((0x00F0 & m_mnc) >> 4);
  } else {
    // Three digit MNC
    mnc += 0x000F & m_mnc;
    mnc += 10 * ((0x00F0 & m_mnc) >> 4);
    mnc += 100 * ((0x0F00 & m_mnc) >> 8);
  }

  // Attach accept
  attach_accept.eps_attach_result = m_emm_ctx.attach_type;

  attach_accept.t3412.unit  = LIBLTE_MME_GPRS_TIMER_UNIT_1_MINUTE; // GPRS 1 minute unit
  attach_accept.t3412.value = m_tau_minutes;

  attach_accept.tai_list.N_tais     = 1;
  attach_accept.tai_list.tai[0].mcc = mcc;
  attach_accept.tai_list.tai[0].mnc = mnc;
  attach_accept.tai_list.tai[0].tac = m_tac;

  m_logger.info("Attach Accept -- MCC 0x%x, MNC 0x%x", m_mcc, m_mnc);

  // Allocate a GUTI ot the UE
  attach_accept.guti_present           = true;
  attach_accept.guti.type_of_id        = 6; // 110 -> GUTI
  attach_accept.guti.guti.mcc          = mcc;
  attach_accept.guti.guti.mnc          = mnc;
  attach_accept.guti.guti.mme_group_id = m_mme_group;
  attach_accept.guti.guti.mme_code     = m_mme_code;
  attach_accept.guti.guti.m_tmsi       = m_s1ap->allocate_m_tmsi(m_emm_ctx.imsi);
  m_logger.debug("Allocated GUTI: MCC %d, MNC %d, MME Group Id %d, MME Code 0x%x, M-TMSI 0x%x",
                 attach_accept.guti.guti.mcc,
                 attach_accept.guti.guti.mnc,
                 attach_accept.guti.guti.mme_group_id,
                 attach_accept.guti.guti.mme_code,
                 attach_accept.guti.guti.m_tmsi);

  m_sec_ctx.guti = attach_accept.guti.guti;

  // Set up LAI for combined EPS/IMSI attach
  attach_accept.lai_present = true;
  attach_accept.lai.mcc     = mcc;
  attach_accept.lai.mnc     = mnc;
  attach_accept.lai.lac     = m_lac;

  attach_accept.ms_id_present    = true;
  attach_accept.ms_id.type_of_id = LIBLTE_MME_MOBILE_ID_TYPE_TMSI;
  attach_accept.ms_id.tmsi       = attach_accept.guti.guti.m_tmsi;

  // Make sure all unused options are set to false
  attach_accept.emm_cause_present                   = false;
  attach_accept.t3402_present                       = false;
  attach_accept.t3423_present                       = false;
  attach_accept.equivalent_plmns_present            = false;
  attach_accept.emerg_num_list_present              = false;
  attach_accept.eps_network_feature_support = {};
  attach_accept.eps_network_feature_support_present = advertise_lab_vops();
  if (attach_accept.eps_network_feature_support_present) {
    attach_accept.eps_network_feature_support.ims_vops = true;
    m_logger.info("LTE lab compatibility: Attach Accept advertises IMS VoPS");
  }
  const bool nas_sms = supports_sms();
  attach_accept.additional_update_result_present    = nas_sms && !m_emm_ctx.voice_centric;
  if (attach_accept.additional_update_result_present) {
    attach_accept.additional_update_result = LIBLTE_MME_ADDITIONAL_UPDATE_RESULT_SMS_ONLY;
    // SMS in MME uses the configured LAI without a VLR. The EPS GUTI identifies the subscriber.
    attach_accept.ms_id_present = false;
    m_logger.info("Attach Accept offers SMS in MME");
  } else if (nas_sms) {
    m_logger.info("Lab NAS SMS enabled on the existing combined registration");
  } else if (m_emm_ctx.voice_centric && m_sms != nullptr && m_sms->subscribed(m_emm_ctx.imsi)) {
    m_logger.info("SMS-only attach skipped for a voice-centric UE because this EPC offers no IMS voice");
  }
  attach_accept.t3412_ext_present                   = false;

  // Set activate default eps bearer (esm_ms)
  // Set pdn_addr
  act_def_eps_bearer_context_req.pdn_addr.pdn_type = LIBLTE_MME_PDN_TYPE_IPV4;
  memcpy(act_def_eps_bearer_context_req.pdn_addr.addr, &m_emm_ctx.ue_ip.s_addr, 4);
  // Set eps bearer id
  act_def_eps_bearer_context_req.eps_bearer_id          = 5;
  act_def_eps_bearer_context_req.transaction_id_present = false;
  // set eps_qos
  act_def_eps_bearer_context_req.eps_qos.qci            = m_esm_ctx[5].qci;
  act_def_eps_bearer_context_req.eps_qos.br_present     = false;
  act_def_eps_bearer_context_req.eps_qos.br_ext_present = false;

  // set apn
  strncpy(act_def_eps_bearer_context_req.apn.apn, m_apn.c_str(), LIBLTE_STRING_LEN - 1);
  act_def_eps_bearer_context_req.proc_transaction_id = m_emm_ctx.procedure_transaction_id; // TODO

  // Set DNS server
  act_def_eps_bearer_context_req.protocol_cnfg_opts_present    = true;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.N_opts     = 1;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].id  = 0x0d;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].len = 4;

  struct sockaddr_in dns_addr;
  if (inet_pton(AF_INET, m_dns.c_str(), &(dns_addr.sin_addr)) != 1) {
    m_logger.error("Invalid m_dns: %s", m_dns.c_str());
    srsran::console("Invalid m_dns: %s\n", m_dns.c_str());
    perror("inet_pton");
    return false;
  }
  memcpy(act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].contents, &dns_addr.sin_addr.s_addr, 4);

  // Make sure all unused options are set to false
  act_def_eps_bearer_context_req.negotiated_qos_present    = false;
  act_def_eps_bearer_context_req.llc_sapi_present          = false;
  act_def_eps_bearer_context_req.radio_prio_present        = false;
  act_def_eps_bearer_context_req.packet_flow_id_present    = false;
  act_def_eps_bearer_context_req.apn_ambr_present          = false;
  act_def_eps_bearer_context_req.esm_cause_present         = false;
  act_def_eps_bearer_context_req.connectivity_type_present = false;

  uint8_t sec_hdr_type = 2;
  m_sec_ctx.dl_nas_count++;
  liblte_mme_pack_activate_default_eps_bearer_context_request_msg(&act_def_eps_bearer_context_req,
                                                                  &attach_accept.esm_msg);
  liblte_mme_pack_attach_accept_msg(
      &attach_accept, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);

  // Encrypt NAS message
  cipher_encrypt(nas_buffer);

  // Integrity protect NAS message
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  // Log attach accept info
  m_logger.info("Packed Attach Accept");
  return true;
}

bool nas::supports_sms() const
{
  return m_sms != nullptr && m_sms->subscribed(m_emm_ctx.imsi) &&
         m_emm_ctx.attach_type == LIBLTE_MME_EPS_ATTACH_TYPE_COMBINED_EPS_IMSI_ATTACH &&
         (!m_emm_ctx.voice_centric || (!m_emm_ctx.sms_only_requested && m_sms->lab_combined_attach_enabled())) &&
         m_sec_ctx.integ_algo != srsran::INTEGRITY_ALGORITHM_ID_EIA0;
}

bool nas::handle_sms_nas(srsran::byte_buffer_t* nas_rx)
{
  constexpr size_t container_offset = 9;
  if (!supports_sms() || m_emm_ctx.state != EMM_STATE_REGISTERED || nas_rx->N_bytes <= container_offset ||
      nas_rx->msg[container_offset - 1] != nas_rx->N_bytes - container_offset) {
    return false;
  }
  return m_sms->receive(*this, sms::bytes(nas_rx->msg + container_offset, nas_rx->msg + nas_rx->N_bytes));
}

bool nas::send_sms_nas(const std::vector<uint8_t>& payload)
{
  if (!supports_sms() || m_emm_ctx.state != EMM_STATE_REGISTERED || m_ecm_ctx.state != ECM_STATE_CONNECTED ||
      payload.empty() || payload.size() > 255) {
    return false;
  }
  auto pdu = srsran::make_byte_buffer("nas::send_sms_nas");
  if (!pdu) {
    return false;
  }
  LIBLTE_MME_DOWNLINK_NAS_TRANSPORT_MSG_STRUCT message{};
  message.nas_msg.N_bytes = payload.size();
  memcpy(message.nas_msg.msg, payload.data(), payload.size());
  if (liblte_mme_pack_downlink_nas_transport_msg(&message,
                                                LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED,
                                                m_sec_ctx.dl_nas_count + 1,
                                                reinterpret_cast<LIBLTE_BYTE_MSG_STRUCT*>(pdu.get())) != LIBLTE_SUCCESS) {
    return false;
  }

  return send_protected_nas(pdu.get());
}

bool nas::send_protected_nas(srsran::byte_buffer_t* pdu)
{
  protect_downlink_nas(pdu);
  return m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, pdu, m_ecm_ctx.enb_sri);
}

void nas::protect_downlink_nas(srsran::byte_buffer_t* pdu)
{
  ++m_sec_ctx.dl_nas_count;
  cipher_encrypt(pdu);
  uint8_t mac[4];
  integrity_generate(pdu, mac);
  memcpy(pdu->msg + 1, mac, sizeof(mac));
}

bool nas::advertise_lab_vops() const
{
  return m_lab_vops_compatibility ||
         (m_ims_lab_vops_probe_imsi != 0 && m_emm_ctx.imsi == m_ims_lab_vops_probe_imsi);
}

bool nas::pack_tracking_area_update_accept(srsran::byte_buffer_t* pdu)
{
  LIBLTE_MME_TRACKING_AREA_UPDATE_ACCEPT_MSG_STRUCT accept{};
  accept.eps_update_result = LIBLTE_MME_EPS_UPDATE_RESULT_TA_UPDATED;
  accept.t3412_present = true;
  accept.t3412.unit = LIBLTE_MME_GPRS_TIMER_UNIT_1_MINUTE;
  accept.t3412.value = m_tau_minutes;
  accept.tai_list_present = true;
  accept.tai_list.N_tais = 1;
  accept.tai_list.tai[0].mcc = m_sec_ctx.guti.mcc;
  accept.tai_list.tai[0].mnc = m_sec_ctx.guti.mnc;
  accept.tai_list.tai[0].tac = m_tac;
  accept.eps_network_feature_support_present = advertise_lab_vops();
  accept.eps_network_feature_support.ims_vops = accept.eps_network_feature_support_present;
  accept.eps_bearer_context_status_present = true;
  for (size_t id = 5; id < MAX_ERABS_PER_UE; ++id) {
    accept.eps_bearer_context_status.ebi[id] = m_esm_ctx[id].pdn_addr_alloc.ipv4_present;
  }
  return liblte_mme_pack_tracking_area_update_accept_msg(&accept, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED,
                                                         m_sec_ctx.dl_nas_count + 1,
                                                         reinterpret_cast<LIBLTE_BYTE_MSG_STRUCT*>(pdu)) == LIBLTE_SUCCESS;
}

bool nas::pack_identity_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Identity Request");

  LIBLTE_MME_ID_REQUEST_MSG_STRUCT id_req;
  id_req.id_type        = LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_identity_request_msg(&id_req, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Identity Request");
    srsran::console("Error packing Identity Request\n");
    return false;
  }
  return true;
}

bool nas::pack_emm_information(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing EMM Information");

  LIBLTE_MME_EMM_INFORMATION_MSG_STRUCT emm_info;
  emm_info.full_net_name_present = true;
  memccpy(emm_info.full_net_name.name, m_full_net_name.c_str(), 0, LIBLTE_STRING_LEN);
  emm_info.full_net_name.add_ci   = LIBLTE_MME_ADD_CI_DONT_ADD;
  emm_info.short_net_name_present = true;
  memccpy(emm_info.short_net_name.name, m_short_net_name.c_str(), 0, LIBLTE_STRING_LEN);
  emm_info.short_net_name.add_ci = LIBLTE_MME_ADD_CI_DONT_ADD;

  emm_info.local_time_zone_present         = false;
  emm_info.utc_and_local_time_zone_present = false;
  emm_info.net_dst_present                 = false;

  time_t    now;
  struct tm broken_down_time;
#ifdef _WIN32
  if ((time(&now) != -1) && (gmtime_s(&broken_down_time, &now) == 0)) {
#else
  if ((time(&now) != -1) && (gmtime_r(&now, &broken_down_time) != NULL)) {
#endif
    emm_info.utc_and_local_time_zone.year    = broken_down_time.tm_year + 1900;
    emm_info.utc_and_local_time_zone.month   = broken_down_time.tm_mon + 1;
    emm_info.utc_and_local_time_zone.day     = broken_down_time.tm_mday;
    emm_info.utc_and_local_time_zone.hour    = broken_down_time.tm_hour;
    emm_info.utc_and_local_time_zone.minute  = broken_down_time.tm_min;
    emm_info.utc_and_local_time_zone.second  = broken_down_time.tm_sec;
    emm_info.utc_and_local_time_zone.tz      = 0;
    emm_info.utc_and_local_time_zone_present = true;
  } else {
    m_logger.error("Error getting current time: %s", strerror(errno));
  }

  uint8_t sec_hdr_type = LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED;
  m_sec_ctx.dl_nas_count++;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_emm_information_msg(
      &emm_info, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing EMM Information");
    srsran::console("Error packing EMM Information\n");
    return false;
  }

  // Encrypt NAS message
  cipher_encrypt(nas_buffer);

  // Integrity protect NAS message
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  m_logger.info("Packed UE EMM information");
  return true;
}

bool nas::pack_service_reject(srsran::byte_buffer_t* nas_buffer, uint8_t emm_cause)
{
  LIBLTE_MME_SERVICE_REJECT_MSG_STRUCT service_rej;
  service_rej.t3442_present = true;
  service_rej.t3442.unit    = LIBLTE_MME_GPRS_TIMER_DEACTIVATED;
  service_rej.t3442.value   = 0;
  service_rej.t3446_present = true;
  service_rej.t3446         = 0;
  service_rej.emm_cause     = emm_cause;

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_service_reject_msg(
      &service_rej, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Service Reject");
    srsran::console("Error packing Service Reject\n");
    return false;
  }
  return true;
}

bool nas::pack_tracking_area_update_reject(srsran::byte_buffer_t* nas_buffer, uint8_t emm_cause)
{
  LIBLTE_MME_TRACKING_AREA_UPDATE_REJECT_MSG_STRUCT tau_rej;
  tau_rej.t3446_present = false;
  tau_rej.t3446         = 0;
  tau_rej.emm_cause     = emm_cause;

  if (emm_cause == LIBLTE_MME_EMM_CAUSE_CONGESTION) {
    // Standard would want T3446 set in this case
    m_logger.error("Tracking Area Update Reject EMM Cause set to \"CONGESTION\", but back-off timer not set.");
  }

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_tracking_area_update_reject_msg(
      &tau_rej, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Tracking Area Update Reject");
    srsran::console("Error packing Tracking Area Update Reject\n");
    return false;
  }
  return true;
}

/************************
 *
 * Security Functions
 *
 ************************/
bool nas::short_integrity_check(srsran::byte_buffer_t* pdu)
{
  uint8_t  exp_mac[4] = {0x00, 0x00, 0x00, 0x00};
  uint8_t* mac        = &pdu->msg[2];
  int      i;

  if (pdu->N_bytes < 4) {
    m_logger.warning("NAS message to short for short integrity check (pdu len: %d)", pdu->N_bytes);
    return false;
  }

  uint32_t estimated_count = (m_sec_ctx.ul_nas_count & 0xffffffe0) | (pdu->msg[1] & 0x1f);

  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    default:
      break;
  }

  // Check if expected mac equals the sent mac
  for (i = 0; i < 2; i++) {
    if (exp_mac[i + 2] != mac[i]) {
      m_logger.warning("Short integrity check failure. Local: count=%d, [%02x %02x %02x %02x], "
                       "Received: count=%d, [%02x %02x]",
                       estimated_count,
                       exp_mac[0],
                       exp_mac[1],
                       exp_mac[2],
                       exp_mac[3],
                       pdu->msg[1] & 0x1F,
                       mac[0],
                       mac[1]);
      return false;
    }
  }

  m_logger.info("Integrity check ok. Local: count=%d, Received: count=%d", m_sec_ctx.ul_nas_count, pdu->msg[1] & 0x1F);
  m_sec_ctx.ul_nas_count = estimated_count;
  return true;
}

bool nas::integrity_check(srsran::byte_buffer_t* pdu, bool warn_failure)
{
  uint8_t        exp_mac[4] = {};
  const uint8_t* mac        = &pdu->msg[1];

  uint32_t estimated_count = (m_sec_ctx.ul_nas_count & 0xffffff00) | (pdu->msg[5] & 0xff);

  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    default:
      break;
  }
  // Check if expected mac equals the sent mac
  for (int i = 0; i < 4; i++) {
    if (exp_mac[i] != mac[i]) {
      srslog::log_channel& channel = warn_failure ? m_logger.warning : m_logger.info;
      channel("Integrity check failure. Algorithm=EIA%d", (int)m_sec_ctx.integ_algo);
      channel("UL Local: est_count=%d, old_count=%d, MAC=[%02x %02x %02x %02x], "
              "Received: UL count=%d, MAC=[%02x %02x %02x %02x]",
              estimated_count,
              m_sec_ctx.ul_nas_count,
              exp_mac[0],
              exp_mac[1],
              exp_mac[2],
              exp_mac[3],
              pdu->msg[5],
              mac[0],
              mac[1],
              mac[2],
              mac[3]);
      return false;
    }
  }
  m_logger.info("Integrity check ok. Local: count=%d, Received: count=%d", estimated_count, pdu->msg[5]);
  m_sec_ctx.ul_nas_count = estimated_count;

  return true;
}

void nas::integrity_generate(srsran::byte_buffer_t* pdu, uint8_t* mac)
{
  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    default:
      break;
  }
  m_logger.debug("Generating MAC with inputs: Algorithm %s, DL COUNT %d",
                 srsran::integrity_algorithm_id_text[m_sec_ctx.integ_algo],
                 m_sec_ctx.dl_nas_count);
}

void nas::cipher_decrypt(srsran::byte_buffer_t* pdu)
{
  srsran::byte_buffer_t tmp_pdu;
  switch (m_sec_ctx.cipher_algo) {
    case srsran::CIPHERING_ALGORITHM_ID_EEA0:
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA1:
      srsran::security_128_eea1(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA2:
      srsran::security_128_eea2(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA3:
      srsran::security_128_eea3(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      break;
    default:
      m_logger.error("Ciphering algorithms not known");
      break;
  }
}

void nas::cipher_encrypt(srsran::byte_buffer_t* pdu)
{
  srsran::byte_buffer_t pdu_tmp;
  switch (m_sec_ctx.cipher_algo) {
    case srsran::CIPHERING_ALGORITHM_ID_EEA0:
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA1:
      srsran::security_128_eea1(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA2:
      srsran::security_128_eea2(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA3:
      srsran::security_128_eea3(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    default:
      m_logger.error("Ciphering algorithm not known");
      break;
  }
}

/**************************
 *
 * Timer related functions
 *
 **************************/
bool nas::start_timer(enum nas_timer_type type)
{
  m_logger.debug("Starting NAS timer");
  bool err = false;
  switch (type) {
    case T_3413:
      err = start_t3413();
      break;
    default:
      m_logger.error("Invalid timer type");
  }
  return err;
}

bool nas::expire_timer(enum nas_timer_type type)
{
  m_logger.debug("NAS timer expired");
  bool err = false;
  switch (type) {
    case T_IMS_SETUP:
      m_logger.warning("IMS setup timed out; retaining the primary bearer");
      fail_ims_setup(m_esm_ctx[ims_bearer_id].waiting_for_apn ? LIBLTE_MME_ESM_CAUSE_ESM_INFORMATION_NOT_RECEIVED
                                                            : LIBLTE_MME_ESM_CAUSE_NETWORK_FAILURE);
      return true;
    case T_3413:
      err = expire_t3413();
      break;
    default:
      m_logger.error("Invalid timer type");
  }
  return err;
}

// T3413 -> Paging timer
bool nas::start_t3413()
{
  m_logger.info("Starting T3413 Timer: Timeout value %d", m_t3413);
  if (m_emm_ctx.state != EMM_STATE_REGISTERED) {
    m_logger.error("EMM invalid status to start T3413");
    return false;
  }

  return m_mme->add_nas_timer(std::chrono::seconds(m_t3413), T_3413, m_emm_ctx.imsi);
}

bool nas::expire_t3413()
{
  m_logger.info("T3413 expired -- Could not page the ue.");
  srsran::console("T3413 expired -- Could not page the ue.\n");
  if (m_emm_ctx.state != EMM_STATE_REGISTERED) {
    m_logger.error("EMM invalid status upon T3413 expiration");
    return false;
  }
  // Send Paging Failure to the SPGW
  m_gtpc->send_downlink_data_notification_failure_indication(m_emm_ctx.imsi,
                                                             srsran::GTPC_CAUSE_VALUE_UE_NOT_RESPONDING);
  return true;
}

} // namespace srsepc

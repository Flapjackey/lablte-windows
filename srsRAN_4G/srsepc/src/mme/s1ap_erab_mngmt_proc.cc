// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/s1ap_erab_mngmt_proc.h"
#include "srsepc/hdr/mme/s1ap.h"
#include "srsran/common/bcd_helpers.h"
#include "srsran/common/buffer_pool.h"
#include "srsran/common/int_helpers.h"
#include "srsran/common/liblte_security.h"

namespace srsepc {

s1ap_erab_mngmt_proc* s1ap_erab_mngmt_proc::m_instance    = NULL;
pthread_mutex_t       s1ap_erab_mngmt_proc_instance_mutex = PTHREAD_MUTEX_INITIALIZER;

s1ap_erab_mngmt_proc::s1ap_erab_mngmt_proc()
{
  return;
}

s1ap_erab_mngmt_proc::~s1ap_erab_mngmt_proc()
{
  return;
}

s1ap_erab_mngmt_proc* s1ap_erab_mngmt_proc::get_instance()
{
  pthread_mutex_lock(&s1ap_erab_mngmt_proc_instance_mutex);
  if (NULL == m_instance) {
    m_instance = new s1ap_erab_mngmt_proc();
  }
  pthread_mutex_unlock(&s1ap_erab_mngmt_proc_instance_mutex);
  return (m_instance);
}

void s1ap_erab_mngmt_proc::cleanup()
{
  pthread_mutex_lock(&s1ap_erab_mngmt_proc_instance_mutex);
  if (NULL != m_instance) {
    delete m_instance;
    m_instance = NULL;
  }
  pthread_mutex_unlock(&s1ap_erab_mngmt_proc_instance_mutex);
}

void s1ap_erab_mngmt_proc::init()
{
  m_s1ap      = s1ap::get_instance();
  m_s1ap_args = m_s1ap->m_s1ap_args;
}

bool s1ap_erab_mngmt_proc::send_ims_erab_setup(nas& ue)
{
  auto pdu = srsran::make_byte_buffer();
  if (!pdu || !ue.pack_ims_bearer_activation(pdu.get())) {
    return false;
  }
  auto& ims = ue.m_esm_ctx[ims_bearer_id];
  auto& ecm = ue.m_ecm_ctx;
  s1ap_pdu_t request;
  request.set_init_msg().load_info_obj(ASN1_S1AP_ID_ERAB_SETUP);
  auto& setup = request.init_msg().value.erab_setup_request();
  setup->mme_ue_s1ap_id.value = ecm.mme_ue_s1ap_id;
  setup->enb_ue_s1ap_id.value = ecm.enb_ue_s1ap_id;
  auto& list = setup->erab_to_be_setup_list_bearer_su_req.value;
  list.resize(1);
  list[0].load_info_obj(ASN1_S1AP_ID_ERAB_TO_BE_SETUP_ITEM_BEARER_SU_REQ);
  auto& item = list[0]->erab_to_be_setup_item_bearer_su_req();
  item.erab_id = ims_bearer_id;
  item.erab_level_qos_params.qci = ims.qci;
  auto& prio = item.erab_level_qos_params.alloc_retention_prio;
  prio.prio_level = 15;
  prio.pre_emption_cap = asn1::s1ap::pre_emption_cap_opts::shall_not_trigger_pre_emption;
  prio.pre_emption_vulnerability = asn1::s1ap::pre_emption_vulnerability_opts::not_pre_emptable;
  item.transport_layer_address.from_number(ntohl(ims.sgw_s1u_fteid.ipv4), 32);
  item.gtp_teid.from_number(ims.sgw_s1u_fteid.teid);
  item.nas_pdu.resize(pdu->N_bytes);
  memcpy(item.nas_pdu.data(), pdu->msg, pdu->N_bytes);
  if (!m_s1ap->s1ap_tx_pdu(request, &ecm.enb_sri)) {
    return false;
  }
  ims.state = ERAB_CTX_REQUESTED;
  m_logger.info("Requested IMS E-RAB %u with QCI %u", ims_bearer_id, ims.qci);
  return true;
}

void s1ap_erab_mngmt_proc::handle_ims_erab_setup_response(const asn1::s1ap::erab_setup_resp_s& response)
{
  auto* ue = m_s1ap->find_nas_ctx_from_mme_ue_s1ap_id(response->mme_ue_s1ap_id.value.value);
  if (!ue || ue->m_ecm_ctx.enb_ue_s1ap_id != response->enb_ue_s1ap_id.value.value) return;
  auto& ims = ue->m_esm_ctx[ims_bearer_id];
  if (ims.state != ERAB_CTX_REQUESTED) return;
  if (response->erab_setup_list_bearer_su_res_present) {
    for (const auto& entry : response->erab_setup_list_bearer_su_res.value) {
      const auto& item = entry->erab_setup_item_bearer_su_res();
      if (item.erab_id == ims_bearer_id && item.transport_layer_address.length() == 32 && item.gtp_teid.to_number() != 0) {
        ims.enb_fteid.ipv4 = htonl(item.transport_layer_address.to_number());
        ims.enb_fteid.teid = item.gtp_teid.to_number();
        ims.state = ERAB_CTX_SETUP;
        ue->activate_ims_path();
        return;
      }
    }
  }
  ue->fail_ims_setup(LIBLTE_MME_ESM_CAUSE_INSUFFICIENT_RESOURCES);
}

bool s1ap_erab_mngmt_proc::send_erab_release_command(uint32_t               enb_ue_s1ap_id,
                                                     uint32_t               mme_ue_s1ap_id,
                                                     std::vector<uint16_t>  erabs_to_release,
                                                     struct sctp_sndrcvinfo enb_sri,
                                                     const srsran::byte_buffer_t* nas_pdu)
{
  m_logger.info("Preparing to send E-RAB Release Command");

  // Prepare reply PDU
  s1ap_pdu_t tx_pdu;
  tx_pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_ERAB_RELEASE);

  asn1::s1ap::erab_release_cmd_s& erab_rel_cmd = tx_pdu.init_msg().value.erab_release_cmd();

  // Add MME and eNB S1AP Ids
  erab_rel_cmd->mme_ue_s1ap_id.value = mme_ue_s1ap_id;
  erab_rel_cmd->enb_ue_s1ap_id.value = enb_ue_s1ap_id;
  if (nas_pdu != nullptr) {
    erab_rel_cmd->nas_pdu_present = true;
    erab_rel_cmd->nas_pdu.value.resize(nas_pdu->N_bytes);
    memcpy(erab_rel_cmd->nas_pdu.value.data(), nas_pdu->msg, nas_pdu->N_bytes);
  }

  // Number of E-RABs to be setup
  erab_rel_cmd->erab_to_be_released_list.value.resize(erabs_to_release.size());
  for (uint32_t i = 0; i < erab_rel_cmd->erab_to_be_released_list.value.size(); i++) {
    erab_rel_cmd->erab_to_be_released_list.value[i].load_info_obj(ASN1_S1AP_ID_ERAB_ITEM);
    erab_rel_cmd->erab_to_be_released_list.value[i]->erab_item().erab_id = erabs_to_release[i];
    erab_rel_cmd->erab_to_be_released_list.value[i]->erab_item().cause.set(asn1::s1ap::cause_c::types::misc);
    erab_rel_cmd->erab_to_be_released_list.value[i]->erab_item().cause.misc() =
        asn1::s1ap::cause_misc_opts::unspecified;
    m_logger.info("Sending release comman to %d", erabs_to_release[i]);
  }

  if (!m_s1ap->s1ap_tx_pdu(tx_pdu, &enb_sri)) {
    m_logger.error("Error sending Initial Context Setup Request.");
    return false;
  }
  return true;
}

bool s1ap_erab_mngmt_proc::send_erab_modify_request(uint32_t                     enb_ue_s1ap_id,
                                                    uint32_t                     mme_ue_s1ap_id,
                                                    std::map<uint16_t, uint16_t> erabs_to_modify,
                                                    srsran::byte_buffer_t*       nas_msg,
                                                    struct sctp_sndrcvinfo       enb_sri)
{
  m_logger.info("Preparing to send E-RAB Modify Command");

  // Prepare reply PDU
  s1ap_pdu_t tx_pdu;
  tx_pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_ERAB_MODIFY);

  asn1::s1ap::erab_modify_request_s& erab_mod_req = tx_pdu.init_msg().value.erab_modify_request();

  // Add MME and eNB S1AP Ids
  erab_mod_req->enb_ue_s1ap_id.value = enb_ue_s1ap_id;
  erab_mod_req->mme_ue_s1ap_id.value = mme_ue_s1ap_id;

  // Number of E-RABs to be setup
  erab_mod_req->erab_to_be_modified_list_bearer_mod_req.value.resize(erabs_to_modify.size());
  uint32_t i = 0;
  for (auto erab_it = erabs_to_modify.begin(); erab_it != erabs_to_modify.end(); erab_it++) {
    erab_mod_req->erab_to_be_modified_list_bearer_mod_req.value[i].load_info_obj(
        ASN1_S1AP_ID_ERAB_TO_BE_MODIFIED_ITEM_BEARER_MOD_REQ);
    asn1::s1ap::erab_to_be_modified_item_bearer_mod_req_s& erab_to_mod =
        erab_mod_req->erab_to_be_modified_list_bearer_mod_req.value[i]->erab_to_be_modified_item_bearer_mod_req();
    erab_to_mod.erab_id                                               = erab_it->first;
    erab_to_mod.erab_level_qos_params.qci                             = erab_it->second;
    erab_to_mod.erab_level_qos_params.alloc_retention_prio.prio_level = 15; // lowest
    erab_to_mod.erab_level_qos_params.alloc_retention_prio.pre_emption_cap =
        asn1::s1ap::pre_emption_cap_opts::shall_not_trigger_pre_emption;
    erab_to_mod.erab_level_qos_params.alloc_retention_prio.pre_emption_vulnerability =
        asn1::s1ap::pre_emption_vulnerability_opts::not_pre_emptable;
    erab_to_mod.nas_pdu.resize(nas_msg->N_bytes);
    memcpy(erab_to_mod.nas_pdu.data(), nas_msg->msg, nas_msg->N_bytes);
    m_logger.info("Sending release comman to E-RAB Id %d", erab_it->first);
    i++;
  }

  if (!m_s1ap->s1ap_tx_pdu(tx_pdu, &enb_sri)) {
    m_logger.error("Error sending Initial Context Setup Request.");
    return false;
  }
  return true;
}

} // namespace srsepc

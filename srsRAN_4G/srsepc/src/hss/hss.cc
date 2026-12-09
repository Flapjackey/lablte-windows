// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/hss/hss.h"
#include "mbedtls/entropy.h"
#include "srsran/common/security.h"
#include "srsran/common/string_helpers.h"
#include "srsran/support/socket_headers.h"
#include <inttypes.h> // for printing uint64_t
#include <fstream>
#include <iomanip>
#include <sstream>
#include <cstdlib>
#include <string>
#include <cstdio>
#ifdef _WIN32
#include <windows.h>
#endif

namespace srsepc {

hss*            hss::m_instance    = NULL;
pthread_mutex_t hss_instance_mutex = PTHREAD_MUTEX_INITIALIZER;

hss::hss()
{
  return;
}

hss::~hss()
{
  return;
}

hss* hss::get_instance()
{
  pthread_mutex_lock(&hss_instance_mutex);
  if (NULL == m_instance) {
    m_instance = new hss();
  }
  pthread_mutex_unlock(&hss_instance_mutex);
  return (m_instance);
}

void hss::cleanup()
{
  pthread_mutex_lock(&hss_instance_mutex);
  if (NULL != m_instance) {
    delete m_instance;
    m_instance = NULL;
  }
  pthread_mutex_unlock(&hss_instance_mutex);
}

int hss::init(hss_args_t* hss_args)
{
  /*Read user information from DB*/
  if (read_db_file(hss_args->db_file) == false) {
    srsran::console("Error reading user database file %s\n", hss_args->db_file.c_str());
    return -1;
  }

  mcc = hss_args->mcc;
  mnc = hss_args->mnc;

  db_file = hss_args->db_file;

  m_logger.info("HSS Initialized. DB file %s, MCC: %d, MNC: %d", hss_args->db_file.c_str(), mcc, mnc);
  srsran::console("HSS Initialized.\n");
  return 0;
}

void hss::stop()
{
  std::lock_guard<std::mutex> lock(auth_mutex);
  if (!write_db_file(db_file)) {
    m_logger.error("Could not persist the HSS database");
  }
  return;
}

bool hss::read_db_file(std::string db_filename)
{
  std::ifstream m_db_file;

  m_db_file.open(db_filename.c_str(), std::ifstream::in);
  if (!m_db_file.is_open()) {
    return false;
  }
  m_logger.info("Opened DB file: %s", db_filename.c_str());

  std::string line;
  while (std::getline(m_db_file, line)) {
    if (!line.empty() && line[0] != '#') {
      constexpr unsigned       column_size = 10;
      std::vector<std::string> split       = srsran::split_string(line, ',');
      if (split.size() != column_size) {
        m_logger.error("Error parsing UE database. Wrong number of columns in .csv");
        m_logger.error("Columns: %zd, Expected %d.", split.size(), column_size);

        srsran::console("\nError parsing UE database. Wrong number of columns in user database CSV.\n");
        srsran::console("Perhaps you are using an old user_db.csv?\n");
        srsran::console("See 'srsepc/user_db.csv.example' for an example.\n\n");
        return false;
      }
      std::unique_ptr<hss_ue_ctx_t> ue_ctx = std::unique_ptr<hss_ue_ctx_t>(new hss_ue_ctx_t);
      ue_ctx->name                         = split[0];
      if (split[1] == std::string("xor")) {
        ue_ctx->algo = HSS_ALGO_XOR;
      } else if (split[1] == std::string("mil")) {
        ue_ctx->algo = HSS_ALGO_MILENAGE;
      } else {
        m_logger.error("Neither XOR nor MILENAGE configured.");
        return false;
      }
      ue_ctx->imsi = strtoull(split[2].c_str(), nullptr, 10);
      srsran::get_uint_vec_from_hex_str(split[3], ue_ctx->key, 16);
      if (split[4] == std::string("op")) {
        ue_ctx->op_configured = true;
        srsran::get_uint_vec_from_hex_str(split[5], ue_ctx->op, 16);
        srsran::compute_opc(ue_ctx->key, ue_ctx->op, ue_ctx->opc);
      } else if (split[4] == std::string("opc")) {
        ue_ctx->op_configured = false;
        srsran::get_uint_vec_from_hex_str(split[5], ue_ctx->opc, 16);
      } else {
        m_logger.error("Neither OP nor OPc configured.");
        return false;
      }
      srsran::get_uint_vec_from_hex_str(split[6], ue_ctx->amf, 2);
      srsran::get_uint_vec_from_hex_str(split[7], ue_ctx->sqn, 6);

      m_logger.debug("Added user from DB, IMSI: %015" PRIu64 "", ue_ctx->imsi);
      ue_ctx->qci = (uint16_t)strtol(split[8].c_str(), nullptr, 10);
      m_logger.debug("Default Bearer QCI: %d", ue_ctx->qci);

      if (split[9] == std::string("dynamic")) {
        ue_ctx->static_ip_addr = "0.0.0.0";
      } else {
        char buf[128] = {0};
        if (inet_pton(AF_INET, split[9].c_str(), buf) == 1) {
          if (m_ip_to_imsi.insert(std::make_pair(split[9], ue_ctx->imsi)).second) {
            ue_ctx->static_ip_addr = split[9];
            m_logger.info("static ip addr %s", ue_ctx->static_ip_addr.c_str());
          } else {
            m_logger.info("duplicate static ip addr %s", split[9].c_str());
            return false;
          }
        } else {
          m_logger.info("invalid static ip addr %s, %s", split[9].c_str(), strerror(errno));
          return false;
        }
      }
      m_imsi_to_ue_ctx.insert(std::make_pair(ue_ctx->imsi, std::move(ue_ctx)));
    }
  }

  if (m_db_file.is_open()) {
    m_db_file.close();
  }

  return true;
}

bool hss::write_db_file(std::string db_filename)
{
  std::string line;
  uint8_t     k[16];
  uint8_t     amf[2];
  uint8_t     op[16];
  uint8_t     sqn[6];

  std::ofstream m_db_file;

  const auto temporary = db_filename + ".tmp";
  m_db_file.open(temporary, std::ofstream::out);
  if (!m_db_file.is_open()) {
    return false;
  }
  m_logger.info("Opened DB file: %s", db_filename.c_str());

  // Write comment info
  m_db_file << "#                                                                                           \n"
            << "# .csv to store UE's information in HSS                                                     \n"
            << "# Kept in the following format: \"Name,Auth,IMSI,Key,OP_Type,OP/OPc,AMF,SQN,QCI,IP_alloc\"  \n"
            << "#                                                                                           \n"
            << "# Name:     Human readable name to help distinguish UE's. Ignored by the HSS                \n"
            << "# Auth:     Authentication algorithm used by the UE. Valid algorithms are XOR               \n"
            << "#           (xor) and MILENAGE (mil)                                                        \n"
            << "# IMSI:     UE's IMSI value                                                                 \n"
            << "# Key:      UE's key, where other keys are derived from. Stored in hexadecimal              \n"
            << "# OP_Type:  Operator's code type, either OP or OPc                                          \n"
            << "# OP/OPc:   Operator Code/Cyphered Operator Code, stored in hexadecimal                     \n"
            << "# AMF:      Authentication management field, stored in hexadecimal                          \n"
            << "# SQN:      UE's Sequence number for freshness of the authentication                        \n"
            << "# QCI:      QoS Class Identifier for the UE's default bearer.                               \n"
            << "# IP_alloc: IP allocation stratagy for the SPGW.                                            \n"
            << "#           With 'dynamic' the SPGW will automatically allocate IPs                         \n"
            << "#           With a valid IPv4 (e.g. '172.16.0.2') the UE will have a statically assigned IP.\n"
            << "#                                                                                           \n"
            << "# Note: Lines starting by '#' are ignored and will be overwritten                           \n";

  std::map<uint64_t, std::unique_ptr<hss_ue_ctx_t> >::iterator it = m_imsi_to_ue_ctx.begin();
  while (it != m_imsi_to_ue_ctx.end()) {
    m_db_file << it->second->name;
    m_db_file << ",";
    m_db_file << (it->second->algo == HSS_ALGO_XOR ? "xor" : "mil");
    m_db_file << ",";
    m_db_file << std::setfill('0') << std::setw(15) << it->second->imsi;
    m_db_file << ",";
    m_db_file << srsran::hex_string(it->second->key, 16);
    m_db_file << ",";
    if (it->second->op_configured) {
      m_db_file << "op,";
      m_db_file << srsran::hex_string(it->second->op, 16);
    } else {
      m_db_file << "opc,";
      m_db_file << srsran::hex_string(it->second->opc, 16);
    }
    m_db_file << ",";
    m_db_file << srsran::hex_string(it->second->amf, 2);
    m_db_file << ",";
    m_db_file << srsran::hex_string(it->second->sqn, 6);
    m_db_file << ",";
    m_db_file << it->second->qci;
    if (it->second->static_ip_addr != "0.0.0.0") {
      m_db_file << ",";
      m_db_file << it->second->static_ip_addr;
    } else {
      m_db_file << ",dynamic";
    }
    m_db_file << std::endl;
    it++;
  }
  m_db_file.close();
  if (!m_db_file) {
    return false;
  }
#ifdef _WIN32
  return MoveFileExA(temporary.c_str(), db_filename.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
#else
  return std::rename(temporary.c_str(), db_filename.c_str()) == 0;
#endif
}

bool hss::gen_auth_info_answer(uint64_t imsi, uint8_t* k_asme, uint8_t* autn, uint8_t* rand, uint8_t* xres)
{
  std::lock_guard<std::mutex> lock(auth_mutex);
  m_logger.debug("Generating AUTH info answer");
  hss_ue_ctx_t* ue_ctx = get_ue_ctx(imsi);
  if (ue_ctx == nullptr) {
    srsran::console("User not found at HSS. IMSI: %015" PRIu64 "\n", imsi);
    m_logger.error("User not found at HSS. IMSI: %015" PRIu64 "", imsi);
    return false;
  }

  if (!generate_rand(rand)) {
    return false;
  }

  switch (ue_ctx->algo) {
    case HSS_ALGO_XOR:
      gen_auth_info_answer_xor(ue_ctx, k_asme, autn, rand, xres);
      break;
    case HSS_ALGO_MILENAGE:
      gen_auth_info_answer_milenage(ue_ctx, k_asme, autn, rand, xres);
      break;
  }
  increment_ue_sqn(ue_ctx);
  return true;
}

bool hss::generate_rand(uint8_t* rand)
{
  mbedtls_entropy_context entropy;
  mbedtls_entropy_init(&entropy);
  const int status = mbedtls_entropy_func(&entropy, rand, 16);
  mbedtls_entropy_free(&entropy);
  if (status != 0) {
    m_logger.error("Could not generate the authentication challenge (mbedTLS error %d)", status);
  }
  return status == 0;
}

bool hss::gen_ims_auth_vector(uint64_t imsi, ims_auth_vector& vector)
{
  std::lock_guard<std::mutex> lock(auth_mutex);
  auto* ue_ctx = get_ue_ctx(imsi);
  if (!ue_ctx || ue_ctx->algo != HSS_ALGO_MILENAGE || !generate_rand(vector.rand.data())) {
    return false;
  }

  // Clear the EPS separation bit for the IMS authentication vector.
  uint8_t amf[] = {static_cast<uint8_t>(ue_ctx->amf[0] & 0x7f), ue_ctx->amf[1]};
  gen_milenage_vector(*ue_ctx, amf, vector.rand.data(), vector.autn.data(), vector.xres.data(), vector.ck.data(),
                      vector.ik.data());
  increment_ue_sqn(ue_ctx);
  return true;
}

bool hss::resync_ims_sqn(uint64_t imsi, ims_auth_vector& vector, const std::array<uint8_t, 14>& auts)
{
  std::lock_guard<std::mutex> lock(auth_mutex);
  auto* ue_ctx = get_ue_ctx(imsi);
  if (!ue_ctx || ue_ctx->algo != HSS_ALGO_MILENAGE || !resync_sqn_milenage(*ue_ctx, vector.rand.data(), auts.data())) {
    return false;
  }
  increment_seq_after_resync(ue_ctx);
  return true;
}

void hss::gen_auth_info_answer_milenage(hss_ue_ctx_t* ue_ctx,
                                        uint8_t*      k_asme,
                                        uint8_t*      autn,
                                        uint8_t*      rand,
                                        uint8_t*      xres)
{
  uint8_t ck[16];
  uint8_t ik[16];
  gen_milenage_vector(*ue_ctx, ue_ctx->amf, rand, autn, xres, ck, ik);
  srsran::security_generate_k_asme(ck, ik, autn, mcc, mnc, k_asme);
  m_logger.debug("User MCC : %x  MNC : %x ", mcc, mnc);
  ue_ctx->set_last_rand(rand);
}

void hss::gen_milenage_vector(hss_ue_ctx_t& ue_ctx,
                             uint8_t*      amf,
                             uint8_t*      rand,
                             uint8_t*      autn,
                             uint8_t*      xres,
                             uint8_t*      ck,
                             uint8_t*      ik)
{
  uint8_t ak[6];
  srsran::security_milenage_f2345(ue_ctx.key, ue_ctx.opc, rand, xres, ck, ik, ak);
  for (size_t i = 0; i < sizeof(ak); ++i) {
    autn[i] = ue_ctx.sqn[i] ^ ak[i];
  }
  std::memcpy(autn + 6, amf, 2);
  srsran::security_milenage_f1(ue_ctx.key, ue_ctx.opc, rand, ue_ctx.sqn, amf, autn + 8);
}

void hss::gen_auth_info_answer_xor(hss_ue_ctx_t* ue_ctx, uint8_t* k_asme, uint8_t* autn, uint8_t* rand, uint8_t* xres)
{
  // Get K, AMF, OPC and SQN
  uint8_t* k   = ue_ctx->key;
  uint8_t* amf = ue_ctx->amf;
  uint8_t* opc = ue_ctx->opc;
  uint8_t* sqn = ue_ctx->sqn;

  // Temp variables
  uint8_t xdout[16];
  uint8_t cdout[8];

  uint8_t ck[16];
  uint8_t ik[16];
  uint8_t ak[6];
  uint8_t mac[8];

  int i = 0;

  // Gen RAND
  // Use RAND and K to compute RES, CK, IK and AK
  for (i = 0; i < 16; i++) {
    xdout[i] = k[i] ^ rand[i];
  }

  for (i = 0; i < 16; i++) {
    xres[i] = xdout[i];
    ck[i]   = xdout[(i + 1) % 16];
    ik[i]   = xdout[(i + 2) % 16];
  }
  for (i = 0; i < 6; i++) {
    ak[i] = xdout[i + 3];
  }


  // Generate cdout
  for (i = 0; i < 6; i++) {
    cdout[i] = sqn[i];
  }
  for (i = 0; i < 2; i++) {
    cdout[6 + i] = amf[i];
  }

  // Generate MAC
  for (i = 0; i < 8; i++) {
    mac[i] = xdout[i] ^ cdout[i];
  }


  // Generate AUTN (autn = sqn ^ ak |+| amf |+| mac)
  for (int i = 0; i < 6; i++) {
    autn[i] = sqn[i] ^ ak[i];
  }
  for (int i = 0; i < 2; i++) {
    autn[6 + i] = amf[i];
  }
  for (int i = 0; i < 8; i++) {
    autn[8 + i] = mac[i];
  }

  uint8_t ak_xor_sqn[6];
  for (int i = 0; i < 6; i++) {
    ak_xor_sqn[i] = sqn[i] ^ ak[i];
  }
  // Generate K_asme
  srsran::security_generate_k_asme(ck, ik, ak_xor_sqn, mcc, mnc, k_asme);

  m_logger.debug("User MCC : %x  MNC : %x ", mcc, mnc);

  // Generate AUTN (autn = sqn ^ ak |+| amf |+| mac)
  for (int i = 0; i < 6; i++) {
    autn[i] = sqn[i] ^ ak[i];
  }
  for (int i = 0; i < 2; i++) {
    autn[6 + i] = amf[i];
  }
  for (int i = 0; i < 8; i++) {
    autn[8 + i] = mac[i];
  }


  // Set last RAND
  ue_ctx->set_last_rand(rand);
  return;
}

bool hss::gen_update_loc_answer(uint64_t imsi, uint8_t* qci)
{
  std::map<uint64_t, std::unique_ptr<hss_ue_ctx_t> >::iterator ue_ctx_it = m_imsi_to_ue_ctx.find(imsi);
  if (ue_ctx_it == m_imsi_to_ue_ctx.end()) {
    m_logger.info("User not found. IMSI: %015" PRIu64 "", imsi);
    srsran::console("User not found at HSS. IMSI: %015" PRIu64 "\n", imsi);
    return false;
  }
  const std::unique_ptr<hss_ue_ctx_t>& ue_ctx = ue_ctx_it->second;
  m_logger.info("Found User %015" PRIu64 "", imsi);
  *qci = ue_ctx->qci;
  return true;
}

bool hss::resync_sqn(uint64_t imsi, uint8_t* auts)
{
  std::lock_guard<std::mutex> lock(auth_mutex);
  m_logger.debug("Re-syncing SQN");
  hss_ue_ctx_t* ue_ctx = get_ue_ctx(imsi);
  if (ue_ctx == nullptr) {
    srsran::console("User not found at HSS. IMSI: %015" PRIu64 "\n", imsi);
    m_logger.error("User not found at HSS. IMSI: %015" PRIu64 "", imsi);
    return false;
  }

  switch (ue_ctx->algo) {
    case HSS_ALGO_XOR:
      resync_sqn_xor(ue_ctx, auts);
      break;
    case HSS_ALGO_MILENAGE:
      if (!resync_sqn_milenage(*ue_ctx, ue_ctx->last_rand, auts)) {
        m_logger.warning("Authentication resynchronization rejected: invalid AUTS");
        return false;
      }
      break;
  }

  increment_seq_after_resync(ue_ctx);
  return true;
}

void hss::resync_sqn_xor(hss_ue_ctx_t* ue_ctx, uint8_t* auts)
{
  m_logger.error("XOR SQN synchronization not supported yet");
  srsran::console("XOR SQNs synchronization not supported yet\n");
  return;
}

bool hss::resync_sqn_milenage(hss_ue_ctx_t& ue_ctx, uint8_t* rand, const uint8_t* auts)
{
  uint8_t ak[6];
  uint8_t sqn_ms[6];
  srsran::security_milenage_f5_star(ue_ctx.key, ue_ctx.opc, rand, ak);
  for (size_t i = 0; i < sizeof(sqn_ms); ++i) {
    sqn_ms[i] = auts[i] ^ ak[i];
  }

  uint8_t expected[8];
  uint8_t amf[2] = {};
  srsran::security_milenage_f1_star(ue_ctx.key, ue_ctx.opc, rand, sqn_ms, amf, expected);
  uint8_t different = 0;
  for (size_t i = 0; i < sizeof(expected); ++i) {
    different |= expected[i] ^ auts[6 + i];
  }
  if (different != 0) {
    return false;
  }
  ue_ctx.set_sqn(sqn_ms);
  return true;
}

void hss::increment_ue_sqn(hss_ue_ctx_t* ue_ctx)
{
  increment_sqn(ue_ctx->sqn, ue_ctx->sqn);
  m_logger.debug("Incremented SQN  -- IMSI: %015" PRIu64 "", ue_ctx->imsi);
}

void hss::increment_sqn(uint8_t* sqn, uint8_t* next_sqn)
{
  // The following SQN incrementation function is implemented according to 3GPP TS 33.102 version 11.5.1 Annex C
  uint64_t seq;
  uint64_t ind;
  uint64_t sqn64;

  sqn64 = 0;

  for (int i = 0; i < 6; i++) {
    sqn64 |= (uint64_t)sqn[i] << (5 - i) * 8;
  }

  seq = sqn64 >> LTE_FDD_ENB_IND_HE_N_BITS;
  ind = sqn64 & LTE_FDD_ENB_IND_HE_MASK;

  uint64_t nextseq;
  uint64_t nextind;
  uint64_t nextsqn;

  nextseq = (seq + 1) % LTE_FDD_ENB_SEQ_HE_MAX_VALUE;
  nextind = (ind + 1) % LTE_FDD_ENB_IND_HE_MAX_VALUE;
  nextsqn = (nextseq << LTE_FDD_ENB_IND_HE_N_BITS) | nextind;

  for (int i = 0; i < 6; i++) {
    next_sqn[i] = (nextsqn >> (5 - i) * 8) & 0xFF;
  }
  return;
}

void hss::increment_seq_after_resync(hss_ue_ctx_t* ue_ctx)
{
  // This function only increment the SEQ part of the SQN for resynchronization purpose
  uint8_t* sqn = ue_ctx->sqn;

  uint64_t seq;
  uint64_t ind;
  uint64_t sqn64;

  sqn64 = 0;

  for (int i = 0; i < 6; i++) {
    sqn64 |= (uint64_t)sqn[i] << (5 - i) * 8;
  }

  seq = sqn64 >> LTE_FDD_ENB_IND_HE_N_BITS;
  ind = sqn64 & LTE_FDD_ENB_IND_HE_MASK;

  uint64_t nextseq;
  uint64_t nextsqn;

  nextseq = (seq + 1) % LTE_FDD_ENB_SEQ_HE_MAX_VALUE;
  nextsqn = (nextseq << LTE_FDD_ENB_IND_HE_N_BITS) | ind;

  for (int i = 0; i < 6; i++) {
    sqn[i] = (nextsqn >> (5 - i) * 8) & 0xFF;
  }
  return;
}

hss_ue_ctx_t* hss::get_ue_ctx(uint64_t imsi)
{
  std::map<uint64_t, std::unique_ptr<hss_ue_ctx_t> >::iterator ue_ctx_it = m_imsi_to_ue_ctx.find(imsi);
  if (ue_ctx_it == m_imsi_to_ue_ctx.end()) {
    m_logger.info("User not found. IMSI: %015" PRIu64 "", imsi);
    return nullptr;
  }

  return ue_ctx_it->second.get();
}

std::map<std::string, uint64_t> hss::get_ip_to_imsi(void) const
{
  return m_ip_to_imsi;
}

} // namespace srsepc

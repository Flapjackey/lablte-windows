// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/hss/hss.h"
#include "srsran/common/security.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>

namespace {

constexpr uint64_t test_imsi = 1001000000001;
constexpr char     database[] = "hss-test-synthetic.csv";
constexpr std::array<uint8_t, 16> test_key = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
constexpr std::array<uint8_t, 16> test_opc = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};

bool check(bool passed, const char* description)
{
  std::printf("[%s] %s\n", passed ? "PASS" : "FAIL", description);
  return passed;
}

bool verify_vector(std::array<uint8_t, 16>        challenge,
                   const std::array<uint8_t, 16>& autn,
                   const std::array<uint8_t, 8>&  response,
                   const std::array<uint8_t, 32>& key_asme,
                   std::array<uint8_t, 6>         sqn,
                   const srsepc::hss_args_t&      config)
{
  // Synthetic subscriber values used only by this executable.
  auto key = test_key;
  auto opc = test_opc;
  std::array<uint8_t, 2>        amf = {0x80, 0};
  std::array<uint8_t, 16>       ck{}, ik{}, expected_autn{};
  std::array<uint8_t, 8>        expected_response{}, mac{};
  std::array<uint8_t, 6>        ak{};
  std::array<uint8_t, 32>       expected_asme{};

  srsran::security_milenage_f2345(key.data(), opc.data(), challenge.data(), expected_response.data(), ck.data(), ik.data(), ak.data());
  srsran::security_milenage_f1(key.data(), opc.data(), challenge.data(), sqn.data(), amf.data(), mac.data());
  for (size_t i = 0; i != sqn.size(); ++i) {
    expected_autn[i] = sqn[i] ^ ak[i];
  }
  std::copy(amf.begin(), amf.end(), expected_autn.begin() + 6);
  std::copy(mac.begin(), mac.end(), expected_autn.begin() + 8);
  srsran::security_generate_k_asme(ck.data(), ik.data(), expected_autn.data(), config.mcc, config.mnc, expected_asme.data());

  return autn == expected_autn && response == expected_response && key_asme == expected_asme;
}

bool verify_ims_resync(srsepc::hss& subscribers)
{
  srsepc::ims_auth_vector original{}, refreshed{};
  if (!check(subscribers.gen_ims_auth_vector(test_imsi, original) && (original.autn[6] & 0x80) == 0,
             "Generate an IMS AKA vector with the EPS separation bit cleared")) {
    return false;
  }
  auto key = test_key;
  auto opc = test_opc;
  uint8_t sqn[] = {0, 0, 0, 0, 1, 0};
  uint8_t amf[2]{};
  uint8_t ak[6]{};
  std::array<uint8_t, 14> auts{};
  srsran::security_milenage_f5_star(key.data(), opc.data(), original.rand.data(), ak);
  for (size_t i = 0; i < sizeof(sqn); ++i) {
    auts[i] = sqn[i] ^ ak[i];
  }
  srsran::security_milenage_f1_star(key.data(), opc.data(), original.rand.data(), sqn, amf, auts.data() + sizeof(sqn));
  auto invalid = auts;
  invalid.back() ^= 1;
  bool passed = check(!subscribers.resync_ims_sqn(test_imsi, original, invalid), "Reject a damaged IMS AUTS MAC");
  passed &= check(subscribers.resync_ims_sqn(test_imsi, original, auts) &&
                      subscribers.gen_ims_auth_vector(test_imsi, refreshed) && refreshed.rand != original.rand,
                  "Resynchronize IMS SQN after verifying AUTS and issue a fresh RAND");
  return passed;
}

} // namespace

int main()
{
  std::ofstream fixture(database, std::ios::trunc);
  fixture << "fixture,mil,001001000000001,000102030405060708090a0b0c0d0e0f,opc,0f0e0d0c0b0a09080706050403020100,8000,000000000000,9,172.16.0.2\n";
  fixture.close();
  if (!check(static_cast<bool>(fixture), "Create synthetic subscriber database")) {
    return 1;
  }

  srslog::init();
  srslog::fetch_basic_logger("HSS").set_level(srslog::basic_levels::debug);
  srsepc::hss_args_t config{database, 0xf001, 0xf001};
  auto* hss = srsepc::hss::get_instance();
  if (!check(hss->init(&config) == 0, "Read subscriber database")) {
    srsepc::hss::cleanup();
    std::remove(database);
    return 1;
  }

  std::array<uint8_t, 32> key_asme{};
  std::array<uint8_t, 16> autn{}, first_challenge{}, second_challenge{};
  std::array<uint8_t, 8>  response{};
  uint8_t qci = 0;
  bool passed = check(hss->get_ip_to_imsi() == std::map<std::string, uint64_t>{{"172.16.0.2", test_imsi}},
                      "Load static IPv4 mapping");
  passed &= check(hss->gen_update_loc_answer(test_imsi, &qci) && qci == 9, "Resolve subscriber bearer QCI");
  passed &= check(hss->gen_auth_info_answer(test_imsi, key_asme.data(), autn.data(), first_challenge.data(), response.data()) &&
                      verify_vector(first_challenge, autn, response, key_asme, {}, config),
                  "Generate and verify an EPS AKA vector with Milenage");
  passed &= check(!hss->gen_auth_info_answer(test_imsi + 1, key_asme.data(), autn.data(), second_challenge.data(), response.data()),
                  "Reject subscriber missing from the database");

  hss->stop();
  srsepc::hss::cleanup();
  hss = srsepc::hss::get_instance();
  const bool reopened = check(hss->init(&config) == 0, "Reload saved database");
  passed &= reopened;
  if (reopened) {
    const std::array<uint8_t, 6> next_sqn = {0, 0, 0, 0, 0, 0x21};
    passed &= check(hss->gen_auth_info_answer(test_imsi, key_asme.data(), autn.data(), second_challenge.data(), response.data()) &&
                        verify_vector(second_challenge, autn, response, key_asme, next_sqn, config) &&
                        first_challenge != second_challenge,
                    "Persist the incremented SQN and issue a fresh RAND after restart");
    passed &= verify_ims_resync(*hss);
  }
  srsepc::hss::cleanup();
  std::remove(database);
  srslog::flush();
  return passed ? 0 : 1;
}

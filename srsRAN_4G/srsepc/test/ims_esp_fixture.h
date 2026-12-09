// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_IMS_ESP_FIXTURE_H
#define SRSRAN_IMS_ESP_FIXTURE_H

#include "srsran/common/security.h"
#include <mbedtls/aes.h>
#include <mbedtls/base64.h>
#include <mbedtls/md.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace epc_test {

using bytes = std::vector<uint8_t>;

inline void put16(uint8_t* bytes, uint16_t value)
{
  bytes[0] = static_cast<uint8_t>(value >> 8);
  bytes[1] = static_cast<uint8_t>(value);
}

inline uint16_t get16(const uint8_t* bytes)
{
  return static_cast<uint16_t>((bytes[0] << 8) | bytes[1]);
}

inline bytes udp(uint16_t source, uint16_t destination, const std::string& payload)
{
  bytes message(8 + payload.size());
  put16(message.data(), source);
  put16(message.data() + 2, destination);
  put16(message.data() + 4, static_cast<uint16_t>(message.size()));
  std::copy(payload.begin(), payload.end(), message.begin() + 8);
  return message;
}

struct ims_fixture_keys {
  std::array<uint8_t, 16> ck{};
  std::array<uint8_t, 16> ik{};
  std::array<uint8_t, 8> res{};
};

inline bool derive_aka_keys(const std::string& nonce, ims_fixture_keys& keys)
{
  uint8_t challenge[32]{};
  std::size_t length = 0;
  if (mbedtls_base64_decode(challenge, sizeof(challenge), &length,
                            reinterpret_cast<const uint8_t*>(nonce.data()), nonce.size()) != 0 ||
      length != sizeof(challenge) || (challenge[22] & 0x80) != 0) {
    return false;
  }
  // Fixture-only credentials shared with the synthetic HSS rows.
  uint8_t key[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  uint8_t opc[] = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
  uint8_t ak[6], sqn[6], mac[8];
  srsran::security_milenage_f2345(key, opc, challenge, keys.res.data(), keys.ck.data(), keys.ik.data(), ak);
  for (size_t i = 0; i < sizeof(sqn); ++i) {
    sqn[i] = challenge[16 + i] ^ ak[i];
  }
  srsran::security_milenage_f1(key, opc, challenge, sqn, challenge + 22, mac);
  return std::memcmp(mac, challenge + 24, sizeof(mac)) == 0;
}

inline std::string md5_hex(const std::string& value)
{
  uint8_t digest[16]{};
  if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_MD5),
                 reinterpret_cast<const uint8_t*>(value.data()), value.size(), digest) != 0) {
    return {};
  }
  constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (const auto byte : digest) {
    result.push_back(hex[byte >> 4]);
    result.push_back(hex[byte & 15]);
  }
  return result;
}

inline bool aes_cbc(const ims_fixture_keys& keys, bool encrypt, const uint8_t* iv, bytes& payload)
{
  std::array<uint8_t, 16> local_iv{};
  std::copy_n(iv, local_iv.size(), local_iv.begin());
  mbedtls_aes_context context;
  mbedtls_aes_init(&context);
  const int setup = encrypt ? mbedtls_aes_setkey_enc(&context, keys.ck.data(), 128)
                            : mbedtls_aes_setkey_dec(&context, keys.ck.data(), 128);
  const bool result = setup == 0 && mbedtls_aes_crypt_cbc(&context, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                                         payload.size(), local_iv.data(), payload.data(), payload.data()) == 0;
  mbedtls_aes_free(&context);
  return result;
}

inline bool esp_icv(const ims_fixture_keys& keys, const uint8_t* packet, std::size_t size, std::array<uint8_t, 20>& mac)
{
  return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), keys.ik.data(), keys.ik.size(),
                         packet, size, mac.data()) == 0;
}

inline bytes make_esp(const ims_fixture_keys& keys, uint32_t spi, bytes payload, uint32_t sequence = 1)
{
  const auto pad = static_cast<uint8_t>((16 - (payload.size() + 2) % 16) % 16);
  for (uint8_t i = 1; i <= pad; ++i) {
    payload.push_back(i);
  }
  payload.push_back(pad);
  payload.push_back(17);
  bytes packet(24);
  put16(packet.data(), static_cast<uint16_t>(spi >> 16));
  put16(packet.data() + 2, static_cast<uint16_t>(spi));
  put16(packet.data() + 4, static_cast<uint16_t>(sequence >> 16));
  put16(packet.data() + 6, static_cast<uint16_t>(sequence));
  std::fill(packet.begin() + 8, packet.end(), 0x59);
  std::copy_n(packet.begin() + 4, 4, packet.begin() + 20);
  if (!aes_cbc(keys, true, packet.data() + 8, payload)) {
    return {};
  }
  packet.insert(packet.end(), payload.begin(), payload.end());
  std::array<uint8_t, 20> mac{};
  if (!esp_icv(keys, packet.data(), packet.size(), mac)) {
    return {};
  }
  packet.insert(packet.end(), mac.begin(), mac.begin() + 12);
  return packet;
}

inline bytes open_esp(const ims_fixture_keys& keys, uint32_t spi, const bytes& packet)
{
  if (packet.size() < 52 || (packet.size() - 36) % 16 != 0 ||
      ((static_cast<uint32_t>(get16(packet.data())) << 16) | get16(packet.data() + 2)) != spi) {
    return {};
  }
  std::array<uint8_t, 20> mac{};
  if (!esp_icv(keys, packet.data(), packet.size() - 12, mac) ||
      std::memcmp(mac.data(), packet.data() + packet.size() - 12, 12) != 0) {
    return {};
  }
  bytes result(packet.begin() + 24, packet.end() - 12);
  if (!aes_cbc(keys, false, packet.data() + 8, result) || result.back() != 17 ||
      static_cast<std::size_t>(result[result.size() - 2]) + 10 > result.size()) {
    return {};
  }
  result.resize(result.size() - result[result.size() - 2] - 2);
  return result;
}

} // namespace epc_test

#endif

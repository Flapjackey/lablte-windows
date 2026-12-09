// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_SMS_CODEC_H
#define SRSEPC_SMS_CODEC_H

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace srsepc {
namespace sms {

using bytes = std::vector<uint8_t>;

struct user_data {
  uint8_t pid = 0;
  uint8_t dcs = 0;
  uint8_t length = 0;
  bool    has_header = false;
  bytes   data;
};

struct submit {
  std::string destination;
  user_data   payload;
};

struct cp_message {
  enum class type : uint8_t { data = 1, ack = 4, error = 16 };
  uint8_t transaction = 0;
  type    kind = type::error;
  bytes   body;
};

struct rp_message {
  enum class type : uint8_t { data_mo = 0, data_mt = 1, ack_mo = 2, ack_mt = 3, error_mo = 4, error_mt = 5 };
  type    kind = type::error_mo;
  uint8_t reference = 0;
  bytes   tpdu;
};

std::string normalize_number(const std::string& value);
bool encode_text(const std::string& utf8, user_data& result);
struct text_part {
  std::string text;
  uint16_t reference = 0;
  uint8_t total = 1;
  uint8_t index = 1;
};
bool decode_text(const user_data& value, text_part& result);
bool decode_submit(const bytes& tpdu, submit& result);
bytes encode_deliver(const std::string& origin, const user_data& payload, std::chrono::system_clock::time_point now);
bool decode_cp(const bytes& raw, cp_message& message);
bytes encode_cp(uint8_t transaction, cp_message::type kind, const bytes& body = {});
bool decode_rp(const bytes& raw, rp_message& message);
bytes encode_rp_mt(uint8_t reference, const std::string& service_centre, const bytes& tpdu);
bytes encode_rp_result(uint8_t reference, bool accepted, uint8_t cause = 21);

} // namespace sms
} // namespace srsepc

#endif

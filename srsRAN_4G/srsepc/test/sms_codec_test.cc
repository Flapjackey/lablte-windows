// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/sms_codec.h"
#include <cstdio>

namespace sms = srsepc::sms;

int main()
{
  sms::user_data alphabet;
  if (!sms::encode_text(u8"SMS Привет", alphabet) || alphabet.dcs != 8 || alphabet.length != 20 ||
      alphabet.data.back() != 0x42 || sms::encode_text(std::string(71, 'A'), alphabet) ||
      sms::encode_text("\xF0\x9F\x98", alphabet) || sms::encode_text(u8"😀", alphabet)) {
    std::fputs("UTF-8 to UCS-2 encoding failed\n", stderr);
    return 1;
  }

  const sms::bytes outgoing{0x01, 0x00, 3, 0x81, 0x02, 0xF1, 0, 8, 2, 0, 'A'};
  sms::submit decoded;
  if (!sms::decode_submit(outgoing, decoded) || decoded.destination != "201" || decoded.payload.data != sms::bytes{0, 'A'}) {
    std::fputs("SMS-SUBMIT decoding failed\n", stderr);
    return 1;
  }
  auto truncated = outgoing;
  truncated.pop_back();
  if (sms::decode_submit(truncated, decoded)) {
    std::fputs("Truncated SMS-SUBMIT was accepted\n", stderr);
    return 1;
  }

  const auto delivered = sms::encode_deliver("100", decoded.payload, std::chrono::system_clock::from_time_t(0));
  const sms::bytes expected{4, 3, 0x81, 0x01, 0xF0, 0, 8, 0x07, 0x10, 0x10, 0, 0, 0, 0, 2, 0, 'A'};
  if (delivered != expected || sms::encode_rp_mt(2, "100", delivered).size() != 8 + delivered.size()) {
    std::fputs("SMS-DELIVER or RP-DATA encoding failed\n", stderr);
    return 1;
  }

  const sms::bytes concatenated{0x41, 0, 3, 0x81, 0x02, 0xF1, 0, 0, 8, 5, 0, 3, 7, 2, 1, 0};
  sms::submit segment;
  if (!sms::decode_submit(concatenated, segment) || !segment.payload.has_header || segment.payload.length != 8 ||
      segment.payload.data != sms::bytes(concatenated.begin() + 9, concatenated.end())) {
    std::fputs("GSM-7 segment and user-data header were not preserved\n", stderr);
    return 1;
  }
  const auto delivered_segment = sms::encode_deliver("100", segment.payload, std::chrono::system_clock::from_time_t(0));
  if (delivered_segment.empty() || (delivered_segment.front() & 0x40) == 0) {
    std::fputs("SMS-DELIVER lost its user-data header\n", stderr);
    return 1;
  }

  sms::bytes rp{0, 0x14, 0, 3, 0x81, 0x01, 0xF0, static_cast<uint8_t>(outgoing.size())};
  rp.insert(rp.end(), outgoing.begin(), outgoing.end());
  sms::rp_message relay;
  sms::cp_message control;
  const auto cp = sms::encode_cp(2, sms::cp_message::type::data, rp);
  if (!sms::decode_cp(cp, control) || control.transaction != 2 || !sms::decode_rp(control.body, relay) ||
      relay.reference != 0x14 || relay.tpdu != outgoing ||
      sms::decode_cp({0x29, 1, 2, 0}, control) || sms::decode_rp({0, 0x14, 0, 3, 0x81}, relay) ||
      sms::encode_rp_result(0x14, true) != sms::bytes{3, 0x14}) {
    std::fputs("SMS CP/RP codec failed\n", stderr);
    return 1;
  }
  std::puts("SMS CP/RP and TPDU cases passed.");
  return 0;
}

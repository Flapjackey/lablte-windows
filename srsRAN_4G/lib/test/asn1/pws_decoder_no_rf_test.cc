// SPDX-License-Identifier: AGPL-3.0-or-later
// Decoder-only regression: deliberately incomplete buffers, no RF or transport.
#include "srsran/asn1/rrc/bcch_msg.h"
#include "srsran/asn1/s1ap.h"
#include <cstdint>
#include <cstdio>

template <typename Message>
bool rejects_short_inputs(const char* label)
{
  const uint8_t bytes[] = {0, 0};
  for (uint32_t length = 0; length < sizeof(bytes); ++length) {
    Message message{};
    asn1::cbit_ref input(bytes, length);
    const bool rejected = message.unpack(input) != asn1::SRSASN_SUCCESS;
    // Fixed fixture metadata only, never raw or decoded message content.
    std::printf("PWS_FIXTURE_V1 %s %u %s\n", label, static_cast<unsigned>(length),
                rejected ? "rejected" : "unexpected-accept");
    if (!rejected) {
      std::fprintf(stderr, "%s accepted incomplete input of length %u\n", label, static_cast<unsigned>(length));
      return false;
    }
  }
  std::printf("%s: incomplete input rejected\n", label);
  return true;
}

int main()
{
  srslog::init();
  bool ok = true;
  ok &= rejects_short_inputs<asn1::rrc::sib_type12_r9_s>("rrc-short");
  ok &= rejects_short_inputs<asn1::s1ap::write_replace_warning_request_s>("s1ap-request-short");
  ok &= rejects_short_inputs<asn1::s1ap::write_replace_warning_resp_s>("s1ap-response-short");
  ok &= rejects_short_inputs<asn1::s1ap::kill_request_s>("s1ap-cancel-short");
  srslog::flush();
  return ok ? 0 : 1;
}

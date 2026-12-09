// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/sms_codec.h"
#include <algorithm>
#include <array>
#include <codecvt>
#include <ctime>
#include <locale>
#include <stdexcept>

namespace srsepc {
namespace sms {
namespace {

constexpr size_t max_user_octets = 140;
constexpr uint8_t sms_discriminator = 9;
constexpr uint8_t udh_indicator = 0x40;

bool read_lv(const bytes& input, size_t& pos, bytes& value)
{
  if (pos >= input.size()) {
    return false;
  }
  const size_t length = input[pos++];
  if (length > input.size() - pos) {
    return false;
  }
  value.assign(input.begin() + pos, input.begin() + pos + length);
  pos += length;
  return true;
}

void append_lv(bytes& output, const bytes& value)
{
  output.push_back(static_cast<uint8_t>(value.size()));
  output.insert(output.end(), value.begin(), value.end());
}

bytes address_digits(const std::string& number)
{
  bytes output;
  for (size_t i = 0; i < number.size(); i += 2) {
    const uint8_t lo = number[i] - '0';
    const uint8_t hi = i + 1 < number.size() ? number[i + 1] - '0' : 0xF;
    output.push_back((hi << 4U) | lo);
  }
  return output;
}

bool decode_address(const bytes& input, size_t& pos, std::string& number)
{
  if (input.size() - pos < 2) {
    return false;
  }
  const size_t length = input[pos++];
  const uint8_t type = input[pos++];
  const size_t octets = (length + 1) / 2;
  if (length == 0 || length > 20 || octets > input.size() - pos || (type & 0x80) == 0 || (type & 0x70) == 0x50) {
    return false;
  }
  number.clear();
  for (size_t i = 0; i < length; ++i) {
    const unsigned digit = (input[pos + i / 2] >> ((i % 2) * 4)) & 0xF;
    if (digit > 9) {
      return false;
    }
    number.push_back(static_cast<char>('0' + digit));
  }
  pos += octets;
  return true;
}

int data_octets(uint8_t dcs, uint8_t length)
{
  // GSM 7-bit, 8-bit and UCS-2, with optional message class.
  if ((dcs & 0xC0) == 0 && (dcs & 0x20) == 0) {
    switch ((dcs >> 2U) & 3) {
      case 0:
        return (length * 7 + 7) / 8;
      case 1:
      case 2:
        return length;
      default:
        return -1;
    }
  }
  if ((dcs & 0xF0) == 0xF0 && (dcs & 0x08) == 0) {
    return (dcs & 4) != 0 ? length : (length * 7 + 7) / 8;
  }
  return -1;
}

bool valid_payload(const user_data& value)
{
  const int octets = data_octets(value.dcs, value.length);
  return octets >= 0 && static_cast<size_t>(octets) <= max_user_octets &&
         static_cast<size_t>(octets) == value.data.size() &&
         (!value.has_header || (!value.data.empty() && value.data[0] < value.data.size()));
}

uint8_t timestamp_digit_pair(int value)
{
  return static_cast<uint8_t>(((value % 10) << 4U) | (value / 10));
}

} // namespace

std::string normalize_number(const std::string& value)
{
  const size_t start = !value.empty() && value.front() == '+' ? 1 : 0;
  if (value.size() <= start || value.size() - start > 20 ||
      value.find_first_not_of("0123456789", start) != std::string::npos) {
    return {};
  }
  return value.substr(start);
}

bool encode_text(const std::string& utf8, user_data& result)
{
  if (utf8.empty() || utf8.size() > max_user_octets * 2) {
    return false;
  }
  std::u16string text;
  try {
    std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> converter;
    text = converter.from_bytes(utf8);
    if (converter.converted() != utf8.size()) {
      return false;
    }
  } catch (const std::range_error&) {
    return false;
  }
  if (text.empty() || text.size() > max_user_octets / 2 ||
      std::any_of(text.begin(), text.end(), [](char16_t ch) { return ch == 0 || (ch >= 0xD800 && ch <= 0xDFFF); })) {
    return false;
  }
  result = {};
  result.dcs = 8;
  result.length = static_cast<uint8_t>(text.size() * 2);
  for (const char16_t ch : text) {
    result.data.push_back(static_cast<uint8_t>(ch >> 8U));
    result.data.push_back(static_cast<uint8_t>(ch));
  }
  return true;
}

bool decode_text(const user_data& value, text_part& result)
{
  if (!valid_payload(value)) return false;
  text_part part;
  const size_t header = value.has_header ? size_t(value.data[0]) + 1 : 0;
  for (size_t pos = 1; pos < header;) {
    if (header - pos < 2) return false;
    const uint8_t type = value.data[pos++];
    const size_t length = value.data[pos++];
    if (length > header - pos) return false;
    if (type == 0 && length == 3) {
      part.reference = value.data[pos];
      part.total = value.data[pos + 1];
      part.index = value.data[pos + 2];
    } else if (type == 8 && length == 4) {
      part.reference = (uint16_t(value.data[pos]) << 8) | value.data[pos + 1];
      part.total = value.data[pos + 2];
      part.index = value.data[pos + 3];
    }
    pos += length;
  }
  if (part.total == 0 || part.index == 0 || part.index > part.total) return false;

  std::u16string text;
  const auto alphabet = (value.dcs & 0xF0) == 0xF0 ? ((value.dcs & 4) ? 1 : 0) : ((value.dcs >> 2) & 3);
  if (alphabet == 2) {
    if ((value.data.size() - header) % 2 != 0) return false;
    for (size_t i = header; i < value.data.size(); i += 2) {
      const auto ch = static_cast<char16_t>((uint16_t(value.data[i]) << 8) | value.data[i + 1]);
      if (ch == 0) return false;
      text.push_back(ch);
    }
  } else if (alphabet == 0) {
    static constexpr char16_t gsm[] =
        u"@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ"
        u" !\"#¤%&'()*+,-./0123456789:;<=>?"
        u"¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
    static_assert(sizeof(gsm) / sizeof(gsm[0]) == 129, "GSM 7-bit default alphabet");
    const size_t skip = (header * 8 + 6) / 7;
    if (skip > value.length) return false;
    bool escaped = false;
    for (size_t i = skip; i < value.length; ++i) {
      const size_t bit = i * 7;
      uint16_t octets = value.data[bit / 8];
      if (bit % 8 > 1) octets |= uint16_t(value.data[bit / 8 + 1]) << 8;
      const auto code = (octets >> (bit % 8)) & 127;
      if (escaped) {
        switch (code) {
          case 10: text.push_back(u'\f'); break;
          case 20: text.push_back(u'^'); break;
          case 40: text.push_back(u'{'); break;
          case 41: text.push_back(u'}'); break;
          case 47: text.push_back(u'\\'); break;
          case 60: text.push_back(u'['); break;
          case 61: text.push_back(u'~'); break;
          case 62: text.push_back(u']'); break;
          case 64: text.push_back(u'|'); break;
          case 101: text.push_back(u'€'); break;
          default: text.push_back(u' '); break;
        }
        escaped = false;
      } else if (code == 27) {
        escaped = true;
      } else {
        text.push_back(gsm[code]);
      }
    }
  } else {
    return false;
  }
  try {
    std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t> converter;
    part.text = converter.to_bytes(text);
    if (converter.converted() != text.size() || part.text.empty()) return false;
  } catch (const std::range_error&) {
    return false;
  }
  result = std::move(part);
  return true;
}

bool decode_submit(const bytes& tpdu, submit& result)
{
  if (tpdu.size() < 7 || (tpdu[0] & 3) != 1) {
    return false;
  }
  const uint8_t first = tpdu[0];
  size_t pos = 2; // TP-MTI/flags and message reference.
  submit decoded;
  if (!decode_address(tpdu, pos, decoded.destination)) {
    return false;
  }
  constexpr std::array<size_t, 4> validity_octets{{0, 7, 1, 7}};
  const auto validity = validity_octets[(first >> 3U) & 3];
  if (tpdu.size() - pos < validity + 3) {
    return false;
  }
  decoded.payload.pid = tpdu[pos++];
  decoded.payload.dcs = tpdu[pos++];
  decoded.payload.has_header = (first & udh_indicator) != 0;
  pos += validity;
  decoded.payload.length = tpdu[pos++];
  decoded.payload.data.assign(tpdu.begin() + pos, tpdu.end());
  if (!valid_payload(decoded.payload)) {
    return false;
  }
  result = std::move(decoded);
  return true;
}

bytes encode_deliver(const std::string& origin, const user_data& payload, std::chrono::system_clock::time_point now)
{
  const auto number = normalize_number(origin);
  if (number.empty() || !valid_payload(payload)) {
    return {};
  }
  const auto seconds = std::chrono::system_clock::to_time_t(now);
  std::tm utc{};
#ifdef _WIN32
  if (gmtime_s(&utc, &seconds) != 0) {
    return {};
  }
#else
  if (gmtime_r(&seconds, &utc) == nullptr) {
    return {};
  }
#endif
  bytes result{static_cast<uint8_t>(0x04 | (payload.has_header ? udh_indicator : 0)),
               static_cast<uint8_t>(number.size()),
               static_cast<uint8_t>(origin.front() == '+' ? 0x91 : 0x81)};
  const auto address = address_digits(number);
  result.insert(result.end(), address.begin(), address.end());
  result.push_back(payload.pid);
  result.push_back(payload.dcs);
  result.push_back(timestamp_digit_pair(utc.tm_year % 100));
  result.push_back(timestamp_digit_pair(utc.tm_mon + 1));
  result.push_back(timestamp_digit_pair(utc.tm_mday));
  result.push_back(timestamp_digit_pair(utc.tm_hour));
  result.push_back(timestamp_digit_pair(utc.tm_min));
  result.push_back(timestamp_digit_pair(utc.tm_sec));
  result.push_back(0); // UTC offset.
  result.push_back(payload.length);
  result.insert(result.end(), payload.data.begin(), payload.data.end());
  return result;
}

bool decode_cp(const bytes& raw, cp_message& message)
{
  if (raw.size() < 2 || (raw[0] & 0x0F) != sms_discriminator || (raw[0] & 0x70) == 0x70) {
    return false;
  }
  cp_message decoded;
  decoded.transaction = raw[0] >> 4U;
  decoded.kind = static_cast<cp_message::type>(raw[1]);
  size_t pos = 2;
  switch (decoded.kind) {
    case cp_message::type::data:
      if (!read_lv(raw, pos, decoded.body) || pos != raw.size()) {
        return false;
      }
      break;
    case cp_message::type::ack:
      if (raw.size() != 2) {
        return false;
      }
      break;
    case cp_message::type::error:
      if (raw.size() != 3) {
        return false;
      }
      decoded.body = {raw[2]};
      break;
    default:
      return false;
  }
  message = std::move(decoded);
  return true;
}

bytes encode_cp(uint8_t transaction, cp_message::type kind, const bytes& body)
{
  if (transaction > 15 || (transaction & 7) == 7) {
    return {};
  }
  bytes result{static_cast<uint8_t>((transaction << 4U) | sms_discriminator), static_cast<uint8_t>(kind)};
  switch (kind) {
    case cp_message::type::data:
      if (body.empty() || body.size() > 252) {
        return {};
      }
      append_lv(result, body);
      break;
    case cp_message::type::ack:
      if (!body.empty()) {
        return {};
      }
      break;
    case cp_message::type::error:
      if (body.size() != 1) {
        return {};
      }
      result.push_back(body.front());
      break;
  }
  return result;
}

bool decode_rp(const bytes& raw, rp_message& message)
{
  if (raw.size() < 2) {
    return false;
  }
  rp_message decoded;
  decoded.kind = static_cast<rp_message::type>(raw[0] & 7);
  decoded.reference = raw[1];
  if (decoded.kind == rp_message::type::data_mo) {
    bytes origin, destination;
    size_t pos = 2;
    if (!read_lv(raw, pos, origin) || !origin.empty() || !read_lv(raw, pos, destination) || destination.empty() ||
        !read_lv(raw, pos, decoded.tpdu) || decoded.tpdu.empty() || pos != raw.size()) {
      return false;
    }
  } else if (decoded.kind == rp_message::type::error_mo) {
    if (raw.size() < 4 || raw[2] == 0 || raw[2] > raw.size() - 3) {
      return false;
    }
  } else if (decoded.kind != rp_message::type::ack_mo) {
    return false;
  }
  message = std::move(decoded);
  return true;
}

bytes encode_rp_mt(uint8_t reference, const std::string& service_centre, const bytes& tpdu)
{
  const auto number = normalize_number(service_centre);
  if (number.empty() || tpdu.empty() || tpdu.size() > 232) {
    return {};
  }
  bytes address{static_cast<uint8_t>(service_centre.front() == '+' ? 0x91 : 0x81)};
  const auto digits = address_digits(number);
  address.insert(address.end(), digits.begin(), digits.end());
  bytes result{static_cast<uint8_t>(rp_message::type::data_mt), reference};
  append_lv(result, address);
  result.push_back(0); // RP destination address is absent in the network-to-UE direction.
  append_lv(result, tpdu);
  return result;
}

bytes encode_rp_result(uint8_t reference, bool accepted, uint8_t cause)
{
  if (accepted) {
    return {static_cast<uint8_t>(rp_message::type::ack_mt), reference};
  }
  return {static_cast<uint8_t>(rp_message::type::error_mt), reference, 1, cause};
}

} // namespace sms
} // namespace srsepc

// SPDX-License-Identifier: AGPL-3.0-or-later
#include "message.hpp"

#include <Windows.h>
#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <nlohmann/json.hpp>

namespace cbc {
namespace {
using nlohmann::json;

unsigned number(const json& value, std::string_view field, unsigned limit)
{
    if (!value.is_number_integer() || value > limit || value < 0)
        throw std::invalid_argument(std::string(field) + " is out of range");
    return value.get<unsigned>();
}

unsigned number(const json& object, std::string_view key, unsigned limit, unsigned fallback)
{
    return object.contains(key) ? number(object.at(key), key, limit) : fallback;
}

unsigned choice(std::string_view value, std::initializer_list<std::string_view> choices)
{
    const auto found = std::find(choices.begin(), choices.end(), value);
    if (found == choices.end())
        throw std::invalid_argument("Unsupported value " + std::string(value));
    return static_cast<unsigned>(found - choices.begin());
}

Bytes decode_hex(std::string_view data, std::size_t limit)
{
    Bytes result;
    int high = -1;
    for (const char ch : data) {
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
            continue;
        unsigned value{};
        if (std::from_chars(&ch, &ch + 1, value, 16).ec != std::errc{})
            throw std::invalid_argument("Expected hexadecimal octets");
        if (high < 0) {
            high = static_cast<int>(value);
        } else {
            if (result.size() >= limit)
                throw std::invalid_argument("Encoded payload is too long");
            result.push_back(static_cast<std::uint8_t>(high * 16 + value));
            high = -1;
        }
    }
    if (high >= 0)
        throw std::invalid_argument("Incomplete hexadecimal octet");
    return result;
}

std::wstring utf16(const std::string& data)
{
    if (data.empty() || data.size() > 9000)
        throw std::invalid_argument("Text must contain 1 to 9000 UTF-8 bytes");
    const auto size = static_cast<int>(data.size());
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data.data(), size, nullptr, 0);
    if (!count)
        throw std::invalid_argument("Invalid UTF-8 text");
    std::wstring result(static_cast<std::size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data.data(), size, result.data(), count);
    return result;
}

Page raw_page(std::span<const std::uint8_t> bytes)
{
    Page result;
    std::copy(bytes.begin(), bytes.end(), result.data.begin());
    result.used = static_cast<std::uint8_t>(bytes.size());
    return result;
}

void append_pages(Broadcast& payload, std::span<const std::uint8_t> data)
{
    if (data.empty() || data.size() > 15 * Page{}.data.size())
        throw std::invalid_argument("Payload must fit within 15 Cell Broadcast pages");
    while (!data.empty()) {
        const auto size = (std::min)(data.size(), Page{}.data.size());
        payload.pages.push_back(raw_page(data.first(size)));
        data = data.subspan(size);
    }
}

void append_gsm_pages(Broadcast& payload, std::wstring_view text)
{
    constexpr std::wstring_view alphabet =
        L"@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x001b"
        L"ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
        L"¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
    constexpr std::wstring_view extended = L"\f^{}\\[~]|€";
    constexpr std::array<std::uint8_t, 10> extended_codes{10, 20, 40, 41, 47, 60, 61, 62, 64, 101};
    constexpr std::size_t septets_per_page = 93;
    Bytes septets;
    auto flush = [&] {
        if (payload.pages.size() == 15)
            throw std::invalid_argument("Text exceeds 15 GSM pages");
        Page page;
        page.used = static_cast<std::uint8_t>((septets.size() * 7 + 7) / 8);
        septets.resize(septets_per_page, 0x0d);
        for (std::size_t index = 0; index < septets.size(); ++index) {
            const auto offset = index * 7;
            const auto shifted = static_cast<unsigned>(septets[index]) << (offset % 8);
            page.data[offset / 8] |= static_cast<std::uint8_t>(shifted);
            if ((offset % 8) > 1)
                page.data[offset / 8 + 1] |= static_cast<std::uint8_t>(shifted >> 8);
        }
        payload.pages.push_back(page);
        septets.clear();
    };

    for (const wchar_t ch : text) {
        const auto entry = alphabet.find(ch);
        const auto extension = extended.find(ch);
        if (entry == std::wstring_view::npos && extension == std::wstring_view::npos)
            throw std::invalid_argument("Text contains a character outside GSM 7-bit. Use UCS-2.");
        if (septets.size() + (entry == std::wstring_view::npos ? 2 : 1) > septets_per_page)
            flush();
        if (entry == std::wstring_view::npos) {
            septets.push_back(0x1b);
            septets.push_back(extended_codes[extension]);
        } else {
            if (entry == 0x1b)
                throw std::invalid_argument("Bare GSM escape character");
            septets.push_back(static_cast<std::uint8_t>(entry));
        }
    }
    if (!septets.empty())
        flush();
}

Broadcast decoded_payload(const json& input)
{
    Broadcast result;
    const auto charset = input.at("character_set").get<std::string>();
    const auto data = input.at("data_utf8").get<std::string>();
    const auto language = input.value("language", std::string{});
    if (!language.empty() &&
        (language.size() != 2 || language.find_first_not_of("abcdefghijklmnopqrstuvwxyz") != std::string::npos))
        throw std::invalid_argument("Expected a two-letter language code");
    const auto cls = number(input, "dcs_class", 3, 0);
    if (charset == "8bit") {
        result.dcs = static_cast<std::uint8_t>(0xf4 | cls);
        append_pages(result, decode_hex(data, 15 * Page{}.data.size()));
    } else if (charset == "gsm") {
        constexpr std::array<std::string_view, 20> languages{
            "de", "en", "it", "fr", "es", "nl", "sv", "da", "pt", "fi",
            "no", "el", "tr", "hu", "pl", "cs", "he", "ar", "ru", "is"};
        const auto found = std::find(languages.begin(), languages.end(), language);
        const auto index = static_cast<unsigned>(found - languages.begin());
        result.dcs = static_cast<std::uint8_t>(input.contains("dcs_class") && language.empty() ? (0xf0 | cls) : 0x0f);
        auto text = utf16(data);
        if (found != languages.end()) {
            result.dcs = static_cast<std::uint8_t>(index < 15 ? index : 0x20 + index - 15);
        } else if (!language.empty()) {
            result.dcs = 0x10;
            text = std::wstring(language.begin(), language.end()) + L"\r" + text;
        }
        append_gsm_pages(result, text);
    } else if (charset == "ucs2") {
        result.dcs = static_cast<std::uint8_t>(input.contains("dcs_class") ? (0x58 | cls) : 0x48);
        const auto text = utf16(data);
        Bytes bytes;
        if (!language.empty()) {
            result.dcs = 0x11;
            const auto packed = static_cast<unsigned>(language[0]) | (static_cast<unsigned>(language[1]) << 7);
            bytes = {static_cast<std::uint8_t>(packed), static_cast<std::uint8_t>(packed >> 8)};
        }
        for (const auto ch : text) {
            if (ch >= 0xd800 && ch <= 0xdfff)
                throw std::invalid_argument("Character cannot be encoded in UCS-2");
            bytes.push_back(static_cast<std::uint8_t>(ch >> 8));
            bytes.push_back(static_cast<std::uint8_t>(ch));
        }
        append_pages(result, bytes);
        for (auto& page : result.pages)
            for (std::size_t offset = page.used; offset < page.data.size(); offset += 2)
                page.data[offset + 1] = 0x0d;
    } else {
        throw std::invalid_argument("Unsupported character_set");
    }
    return result;
}

Broadcast encoded_payload(const json& input)
{
    Broadcast result;
    result.dcs = static_cast<std::uint8_t>(number(input.at("dcs"), "dcs", 255));
    const auto& pages = input.at("pages");
    if (!pages.is_array() || pages.empty() || pages.size() > 15)
        throw std::invalid_argument("pages must contain 1 to 15 entries");
    for (const auto& page : pages)
        result.pages.push_back(raw_page(decode_hex(page.get<std::string>(), Page{}.data.size())));
    return result;
}

Etws etws_payload(const json& input)
{
    Etws result;
    const auto& type = input.at("warning_type");
    unsigned value{};
    if (type.contains("warning_type_encoded")) {
        value = number(type.at("warning_type_encoded"), "warning_type_encoded", 127);
    } else {
        const auto label = type.at("warning_type_decoded").get<std::string>();
        value = choice(label == "earthquake_and_tsuname" ? "earthquake_and_tsunami" : label,
                       {"earthquake", "tsunami", "earthquake_and_tsunami", "test", "other", "rfu"});
    }
    result.warning_type = static_cast<std::uint16_t>((value << 9) |
        (input.value("emergency_user_alert", false) ? 0x0100 : 0) |
        (input.value("popup_on_display", false) ? 0x0080 : 0));
    const auto security = decode_hex(input.value("warning_sec_info", std::string{}), result.security.size());
    std::copy(security.begin(), security.end(), result.security.begin());
    return result;
}

std::uint16_t serial_number(const json& serial)
{
    if (serial.contains("serial_nr_encoded"))
        return static_cast<std::uint16_t>(number(serial.at("serial_nr_encoded"), "serial_nr_encoded", 65535));
    const auto& fields = serial.at("serial_nr_decoded");
    const auto geo = choice(fields.at("geo_scope").get<std::string>(),
                            {"cell_wide_immediate", "plmn_wide", "lac_sac_tac_wide", "cell_wide"});
    const auto code = number(fields.at("msg_code"), "msg_code", 1023);
    const auto update = number(fields.at("update_nr"), "update_nr", 15);
    return static_cast<std::uint16_t>((geo << 14) | (code << 4) | update);
}
}

Message parse_message(const nlohmann::json& input)
{
    Message result;
    if (!input.at("scope").at("scope_plmn").is_object())
        throw std::invalid_argument("scope_plmn must be an object");
    result.source = input.at("cbe_name").get<std::string>();
    result.repetition = static_cast<std::uint16_t>(number(input.at("repetition_period"), "repetition_period", 4095));
    result.count = static_cast<std::uint16_t>(number(input, "num_of_bcast", 65535, 0));
    result.warning_seconds = static_cast<std::uint16_t>(number(input, "warning_period_sec", 3600, 0));
    result.category = static_cast<std::uint8_t>(choice(input.value("category", "normal"),
                                                       {"high_priority", "background", "normal"}));
    result.extended = choice(input.value("channel_indicator", "basic"), {"basic", "extended"}) != 0;
    const auto& message = input.at("smscb_message");
    result.id = static_cast<std::uint16_t>(number(message.at("message_id"), "message_id", 65535));
    result.serial = serial_number(message.at("serial_nr"));
    const auto& payload = message.at("payload");
    if (payload.contains("payload_encoded"))
        result.payload = encoded_payload(payload.at("payload_encoded"));
    else if (payload.contains("payload_decoded"))
        result.payload = decoded_payload(payload.at("payload_decoded"));
    else
        result.payload = etws_payload(payload.at("payload_etws"));
    return result;
}

std::optional<std::uint16_t> parse_id(std::string_view input)
{
    std::uint16_t number{};
    const auto end = input.data() + input.size();
    const auto result = std::from_chars(input.data(), end, number);
    if (result.ec == std::errc{} && result.ptr == end)
        return number;
    return {};
}

std::string hex(std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (auto value : bytes) {
        result.push_back(digits[value >> 4]);
        result.push_back(digits[value & 15]);
    }
    return result;
}
}

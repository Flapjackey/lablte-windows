// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#include <nlohmann/json_fwd.hpp>

namespace cbc {
using Bytes = std::vector<std::uint8_t>;

struct Page {
    std::array<std::uint8_t, 82> data{};
    std::uint8_t used{};
};

struct Broadcast {
    std::uint8_t dcs{};
    std::vector<Page> pages;
};

struct Etws {
    std::uint16_t warning_type{};
    std::array<std::uint8_t, 50> security{};
};

struct Message {
    std::string source;
    std::uint16_t id{};
    std::uint16_t serial{};
    std::uint16_t repetition{};
    std::uint16_t count{};
    std::uint16_t warning_seconds{};
    std::uint8_t category{2};
    bool extended{};
    std::variant<Broadcast, Etws> payload;
};

Message parse_message(const nlohmann::json& input);
std::optional<std::uint16_t> parse_id(std::string_view input);
std::string hex(std::span<const std::uint8_t> bytes);
}

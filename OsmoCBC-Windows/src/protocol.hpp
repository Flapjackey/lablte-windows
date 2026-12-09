// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "message.hpp"

namespace cbc {
enum class Protocol { cbsp, sbcap };
enum class Operation { write, stop, status };
enum class EventType { unknown, reply, reset_ack, keepalive, keepalive_ack, restart, failure, indication };

struct Event {
    EventType type{EventType::unknown};
    Operation operation{Operation::write};
    std::uint16_t message_id{};
    std::uint16_t serial{};
    bool accepted{};
    bool partial{};
    std::string details;
};

constexpr std::size_t max_pdu_size = 65539;
Bytes cbsp_reset();
Bytes cbsp_keepalive();
Bytes cbsp_keepalive_ack();
std::size_t cbsp_frame_size(std::span<const std::uint8_t> header);
Bytes encode(Protocol protocol, Operation operation, const Message& message);
Event decode(Protocol protocol, std::span<const std::uint8_t> pdu);
}

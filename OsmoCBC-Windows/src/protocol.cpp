// SPDX-License-Identifier: AGPL-3.0-or-later
// Implements the CBC procedures described in 3GPP TS 48.049 and 29.168.
#include "protocol.hpp"

#include <algorithm>
#include <stdexcept>

namespace cbc {
namespace {
using View = std::span<const std::uint8_t>;

class Reader {
public:
    explicit Reader(View input) : input_(input) {}
    std::uint8_t u8() { return take(1).front(); }
    std::uint16_t u16()
    {
        const auto data = take(2);
        return static_cast<std::uint16_t>((data[0] << 8) | data[1]);
    }
    View take(std::size_t count)
    {
        if (count > input_.size())
            throw std::invalid_argument("Truncated protocol data");
        const auto result = input_.first(count);
        input_ = input_.subspan(count);
        return result;
    }
    View open_type()
    {
        const auto first = u8();
        if (first < 128)
            return take(first);
        if (first < 192)
            return take(((first & 0x3f) << 8) | u8());
        throw std::invalid_argument("Fragmented APER open type unsupported");
    }
    bool empty() const { return input_.empty(); }
private:
    View input_;
};

void put16(Bytes& data, std::uint16_t value)
{
    data.push_back(static_cast<std::uint8_t>(value >> 8));
    data.push_back(static_cast<std::uint8_t>(value));
}

Bytes word(std::uint16_t value)
{
    Bytes bytes;
    put16(bytes, value);
    return bytes;
}

void tv16(Bytes& data, std::uint8_t tag, std::uint16_t value)
{
    data.push_back(tag);
    put16(data, value);
}

Bytes cbsp_pdu(std::uint8_t type, const Bytes& body)
{
    const auto size = body.size();
    Bytes data{type, static_cast<std::uint8_t>(size >> 16),
                     static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size)};
    data.insert(data.end(), body.begin(), body.end());
    return data;
}

constexpr std::array<std::uint8_t, 4> all_cells{0x04, 0x00, 0x01, 0x06};

std::uint8_t period_code(unsigned seconds)
{
    if (seconds <= 10) return static_cast<std::uint8_t>(seconds);
    if (seconds <= 30) return static_cast<std::uint8_t>(10 + (seconds - 10) / 2);
    if (seconds <= 120) return static_cast<std::uint8_t>(20 + (seconds - 30) / 5);
    if (seconds <= 600) return static_cast<std::uint8_t>(38 + (seconds - 120) / 10);
    return static_cast<std::uint8_t>(86 + (seconds - 600) / 30);
}

Bytes encode_cbsp(Operation operation, const Message& message)
{
    Bytes body;
    tv16(body, 0x0e, message.id);
    tv16(body, operation == Operation::write ? 0x03 : 0x02, message.serial);
    body.insert(body.end(), all_cells.begin(), all_cells.end());
    const auto* broadcast = std::get_if<Broadcast>(&message.payload);
    const auto channel = static_cast<std::uint8_t>(message.extended);
    if (operation != Operation::write) {
        if (broadcast || operation == Operation::status)
            body.insert(body.end(), {0x12, channel});
        return cbsp_pdu(operation == Operation::stop ? 0x04 : 0x0a, body);
    }
    if (broadcast) {
        body.insert(body.end(), {0x12, channel, 0x05, message.category});
        tv16(body, 0x06, message.repetition);
        tv16(body, 0x07, message.count);
        body.insert(body.end(), {0x13, static_cast<std::uint8_t>(broadcast->pages.size()), 0x0c, broadcast->dcs});
        for (const auto& page : broadcast->pages) {
            body.insert(body.end(), {0x01, page.used});
            body.insert(body.end(), page.data.begin(), page.data.end());
        }
    } else {
        const auto& warning = std::get<Etws>(message.payload);
        body.insert(body.end(), {0x0f, 1});
        tv16(body, 0x10, warning.warning_type);
        body.push_back(0x11);
        body.insert(body.end(), warning.security.begin(), warning.security.end());
        body.insert(body.end(), {0x17, period_code(message.warning_seconds)});
    }
    return cbsp_pdu(0x01, body);
}

Event decode_cbsp(View pdu)
{
    if (pdu.size() < 4 || pdu.size() != cbsp_frame_size(pdu.first(4)))
        throw std::invalid_argument("Invalid CBSP frame length");
    Reader in(pdu.subspan(4));
    std::array<View, 25> ies{};
    while (!in.empty()) {
        const auto tag = in.u8();
        if (tag == 0 || tag >= ies.size() || (!ies[tag].empty() && tag != 0x01))
            throw std::invalid_argument("Invalid CBSP information element");
        std::size_t size = 1;
        switch (tag) {
        case 0x04: case 0x08: case 0x09: case 0x0a:
            size = in.u16();
            break;
        case 0x02: case 0x03: case 0x06: case 0x07: case 0x0e: case 0x10:
            size = 2;
            break;
        case 0x01:
            size = 83;
            break;
        case 0x11:
            size = 50;
            break;
        default:
            break;
        }
        ies[tag] = in.take(size);
    }
    Event event;
    switch (pdu[0]) {
    case 0x02: case 0x03:
        event.operation = Operation::write;
        break;
    case 0x05: case 0x06:
        event.operation = Operation::stop;
        break;
    case 0x0b: case 0x0c:
        event.operation = Operation::status;
        break;
    case 0x11: case 0x12:
        event.type = EventType::reset_ack;
        event.accepted = pdu[0] == 0x11 && !ies[0x04].empty();
        return event;
    case 0x13:
        event.type = EventType::restart;
        event.details = hex(pdu.subspan(4));
        return event;
    case 0x14: case 0x15:
        event.type = EventType::failure;
        event.details = hex(pdu.subspan(4));
        return event;
    case 0x16:
        event.type = EventType::keepalive;
        return event;
    case 0x17:
        event.type = EventType::keepalive_ack;
        return event;
    default:
        return event;
    }
    event.type = EventType::reply;
    event.message_id = Reader(ies[0x0e]).u16();
    event.serial = Reader(ies[event.operation == Operation::write ? 0x03 : 0x02]).u16();
    event.accepted = pdu[0] == 0x02 || pdu[0] == 0x05 || pdu[0] == 0x0b;
    event.partial = pdu[0] == 0x03 && (!ies[0x04].empty() || !ies[0x08].empty());
    if (pdu[0] == 0x06 && !ies[0x09].empty()) {
        Reader failures(ies[0x09]);
        bool already_stopped = true;
        while (!failures.empty()) {
            std::size_t cell_size{};
            switch (failures.u8()) {
            case 0: cell_size = 7; break; // CGI
            case 1: cell_size = 4; break; // LAC + CI
            case 2: case 5: cell_size = 2; break; // CI or LAC
            case 4: cell_size = 5; break; // LAI
            case 6: break; // Whole BSC
            default: throw std::invalid_argument("Unsupported CBSP cell identifier");
            }
            failures.take(cell_size);
            already_stopped &= failures.u8() == 0x02;
        }
        event.accepted = already_stopped;
    }
    if (!ies[0x09].empty())
        event.details = "failure-list " + hex(ies[0x09]);
    if (!ies[0x08].empty())
        event.details += " completed-list " + hex(ies[0x08]);
    if (!ies[0x04].empty())
        event.details += " cell-list " + hex(ies[0x04]);
    return event;
}

void open_type(Bytes& target, View value)
{
    if (value.size() < 128)
        target.push_back(static_cast<std::uint8_t>(value.size()));
    else
        put16(target, static_cast<std::uint16_t>(0x8000 | value.size()));
    target.insert(target.end(), value.begin(), value.end());
}

struct InformationElement {
    std::uint16_t id;
    Bytes data;
    bool ignore{};
};

Bytes encode_sbcap(Operation operation, const Message& message)
{
    if (operation == Operation::status)
        throw std::invalid_argument("SBc-AP has no status query procedure");
    std::vector<InformationElement> ies{{5, word(message.id)}, {11, word(message.serial)}};
    if (operation == Operation::write) {
        ies.push_back({10, word(message.repetition)});
        ies.push_back({7, word(message.count)});
        if (const auto* warning = std::get_if<Etws>(&message.payload)) {
            ies.push_back({18, word(warning->warning_type), true});
            ies.push_back({17, Bytes(warning->security.begin(), warning->security.end()), true});
        } else {
            const auto& broadcast = std::get<Broadcast>(message.payload);
            const auto size = 1 + broadcast.pages.size() * 83;
            auto content = word(static_cast<std::uint16_t>(size - 1));
            content.push_back(static_cast<std::uint8_t>(broadcast.pages.size()));
            for (const auto& page : broadcast.pages) {
                content.insert(content.end(), page.data.begin(), page.data.end());
                content.push_back(page.used);
            }
            ies.push_back({3, {broadcast.dcs}, true});
            ies.push_back({16, std::move(content), true});
            ies.push_back({20, {0}});
        }
        ies.push_back({24, {0}, true});
    }
    // APER sequence flags, aligned 16-bit list count, then the open IE values.
    Bytes body{0};
    put16(body, static_cast<std::uint16_t>(ies.size()));
    for (const auto& ie : ies) {
        put16(body, ie.id);
        body.push_back(ie.ignore ? 0x40 : 0x00);
        open_type(body, ie.data);
    }
    Bytes result{0, static_cast<std::uint8_t>(operation == Operation::write ? 0 : 1), 0};
    open_type(result, body);
    return result;
}

Event decode_sbcap(View pdu)
{
    Reader in(pdu);
    const auto choice = in.u8();
    const auto procedure = in.u8();
    const auto criticality = in.u8();
    Reader body(in.open_type());
    if (!in.empty() || (choice != 0 && choice != 0x20 && choice != 0x40) ||
        (criticality != 0 && criticality != 0x40 && criticality != 0x80))
        throw std::invalid_argument("Invalid SBc-AP PDU header");
    Event event;
    if (choice == 0 && procedure >= 2 && procedure <= 6) {
        event.type = procedure == 5 ? EventType::restart :
                     (procedure == 2 || procedure == 6 ? EventType::failure : EventType::indication);
        event.details = "procedure " + std::to_string(procedure);
        if (event.type != EventType::indication)
            return event;
    } else if (choice != 0x20 || procedure > 1) {
        return event;
    } else {
        event.type = EventType::reply;
    }
    const auto flags = body.u8();
    if ((flags & 0x3f) != 0)
        throw std::invalid_argument("Invalid SBc-AP sequence flags");
    const auto count = body.u16();
    std::optional<std::uint16_t> id;
    std::optional<std::uint16_t> serial;
    std::optional<std::uint8_t> cause;
    for (std::uint16_t i = 0; i < count; ++i) {
        const auto tag = body.u16();
        const auto ie_criticality = body.u8();
        if (ie_criticality != 0 && ie_criticality != 0x40 && ie_criticality != 0x80)
            throw std::invalid_argument("Invalid SBc-AP IE criticality");
        const auto value = body.open_type();
        if (tag == 5 && value.size() == 2 && !id)
            id = Reader(value).u16();
        else if (tag == 11 && value.size() == 2 && !serial)
            serial = Reader(value).u16();
        else if (tag == 1 && value.size() == 1 && !cause)
            cause = value.front();
        else if (tag == 1 || tag == 5 || tag == 11)
            throw std::invalid_argument("Malformed or duplicate SBc-AP message reference");
        else
            event.details += " IE " + std::to_string(tag) + "=" + hex(value);
    }
    if ((flags == 0 && !body.empty()) || !id || !serial || (event.type == EventType::reply && !cause))
        throw std::invalid_argument("Invalid SBc-AP message reference");
    event.operation = procedure == 0 || procedure == 3 ? Operation::write : Operation::stop;
    event.message_id = *id;
    event.serial = *serial;
    event.accepted = cause == 0 || (event.operation == Operation::stop && cause == 3);
    if (cause)
        event.details += " cause " + std::to_string(*cause);
    return event;
}
}

Bytes cbsp_reset()
{
    return cbsp_pdu(0x10, Bytes(all_cells.begin(), all_cells.end()));
}

Bytes cbsp_keepalive()
{
    return cbsp_pdu(0x16, {0x18, period_code(30)});
}

Bytes cbsp_keepalive_ack()
{
    return cbsp_pdu(0x17, {});
}

std::size_t cbsp_frame_size(std::span<const std::uint8_t> header)
{
    if (header.size() < 4)
        throw std::invalid_argument("Truncated CBSP header");
    const auto length = 4u + (static_cast<unsigned>(header[1]) << 16) +
                             (static_cast<unsigned>(header[2]) << 8) + header[3];
    if (length > max_pdu_size)
        throw std::invalid_argument("CBSP frame exceeds the configured PDU limit");
    return length;
}

Bytes encode(Protocol protocol, Operation operation, const Message& message)
{
    return protocol == Protocol::cbsp ? encode_cbsp(operation, message) : encode_sbcap(operation, message);
}

Event decode(Protocol protocol, std::span<const std::uint8_t> pdu)
{
    return protocol == Protocol::cbsp ? decode_cbsp(pdu) : decode_sbcap(pdu);
}
}

// SPDX-License-Identifier: AGPL-3.0-or-later
#include "message.hpp"
#include "protocol.hpp"
#include "transport.hpp"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <nlohmann/json.hpp>

namespace {
using namespace std::chrono_literals;
using nlohmann::json;

void check(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}

void protocol_tests()
{
    auto input = json::parse(R"({
        "cbe_name":"local fixture","repetition_period":30,"num_of_bcast":1,"scope":{"scope_plmn":{}},
        "smscb_message":{
            "message_id":43,"serial_nr":{"serial_nr_encoded":16752},
            "payload":{"payload_encoded":{"dcs":1,"pages":["41"]}}
        }
    })");
    const auto message = cbc::parse_message(input);
    check(cbc::hex(cbc::cbsp_reset()) == "1000000404000106", "CBSP reset vector");
    check(cbc::hex(cbc::cbsp_keepalive()) == "160000021814", "CBSP keepalive vector");
    const auto write = cbc::encode(cbc::Protocol::cbsp, cbc::Operation::write, message);
    check(cbc::hex(write).starts_with("0100006c0e002b034170040001061200050206001e07000113010c01010141"),
          "CBSP write and page length");
    const auto stop = cbc::encode(cbc::Protocol::cbsp, cbc::Operation::stop, message);
    check(cbc::hex(stop) == "0400000c0e002b024170040001061200", "CBSP KILL vector");
    const cbc::Bytes reply{0x02, 0, 0, 6, 0x0e, 0, 0x2b, 0x03, 0x41, 0x70};
    const auto cbsp = cbc::decode(cbc::Protocol::cbsp, reply);
    check(cbsp.accepted && cbsp.message_id == 43 && cbsp.serial == 16752, "CBSP reply correlation");

    // Fixture from OsmoCBC 0.5.3 tests/sbcap/sbcap_test.ok.
    const cbc::Bytes success{0x20, 0, 0, 0x14, 0, 0, 3, 0, 5, 0, 2, 0, 0x2b,
                             0, 0x0b, 0, 2, 0x41, 0x70, 0, 1, 0, 1, 0};
    const auto sbcap = cbc::decode(cbc::Protocol::sbcap, success);
    check(sbcap.accepted && sbcap.message_id == 43 && sbcap.serial == 16752, "SBc-AP reply correlation");
    check(cbc::hex(cbc::encode(cbc::Protocol::sbcap, cbc::Operation::stop, message)) ==
        "0001000f00000200050002002b000b00024170", "SBc-AP STOP WARNING vector");
    auto prefix = cbc::hex(cbc::encode(cbc::Protocol::sbcap, cbc::Operation::write, message));
    check(prefix.starts_with("000000808400000800050002002b000b00024170000a0002001e00070002000100034001010010405600530141"),
          "SBc-AP APER constrained fields and page lengths");

    auto& payload = input["smscb_message"]["payload"];
    payload = {{"payload_decoded", {{"character_set", "ucs2"}, {"data_utf8", "Привет"}}}};
    const auto unicode = std::get<cbc::Broadcast>(cbc::parse_message(input).payload);
    check(unicode.dcs == 0x48 && unicode.pages.front().used == 12, "UCS-2 Russian text size");
    check(cbc::hex(unicode.pages.front().data).starts_with("041f04400438043204350442000d"), "UCS-2 byte order");
    payload = {{"payload_decoded", {{"character_set", "gsm"}, {"data_utf8", std::string(92, 'A') + "€"}}}};
    const auto gsm = std::get<cbc::Broadcast>(cbc::parse_message(input).payload);
    check(gsm.pages.size() == 2 && gsm.pages[1].used == 2, "GSM extension must stay on the same page");

    payload = {{"payload_etws", {{"warning_type", {{"warning_type_decoded", "test"}}}}}};
    input["warning_period_sec"] = 3600;
    const auto etws = cbc::parse_message(input);
    check(cbc::hex(cbc::encode(cbc::Protocol::cbsp, cbc::Operation::write, etws)).ends_with("17ba"),
          "ETWS 3600-second period");

    bool rejected{};
    try {
        cbc::decode(cbc::Protocol::sbcap, std::span(success).first(success.size() - 1));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "Truncated SBc-AP response must be rejected");
    check(!cbc::parse_id("43junk") && !cbc::parse_id("65536"), "Strict message identifiers");
}

void sctp_peer(std::uint16_t port, std::uint16_t remote_udp, std::uint16_t local_udp)
{
    cbc::SctpRuntime runtime(local_udp, true);
    cbc::PeerConfig peer{"fixture", cbc::Protocol::sbcap, cbc::Mode::client, {{"127.0.0.1"}, port}, remote_udp};
    auto socket = cbc::Socket::connect(peer, {});
    for (const auto procedure : std::array<std::uint8_t, 2>{0, 1}) {
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        cbc::Bytes data;
        while (data.empty() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(10ms);
            data = socket.receive();
        }
        check(data.size() >= 19 && data[0] == 0 && data[1] == procedure, "Unexpected SBc-AP request");
        const cbc::Bytes success{0x20, procedure, 0, 0x14, 0, 0, 3, 0, 5, 0, 2, 0, 0x2b,
                                 0, 0x0b, 0, 2, 0x41, 0x70, 0, 1, 0, 1, 0};
        socket.send(success, {});
    }
    std::this_thread::sleep_for(250ms);
}
}

int main(int argc, char** argv)
{
    try {
        cbc::Winsock winsock;
        if (argc == 5 && std::string_view(argv[1]) == "sctp-peer")
            sctp_peer(cbc::parse_id(argv[2]).value(), cbc::parse_id(argv[3]).value(), cbc::parse_id(argv[4]).value());
        else
            protocol_tests();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

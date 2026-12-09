// SPDX-License-Identifier: AGPL-3.0-or-later

#include "ims_esp_fixture.h"
#include "ipv4_udp_fixture.h"
#include "s1_setup_fixture.h"
#include "srsran/adt/scope_exit.h"
#include "srsran/common/windows_sctp_udp.h"
#include "srsran/asn1/liblte_mme.h"
#include "srsran/asn1/s1ap.h"
#include "srsran/common/security.h"
#include "srsepc/hdr/mme/sms_codec.h"
#include "srsran/interfaces/epc_interfaces.h"
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

namespace {

using asn1::s1ap::s1ap_pdu_c;
using namespace std::chrono;

constexpr uint32_t lab_plmn  = 0x09f107;
constexpr uint16_t lab_tac   = 7;
constexpr uint32_t lab_enb_ip = 0x7f000003;
std::string fixture_subnet = "198.18.143.";

in_addr fixture_ipv4(unsigned suffix)
{
  in_addr address{};
  inet_pton(AF_INET, (fixture_subnet + std::to_string(suffix)).c_str(), &address);
  return address;
}
constexpr uint32_t lab_enb_teid = 0x7890;
constexpr uint32_t lab_ims_enb_teid = 0x78a4;

enum class ims_mode { none, pdn, udp_register, ipsec_register, ring_cancel, ring_answer };

struct fixture_ue {
  const char* imsi;
  uint32_t enb_id;
  uint8_t ip_suffix;
  bool voice_centric = false;
  uint32_t mme_id = 0;
  uint8_t integrity_key[32]{};
  uint32_t uplink_count = 2;
  uint32_t sgw_address = 0;
  uint32_t uplink_teid = 0;
  LIBLTE_MME_EPS_MOBILE_ID_STRUCT guti{};
  bool expect_ims_vops = false;
};

bool check(bool result, const char* stage)
{
  std::printf("[%s] %s", result ? "PASS" : "FAIL", stage);
  if (!result) {
    std::printf(" (errno %d)", errno);
  }
  std::puts("");
  return result;
}

bool send_s1(struct socket* client, const void* data, size_t size, uint16_t stream)
{
  sctp_sndinfo outgoing{};
  outgoing.snd_ppid = htonl(18);
  outgoing.snd_sid = stream;
  return usrsctp_sendv(client, data, size, nullptr, 0, &outgoing, sizeof(outgoing), SCTP_SENDV_SNDINFO, 0) ==
         static_cast<int64_t>(size);
}

bool send_ue_s1(struct socket* client, const s1ap_pdu_c& pdu)
{
  std::array<uint8_t, 4096> buffer{};
  asn1::bit_ref bits(buffer.data(), buffer.size());
  return pdu.pack(bits) == asn1::SRSASN_SUCCESS && send_s1(client, buffer.data(), bits.distance_bytes(), 1);
}

bool receive_s1(srsran::windows_sctp_udp& transport, struct socket* client, s1ap_pdu_c& pdu)
{
  std::array<uint8_t, 4096> response{};
  const auto deadline = steady_clock::now() + seconds(3);
  while (steady_clock::now() < deadline) {
    if (transport.poll() != 0) {
      return false;
    }
    sctp_rcvinfo incoming{};
    socklen_t incoming_size = sizeof(incoming);
    unsigned info_type = SCTP_RECVV_NOINFO;
    int flags = 0;
    const auto size = usrsctp_recvv(client, response.data(), response.size(), nullptr, nullptr,
                                   &incoming, &incoming_size, &info_type, &flags);
    if (size > 0) {
      asn1::cbit_ref bits(response.data(), size);
      return (flags & MSG_EOR) && info_type == SCTP_RECVV_RCVINFO && ntohl(incoming.rcv_ppid) == 18 &&
             pdu.unpack(bits) == asn1::SRSASN_SUCCESS;
    }
    std::this_thread::sleep_for(milliseconds(10));
  }
  return false;
}

template <typename Message>
void set_ue_location(Message& msg)
{
  msg->tai.value.plm_nid.from_number(lab_plmn);
  msg->tai.value.tac.from_number(lab_tac);
  msg->eutran_cgi.value.plm_nid.from_number(lab_plmn);
  msg->eutran_cgi.value.cell_id.from_number(0x19b01);
}

bool send_attach_request(struct socket* client, const fixture_ue& ue, bool sms)
{
  LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT attach{};
  attach.eps_attach_type = sms ? LIBLTE_MME_EPS_ATTACH_TYPE_COMBINED_EPS_IMSI_ATTACH : LIBLTE_MME_EPS_ATTACH_TYPE_EPS_ATTACH;
  if (sms) {
    attach.voice_domain_pref_and_ue_usage_setting_present = true;
    attach.voice_domain_pref_and_ue_usage_setting.ue_usage_setting =
        ue.voice_centric ? LIBLTE_MME_UE_USAGE_SETTING_VOICE_CENTRIC : LIBLTE_MME_UE_USAGE_SETTING_DATA_CENTRIC;
    attach.voice_domain_pref_and_ue_usage_setting.voice_domain_pref = LIBLTE_MME_VOICE_DOMAIN_PREF_CS_ONLY;
  }
  attach.eps_mobile_id.type_of_id = LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI;
  for (size_t digit = 0; digit < 15; ++digit) {
    attach.eps_mobile_id.imsi[digit] = ue.imsi[digit] - '0';
  }
  attach.nas_ksi.nas_ksi = LIBLTE_MME_NAS_KEY_SET_IDENTIFIER_NO_KEY_AVAILABLE;
  attach.ue_network_cap.eea[0] = true;
  attach.ue_network_cap.eia[2] = true;
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn{};
  pdn.proc_transaction_id = 1;
  pdn.pdn_type = LIBLTE_MME_PDN_TYPE_IPV4;
  pdn.request_type = LIBLTE_MME_REQUEST_TYPE_INITIAL_REQUEST;
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (liblte_mme_pack_pdn_connectivity_request_msg(&pdn, &attach.esm_msg) != LIBLTE_SUCCESS ||
      liblte_mme_pack_attach_request_msg(&attach, &nas) != LIBLTE_SUCCESS) {
    return false;
  }
  s1ap_pdu_c pdu;
  pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_INIT_UE_MSG);
  auto& msg = pdu.init_msg().value.init_ue_msg();
  msg->enb_ue_s1ap_id.value = ue.enb_id;
  msg->rrc_establishment_cause.value = asn1::s1ap::rrc_establishment_cause_opts::mo_sig;
  set_ue_location(msg);
  msg->nas_pdu.value.resize(nas.N_bytes);
  std::memcpy(msg->nas_pdu.value.data(), nas.msg, nas.N_bytes);
  return send_ue_s1(client, pdu);
}

bool send_uplink_nas(struct socket* client, const fixture_ue& ue, const LIBLTE_BYTE_MSG_STRUCT& nas)
{
  s1ap_pdu_c pdu;
  pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_UL_NAS_TRANSPORT);
  auto& msg = pdu.init_msg().value.ul_nas_transport();
  msg->enb_ue_s1ap_id.value = ue.enb_id;
  msg->mme_ue_s1ap_id.value = ue.mme_id;
  set_ue_location(msg);
  msg->nas_pdu.value.resize(nas.N_bytes);
  std::memcpy(msg->nas_pdu.value.data(), nas.msg, nas.N_bytes);
  return send_ue_s1(client, pdu);
}

template <typename Octets>
bool copy_nas(const Octets& source, LIBLTE_BYTE_MSG_STRUCT& nas)
{
  if (source.size() < 2 || source.size() > sizeof(nas.msg)) {
    return false;
  }
  nas.N_bytes = source.size();
  std::memcpy(nas.msg, source.data(), source.size());
  return true;
}

bool receive_downlink_nas(srsran::windows_sctp_udp& transport,
                         struct socket* client,
                         fixture_ue& ue,
                         LIBLTE_BYTE_MSG_STRUCT& nas)
{
  s1ap_pdu_c pdu;
  if (!receive_s1(transport, client, pdu) || pdu.type().value != s1ap_pdu_c::types_opts::init_msg ||
      pdu.init_msg().proc_code != ASN1_S1AP_ID_DL_NAS_TRANSPORT) {
    return false;
  }
  const auto& msg = pdu.init_msg().value.dl_nas_transport();
  const auto id = msg->mme_ue_s1ap_id.value.value;
  if (msg->enb_ue_s1ap_id.value.value != ue.enb_id || (ue.mme_id != 0 && ue.mme_id != id)) {
    return false;
  }
  ue.mme_id = id;
  return copy_nas(msg->nas_pdu.value, nas);
}

bool authenticate_fixture(LIBLTE_MME_AUTHENTICATION_REQUEST_MSG_STRUCT& request,
                          LIBLTE_MME_AUTHENTICATION_RESPONSE_MSG_STRUCT& response,
                          uint8_t (&integrity_key)[32])
{
  uint8_t key[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  uint8_t opc[] = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
  uint8_t sqn[6]{}, amf[] = {0x80, 0}, mac[8]{}, ck[16]{}, ik[16]{}, ak[6]{}, kasme[32]{}, enc_key[32]{};
  response.res_len = 8;
  srsran::security_milenage_f2345(key, opc, request.rand, response.res, ck, ik, ak);
  srsran::security_milenage_f1(key, opc, request.rand, sqn, amf, mac);
  for (size_t i = 0; i < sizeof(sqn); ++i) {
    if (request.autn[i] != (sqn[i] ^ ak[i])) {
      return false;
    }
  }
  if (std::memcmp(request.autn + 6, amf, sizeof(amf)) != 0 ||
      std::memcmp(request.autn + 8, mac, sizeof(mac)) != 0) {
    return false;
  }
  srsran::security_generate_k_asme(ck, ik, request.autn, 0xf901, 0xff70, kasme);
  srsran::security_generate_k_nas(kasme, srsran::CIPHERING_ALGORITHM_ID_EEA0,
                                 srsran::INTEGRITY_ALGORITHM_ID_128_EIA2, enc_key, integrity_key);
  return true;
}

bool check_downlink_integrity(LIBLTE_BYTE_MSG_STRUCT& nas, const uint8_t* key)
{
  if (nas.N_bytes < 8) {
    return false;
  }
  uint8_t mac[4]{};
  srsran::security_128_eia2(key, nas.msg[5], 0, srsran::SECURITY_DIRECTION_DOWNLINK, nas.msg + 5, nas.N_bytes - 5, mac);
  return std::memcmp(mac, nas.msg + 1, sizeof(mac)) == 0;
}

void protect_uplink(LIBLTE_BYTE_MSG_STRUCT& nas, const uint8_t* key)
{
  srsran::security_128_eia2(key, nas.msg[5], 0, srsran::SECURITY_DIRECTION_UPLINK, nas.msg + 5, nas.N_bytes - 5,
                           nas.msg + 1);
}

bool verify_bearer_data(const fixture_ue& subscriber, uint32_t expected_downlink_teid = 0, ims_mode mode = ims_mode::none)
{
  sockaddr_in enb{}, sgw{}, host{}, ue{};
  enb.sin_family = sgw.sin_family = host.sin_family = ue.sin_family = AF_INET;
  enb.sin_addr.s_addr = htonl(lab_enb_ip);
  enb.sin_port = htons(2152);
  sgw.sin_addr.s_addr = htonl(subscriber.sgw_address);
  sgw.sin_port = htons(2152);
  host.sin_addr = fixture_ipv4(1);
  ue.sin_addr = fixture_ipv4(subscriber.ip_suffix);
  ue.sin_port = htons(35486);

  const SOCKET enb_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  const SOCKET host_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  auto cleanup = srsran::make_scope_exit([&]() {
    if (enb_socket != INVALID_SOCKET) {
      closesocket(enb_socket);
    }
    if (host_socket != INVALID_SOCKET) {
      closesocket(host_socket);
    }
  });
  const DWORD timeout = 2000;
  if (!check(enb_socket != INVALID_SOCKET && host_socket != INVALID_SOCKET &&
                 bind(enb_socket, reinterpret_cast<sockaddr*>(&enb), sizeof(enb)) == 0 &&
                 bind(host_socket, reinterpret_cast<sockaddr*>(&host), sizeof(host)) == 0 &&
                 connect(enb_socket, reinterpret_cast<sockaddr*>(&sgw), sizeof(sgw)) == 0 &&
                 connect(host_socket, reinterpret_cast<sockaddr*>(&ue), sizeof(ue)) == 0 &&
                 setsockopt(enb_socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0 &&
                 setsockopt(host_socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0,
             "Bind the synthetic eNB S1-U endpoint and the SGi UDP service")) {
    return false;
  }

  const char payload[] = "LTE bearer UDP verification";
  if (send(host_socket, payload, sizeof(payload), 0) != sizeof(payload)) {
    return check(false, "Send the SGi downlink UDP datagram");
  }
  constexpr size_t gtpu_header_size = 8;
  std::array<uint8_t, 1500> packet{};
  const int bytes = recv(enb_socket, reinterpret_cast<char*>(packet.data()), packet.size(), 0);
  uint8_t* ipv4 = packet.data() + gtpu_header_size;
  const size_t ip_header_size = (ipv4[0] & 0xf) * 4;
  uint32_t downlink_teid = 0;
  std::memcpy(&downlink_teid, packet.data() + 4, sizeof(downlink_teid));
  if (expected_downlink_teid == 0) expected_downlink_teid = lab_enb_teid + subscriber.enb_id - 1;
  if (!check(bytes > 0 && static_cast<size_t>(bytes) == gtpu_header_size + ip_header_size + 8 + sizeof(payload) &&
                 packet[0] == 0x30 && packet[1] == 0xff && ntohl(downlink_teid) == expected_downlink_teid &&
                 (ipv4[0] >> 4) == 4 && ip_header_size >= 20 && ipv4[9] == IPPROTO_UDP &&
                 std::memcmp(ipv4 + 16, &ue.sin_addr.s_addr, 4) == 0 &&
                 std::memcmp(ipv4 + ip_header_size + 8, payload, sizeof(payload)) == 0,
             "Forward the SGi downlink UDP datagram through the attached bearer's GTP-U tunnel")) {
    return false;
  }

  epc_test::reverse_udp_packet(ipv4, ip_header_size);
  const uint32_t uplink_network_order = htonl(subscriber.uplink_teid);
  std::memcpy(packet.data() + 4, &uplink_network_order, sizeof(uplink_network_order));
  char reply[sizeof(payload)]{};
  const bool echo_ok = check(send(enb_socket, reinterpret_cast<const char*>(packet.data()), bytes, 0) == bytes &&
                                 recv(host_socket, reply, sizeof(reply), 0) == sizeof(reply) &&
                                 std::memcmp(reply, payload, sizeof(payload)) == 0,
                             "Deliver the GTP-U uplink reply to the Windows UDP service through Wintun");
  if (!echo_ok || mode == ims_mode::none || mode == ims_mode::pdn) {
    return echo_ok;
  }

  const auto uplink = packet;
  const auto send_transport = [&](const epc_test::bytes& payload, uint8_t protocol) {
    if (payload.empty() || payload.size() > packet.size() - gtpu_header_size - ip_header_size) {
      return false;
    }
    packet = uplink;
    const auto ip_size = static_cast<uint16_t>(ip_header_size + payload.size());
    epc_test::put16(packet.data() + 2, ip_size);
    epc_test::put16(ipv4 + 2, ip_size);
    ipv4[9] = protocol;
    std::copy(payload.begin(), payload.end(), ipv4 + ip_header_size);
    epc_test::update_ipv4_checksum(ipv4, ip_header_size);
    const auto wire_size = static_cast<int>(gtpu_header_size + ip_size);
    return send(enb_socket, reinterpret_cast<const char*>(packet.data()), wire_size, 0) == wire_size;
  };
  const auto receive_transport = [&](uint8_t protocol) -> epc_test::bytes {
    const int count = recv(enb_socket, reinterpret_cast<char*>(packet.data()), packet.size(), 0);
    const size_t reply_header = (ipv4[0] & 0xf) * 4;
    const size_t offset = gtpu_header_size + reply_header;
    std::memcpy(&downlink_teid, packet.data() + 4, sizeof(downlink_teid));
    if (count < static_cast<int>(offset) || packet[0] != 0x30 || packet[1] != 0xff || reply_header < 20 ||
        (ipv4[0] >> 4) != 4 || ipv4[9] != protocol || ntohl(downlink_teid) != expected_downlink_teid) {
      return {};
    }
    return {packet.data() + offset, packet.data() + count};
  };
  const auto sip_text = [](const epc_test::bytes& udp_packet) -> std::string {
    return udp_packet.size() >= 8 ? std::string(udp_packet.begin() + 8, udp_packet.end()) : std::string{};
  };

  const std::string realm = "ims.mnc070.mcc901.3gppnetwork.org";
  const std::string identity = std::string(subscriber.imsi) + '@' + realm;
  constexpr uint16_t ue_client_port = 35486;
  constexpr uint16_t ue_server_port = 35487;
  constexpr uint32_t ue_server_spi = 193456;
  constexpr uint8_t esp = 50;
  const std::string address = fixture_subnet + std::to_string(subscriber.ip_suffix) + ':' + std::to_string(ue_client_port);
  const auto request = [&](int seq, const std::string& extra) {
    return "REGISTER sip:" + realm + " SIP/2.0\r\n"
      "Via: SIP/2.0/UDP " + address + ";branch=z9hG4bK-ims-fixture" + std::to_string(seq) + ";rport\r\n"
      "Max-Forwards: 70\r\nFrom: <sip:" + identity + ">;tag=fixture\r\nTo: <sip:" + identity + ">\r\n"
      "Call-ID: ims-fixture@lab\r\nCSeq: " + std::to_string(seq) + " REGISTER\r\nContact: <sip:fixture@" + address +
      ">\r\n" + extra + "Content-Length: 0\r\n\r\n";
  };
  const bool ring_probe = mode == ims_mode::ring_cancel || mode == ims_mode::ring_answer;
  const bool secure = ring_probe || mode == ims_mode::ipsec_register;
  const std::string offer = secure ? "Require: sec-agree\r\nSecurity-Client: ipsec-3gpp;prot=esp;mod=trans;"
                                    "alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=193455;spi-s=193456;port-c=35486;port-s=35487\r\n"
                                  : "";
  if (!check(send_transport(epc_test::udp(ue_client_port, 5060, request(1, offer)), IPPROTO_UDP),
             "Send SIP REGISTER to the P-CSCF via the IMS GTP tunnel")) {
    return false;
  }
  const auto challenge = sip_text(receive_transport(IPPROTO_UDP));
  if (!check(challenge.find("SIP/2.0 401") == 0 && challenge.find("algorithm=AKAv1-MD5") != std::string::npos,
             "Return the SIP AKA challenge to the synthetic UE through its IMS bearer")) {
    return false;
  }
  if (!secure) {
    return true;
  }

  const auto field = [](const std::string& text, const std::string& label, const std::string& delimiters) {
    const auto found = text.find(label);
    if (found == std::string::npos) {
      return std::string{};
    }
    const auto start = found + label.size();
    return text.substr(start, text.find_first_of(delimiters, start) - start);
  };
  const std::string agreement = field(challenge, "Security-Server: ", "\r\n");
  const std::string nonce = field(challenge, "nonce=\"", "\"");
  epc_test::ims_fixture_keys keys;
  if (!check(agreement.find("ealg=aes-cbc") != std::string::npos && agreement.find("port-s=5064") != std::string::npos &&
                 agreement.find("port-c=5062") != std::string::npos && epc_test::derive_aka_keys(nonce, keys),
             "Negotiate AES-CBC ESP ports and verify the IMS authentication token")) {
    return false;
  }
  const auto server_spi = static_cast<uint32_t>(std::strtoul(field(agreement, "spi-s=", ";").c_str(), nullptr, 10));
  const auto ha1 = epc_test::md5_hex(identity + ':' + realm + ':' + std::string(keys.res.begin(), keys.res.end()));
  const auto ha2 = epc_test::md5_hex("REGISTER:sip:" + realm);
  const auto response = epc_test::md5_hex(ha1 + ':' + nonce + ":00000001:fixture:auth:" + ha2);
  const auto auth = "Security-Verify: " + agreement + "\r\nAuthorization: Digest username=\"" + identity +
                    "\",realm=\"" + realm + "\",nonce=\"" + nonce + "\",uri=\"sip:" + realm + "\",response=\"" +
                    response + "\",algorithm=AKAv1-MD5,qop=auth,nc=00000001,cnonce=\"fixture\"\r\n";
  const auto registration = epc_test::udp(ue_client_port, 5064, request(2, auth));
  const auto protected_register = epc_test::make_esp(keys, server_spi, registration);
  if (!check(server_spi >= 256 && !protected_register.empty(), "Build the authenticated ESP REGISTER")) {
    return false;
  }
  const auto expect_drop = [&]() {
    const int count = recv(enb_socket, reinterpret_cast<char*>(packet.data()), packet.size(), 0);
    return count == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT;
  };
  if (!check(send_transport(registration, IPPROTO_UDP) && expect_drop(), "Drop plaintext on the protected SIP port")) {
    return false;
  }
  auto corrupted = epc_test::make_esp(keys, server_spi, registration, 1000);
  if (corrupted.empty()) {
    return false;
  }
  corrupted.back() ^= 1;
  if (!check(send_transport(corrupted, esp) && expect_drop(), "Drop an ESP REGISTER with the wrong authentication tag")) {
    return false;
  }
  if (!check(send_transport(protected_register, esp), "Send authenticated ESP REGISTER over the IMS tunnel")) {
    return false;
  }
  const auto accepted = epc_test::open_esp(keys, ue_server_spi, receive_transport(esp));
  if (!check(accepted.size() >= 8 && epc_test::get16(accepted.data()) == 5062 &&
                 epc_test::get16(accepted.data() + 2) == ue_server_port && sip_text(accepted).find("SIP/2.0 200") == 0,
             "Return a protected SIP 200 OK from the P-CSCF client port to the UE server port")) {
    return false;
  }
  if (!ring_probe) {
    return check(send_transport(protected_register, esp) && expect_drop(), "Drop a replayed ESP sequence number") &&
           check(send_transport(epc_test::make_esp(keys, server_spi, registration, 2), esp) &&
                     sip_text(epc_test::open_esp(keys, ue_server_spi, receive_transport(esp))).find("SIP/2.0 200") == 0,
                 "Accept a SIP retransmission carried in an ESP packet with a new sequence number");
  }

  const auto receive_sip = [&]() -> std::string {
    const auto decoded = epc_test::open_esp(keys, ue_server_spi, receive_transport(esp));
    if (decoded.size() < 8 || epc_test::get16(decoded.data()) != 5062 || epc_test::get16(decoded.data() + 2) != ue_server_port) {
      return {};
    }
    return sip_text(decoded);
  };
  const auto sip_header = [&](const std::string& message, const std::string& name) {
    return field(message, "\r\n" + name + ": ", "\r\n");
  };
  const auto invite = receive_sip();
  const auto call_id = sip_header(invite, "Call-ID");
  if (!check(invite.find("INVITE sip:fixture@") == 0 && !call_id.empty() && invite.find("a=inactive\r\n") != std::string::npos &&
                 sip_header(invite, "From").find("sip:100@") != std::string::npos,
             "Receive the PC's protected SIP INVITE with audio inactive")) {
    return false;
  }

  const std::string ue_ip = fixture_subnet + std::to_string(subscriber.ip_suffix);
  uint32_t sequence = 2;
  const auto respond = [&](const std::string& original, const std::string& status, const std::string& body = {}) {
    auto to = sip_header(original, "To");
    if (to.find(";tag=") == std::string::npos) {
      to += ";tag=fixture-callee";
    }
    const std::string response_text = "SIP/2.0 " + status + "\r\nVia: " + sip_header(original, "Via") +
        "\r\nFrom: " + sip_header(original, "From") + "\r\nTo: " + to + "\r\nCall-ID: " + call_id +
        "\r\nCSeq: " + sip_header(original, "CSeq") + "\r\nContact: <sip:fixture@" + ue_ip + ':' +
        std::to_string(ue_server_port) + ";transport=udp>\r\n" + (body.empty() ? "" : "Content-Type: application/sdp\r\n") +
        "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    return send_transport(epc_test::make_esp(keys, server_spi, epc_test::udp(ue_client_port, 5064, response_text),
                                              sequence++), esp);
  };
  if (!check(respond(invite, "180 Ringing"), "Send protected 180 Ringing to the Windows EPC")) {
    return false;
  }
  if (mode == ims_mode::ring_answer) {
    const std::string sdp = "v=0\r\no=fixture 2 2 IN IP4 " + ue_ip + "\r\ns=LabLTE\r\nc=IN IP4 " + ue_ip +
                            "\r\nt=0 0\r\nm=audio 9 RTP/AVP 96\r\na=rtpmap:96 AMR-WB/16000\r\n"
                            "a=ptime:20\r\na=inactive\r\n";
    if (!check(respond(invite, "200 OK", sdp), "Answer the protected INVITE with audio inactive")) {
      return false;
    }
    const auto ack = receive_sip();
    if (!check(ack.find("ACK sip:") == 0 && sip_header(ack, "Call-ID") == call_id,
               "Receive protected ACK for the answered call")) {
      return false;
    }
    const auto bye = receive_sip();
    return check(bye.find("BYE sip:") == 0 && sip_header(bye, "Call-ID") == call_id && respond(bye, "200 OK"),
                 "Receive protected BYE and acknowledge call clearing");
  }

  const DWORD cancel_timeout = 6500;
  if (!check(setsockopt(enb_socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&cancel_timeout),
                        sizeof(cancel_timeout)) == 0,
             "Allow time for the ringing interval")) {
    return false;
  }
  const auto cancel = receive_sip();
  if (!check(cancel.find("CANCEL sip:") == 0 && sip_header(cancel, "Call-ID") == call_id && respond(cancel, "200 OK") &&
                 respond(invite, "487 Request Terminated"),
             "Receive protected CANCEL and clear the ringing call")) {
    return false;
  }
  const auto ack = receive_sip();
  return check(ack.find("ACK sip:") == 0 && sip_header(ack, "Call-ID") == call_id,
               "Receive protected ACK for the cancelled call");
}

bool verify_attach(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue, bool sms)
{
  LIBLTE_BYTE_MSG_STRUCT nas{};
  LIBLTE_MME_AUTHENTICATION_REQUEST_MSG_STRUCT auth_request{};
  LIBLTE_MME_AUTHENTICATION_RESPONSE_MSG_STRUCT auth_response{};
  const uint8_t* eia2_key = ue.integrity_key + 16;
  if (!check(send_attach_request(client, ue, sms) && receive_downlink_nas(transport, client, ue, nas) &&
                 liblte_mme_unpack_authentication_request_msg(&nas, &auth_request) == LIBLTE_SUCCESS &&
                 authenticate_fixture(auth_request, auth_response, ue.integrity_key),
             "Receive and verify the subscriber EPS AKA challenge")) {
    return false;
  }
  uint8_t protocol = 0;
  uint8_t message = 0;
  if (!check(liblte_mme_pack_authentication_response_msg(&auth_response, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0,
                                                        &nas) == LIBLTE_SUCCESS &&
                 send_uplink_nas(client, ue, nas) && receive_downlink_nas(transport, client, ue, nas) &&
                 check_downlink_integrity(nas, eia2_key) &&
                 liblte_mme_parse_msg_header(&nas, &protocol, &message) == LIBLTE_SUCCESS &&
                 message == LIBLTE_MME_MSG_TYPE_SECURITY_MODE_COMMAND,
             "Authenticate synthetic subscriber and verify Security Mode Command integrity")) {
    return false;
  }

  LIBLTE_MME_SECURITY_MODE_COMPLETE_MSG_STRUCT security_complete{};
  if (liblte_mme_pack_security_mode_complete_msg(
          &security_complete, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED_WITH_NEW_EPS_SECURITY_CONTEXT, 0,
          &nas) != LIBLTE_SUCCESS) {
    return false;
  }
  protect_uplink(nas, eia2_key);
  s1ap_pdu_c context_request;
  if (!check(send_uplink_nas(client, ue, nas) && receive_s1(transport, client, context_request) &&
                 context_request.type().value == s1ap_pdu_c::types_opts::init_msg &&
                 context_request.init_msg().proc_code == ASN1_S1AP_ID_INIT_CONTEXT_SETUP,
             "Create an S11 session and receive Initial Context Setup")) {
    return false;
  }
  const auto& erabs = context_request.init_msg().value.init_context_setup_request()->erab_to_be_setup_list_ctxt_su_req.value;
  if (erabs.size() != 1) {
    return check(false, "Get a single default E-RAB");
  }
  const auto& bearer = erabs[0]->erab_to_be_setup_item_ctxt_su_req();
  ue.sgw_address = bearer.transport_layer_address.to_number();
  ue.uplink_teid = bearer.gtp_teid.to_number();
  LIBLTE_MME_ATTACH_ACCEPT_MSG_STRUCT accept{};
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT pdn{};
  const auto expected_ip = fixture_ipv4(ue.ip_suffix).s_addr;
  if (!check(bearer.erab_id == 5 && bearer.nas_pdu_present && bearer.gtp_teid.to_number() != 0 &&
                 copy_nas(bearer.nas_pdu, nas) && check_downlink_integrity(nas, eia2_key) &&
                 liblte_mme_unpack_attach_accept_msg(&nas, &accept) == LIBLTE_SUCCESS &&
                 accept.guti_present &&
                 accept.eps_network_feature_support_present == ue.expect_ims_vops &&
                 (!ue.expect_ims_vops || (accept.eps_network_feature_support.ims_vops &&
                                         !accept.eps_network_feature_support.emc_bs)) &&
                 (accept.additional_update_result_present == (sms && !ue.voice_centric)) &&
                 (!accept.additional_update_result_present ||
                  accept.additional_update_result == LIBLTE_MME_ADDITIONAL_UPDATE_RESULT_SMS_ONLY) &&
                 liblte_mme_unpack_activate_default_eps_bearer_context_request_msg(&accept.esm_msg, &pdn) == LIBLTE_SUCCESS &&
                 pdn.pdn_addr.pdn_type == LIBLTE_MME_PDN_TYPE_IPV4 &&
                 std::memcmp(pdn.pdn_addr.addr, &expected_ip, sizeof(expected_ip)) == 0,
             "Verify authenticated Attach Accept, default bearer TEID and assigned IPv4 address")) {
    return false;
  }
  ue.guti = accept.guti;

  s1ap_pdu_c context_response;
  context_response.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_INIT_CONTEXT_SETUP);
  auto& setup = context_response.successful_outcome().value.init_context_setup_resp();
  setup->mme_ue_s1ap_id.value = ue.mme_id;
  setup->enb_ue_s1ap_id.value = ue.enb_id;
  auto& confirmed_erabs = setup->erab_setup_list_ctxt_su_res.value;
  confirmed_erabs.resize(1);
  confirmed_erabs[0].load_info_obj(ASN1_S1AP_ID_ERAB_SETUP_ITEM_CTXT_SU_RES);
  auto& confirmed = confirmed_erabs[0]->erab_setup_item_ctxt_su_res();
  confirmed.erab_id = bearer.erab_id;
  confirmed.transport_layer_address.from_number(lab_enb_ip, 32);
  confirmed.gtp_teid.from_number(lab_enb_teid + ue.enb_id - 1);

  LIBLTE_MME_ATTACH_COMPLETE_MSG_STRUCT attach_complete{};
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_MSG_STRUCT bearer_accept{};
  bearer_accept.eps_bearer_id = bearer.erab_id;
  bearer_accept.proc_transaction_id = pdn.proc_transaction_id;
  if (liblte_mme_pack_activate_default_eps_bearer_context_accept_msg(&bearer_accept, &attach_complete.esm_msg) !=
          LIBLTE_SUCCESS ||
      liblte_mme_pack_attach_complete_msg(
          &attach_complete, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED, 1, &nas) != LIBLTE_SUCCESS) {
    return false;
  }
  protect_uplink(nas, eia2_key);
  return check(send_ue_s1(client, context_response) && send_uplink_nas(client, ue, nas) &&
                   receive_downlink_nas(transport, client, ue, nas) && check_downlink_integrity(nas, eia2_key) &&
                   liblte_mme_parse_msg_header(&nas, &protocol, &message) == LIBLTE_SUCCESS &&
                   message == LIBLTE_MME_MSG_TYPE_EMM_INFORMATION,
               "Send Attach Complete and receive authenticated EMM Information") &&
         (ue.enb_id != 1 || verify_bearer_data(ue));
}

bool verify_additional_pdn(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue)
{
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT request{};
  request.proc_transaction_id                  = 17;
  request.pdn_type                             = LIBLTE_MME_PDN_TYPE_IPV4V6;
  request.request_type                         = LIBLTE_MME_REQUEST_TYPE_INITIAL_REQUEST;
  request.apn_present                          = true;
  std::memcpy(request.apn.apn, "ims", sizeof("ims"));
  request.protocol_cnfg_opts_present   = true;
  request.protocol_cnfg_opts.N_opts    = 1;
  request.protocol_cnfg_opts.opt[0].id = LIBLTE_MME_ADDITIONAL_PARAMETERS_UL_P_CSCF_IPV4_ADDRESS_REQUEST;

  LIBLTE_BYTE_MSG_STRUCT esm{};
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (liblte_mme_pack_pdn_connectivity_request_msg(&request, &esm) != LIBLTE_SUCCESS ||
      !send_uplink_nas(client, ue, esm)) { // A plain ESM request is discarded.
    return false;
  }

  constexpr size_t security_header_size = 6;
  nas.msg[0] = (LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED << 4) | LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT;
  nas.msg[5] = static_cast<uint8_t>(ue.uplink_count++);
  // A protected request with a truncated PCO is also discarded.
  std::memcpy(nas.msg + security_header_size, esm.msg, esm.N_bytes - 1);
  nas.N_bytes = security_header_size + esm.N_bytes - 1;
  protect_uplink(nas, ue.integrity_key + 16);
  if (!send_uplink_nas(client, ue, nas)) {
    return false;
  }

  constexpr uint8_t valid_pti = 19;
  nas.msg[5]                  = static_cast<uint8_t>(ue.uplink_count++);
  std::memcpy(nas.msg + security_header_size, esm.msg, esm.N_bytes);
  nas.msg[security_header_size + 1] = valid_pti;
  nas.N_bytes                      = security_header_size + esm.N_bytes;
  protect_uplink(nas, ue.integrity_key + 16);
  uint8_t protocol = 0;
  uint8_t message  = 0;
  return check(send_uplink_nas(client, ue, nas) && receive_downlink_nas(transport, client, ue, nas) &&
                   check_downlink_integrity(nas, ue.integrity_key + 16) &&
                   liblte_mme_parse_msg_header(&nas, &protocol, &message) == LIBLTE_SUCCESS &&
                   protocol == LIBLTE_MME_PD_EPS_SESSION_MANAGEMENT &&
                   message == LIBLTE_MME_MSG_TYPE_PDN_CONNECTIVITY_REJECT && nas.N_bytes == security_header_size + 4 &&
                   nas.msg[security_header_size + 1] == valid_pti &&
                   nas.msg[security_header_size + 3] == LIBLTE_MME_ESM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED,
               "Reject only the valid protected IMS PDN transaction and preserve its PTI") &&
         check(verify_bearer_data(ue), "Voice-centric subscriber retains bidirectional data on the original bearer");
}

bool pack_periodic_tau(fixture_ue& ue, bool active, LIBLTE_BYTE_MSG_STRUCT& nas)
{
  nas = {};
  nas.msg[0] = (LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY << 4) | LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT;
  nas.msg[5] = static_cast<uint8_t>(ue.uplink_count++);
  nas.msg[6] = LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT;
  nas.msg[7] = LIBLTE_MME_MSG_TYPE_TRACKING_AREA_UPDATE_REQUEST;
  nas.msg[8] = LIBLTE_MME_EPS_UPDATE_TYPE_PERIODIC_UPDATING | (active ? 8 : 0);
  auto* position = nas.msg + 9;
  if (liblte_mme_pack_eps_mobile_id_ie(&ue.guti, &position) != LIBLTE_SUCCESS) return false;
  nas.N_bytes = position - nas.msg;
  protect_uplink(nas, ue.integrity_key + 16);
  return true;
}

bool accepted_tau(LIBLTE_BYTE_MSG_STRUCT& nas, const fixture_ue& ue, bool ims_active = false)
{
  LIBLTE_MME_TRACKING_AREA_UPDATE_ACCEPT_MSG_STRUCT accept{};
  return check_downlink_integrity(nas, ue.integrity_key + 16) && nas.msg[7] == LIBLTE_MME_MSG_TYPE_TRACKING_AREA_UPDATE_ACCEPT &&
         liblte_mme_unpack_tracking_area_update_accept_msg(&nas, &accept) == LIBLTE_SUCCESS &&
         accept.eps_update_result == LIBLTE_MME_EPS_UPDATE_RESULT_TA_UPDATED && !accept.guti_present &&
         accept.eps_network_feature_support_present == ue.expect_ims_vops &&
         (!ue.expect_ims_vops || accept.eps_network_feature_support.ims_vops) &&
         accept.tai_list_present && accept.tai_list.tai[0].tac == lab_tac &&
         accept.eps_bearer_context_status_present && accept.eps_bearer_context_status.ebi[srsepc::data_bearer_id] &&
         accept.eps_bearer_context_status.ebi[srsepc::ims_bearer_id] == ims_active;
}

bool release_fixture_connection(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue)
{
  s1ap_pdu_c pdu;
  pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_UE_CONTEXT_RELEASE_REQUEST);
  auto& release = pdu.init_msg().value.ue_context_release_request();
  release->mme_ue_s1ap_id.value = ue.mme_id;
  release->enb_ue_s1ap_id.value = ue.enb_id;
  release->cause.value.set_radio_network() = asn1::s1ap::cause_radio_network_opts::user_inactivity;
  if (!send_ue_s1(client, pdu) || !receive_s1(transport, client, pdu) ||
      pdu.type().value != s1ap_pdu_c::types_opts::init_msg || pdu.init_msg().proc_code != ASN1_S1AP_ID_UE_CONTEXT_RELEASE) {
    return false;
  }
  pdu.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_UE_CONTEXT_RELEASE);
  auto& done = pdu.successful_outcome().value.ue_context_release_complete();
  done->mme_ue_s1ap_id.value = ue.mme_id;
  done->enb_ue_s1ap_id.value = ue.enb_id;
  return send_ue_s1(client, pdu);
}

bool send_initial_periodic_tau(struct socket* client, fixture_ue& ue, bool active)
{
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (!pack_periodic_tau(ue, active, nas)) return false;
  s1ap_pdu_c pdu;
  pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_INIT_UE_MSG);
  auto& initial = pdu.init_msg().value.init_ue_msg();
  initial->enb_ue_s1ap_id.value = ++ue.enb_id;
  initial->rrc_establishment_cause.value = asn1::s1ap::rrc_establishment_cause_opts::mo_sig;
  set_ue_location(initial);
  initial->nas_pdu.value.resize(nas.N_bytes);
  std::memcpy(initial->nas_pdu.value.data(), nas.msg, nas.N_bytes);
  return send_ue_s1(client, pdu);
}

bool resume_fixture_bearers(srsran::windows_sctp_udp& transport,
                            struct socket* client,
                            fixture_ue& ue,
                            const fixture_ue* ims = nullptr)
{
  const auto old_mme_id = ue.mme_id;
  s1ap_pdu_c pdu;
  if (!send_initial_periodic_tau(client, ue, true) || !receive_s1(transport, client, pdu) ||
      pdu.type().value != s1ap_pdu_c::types_opts::init_msg || pdu.init_msg().proc_code != ASN1_S1AP_ID_INIT_CONTEXT_SETUP) {
    return check(false, "Idle UE TAU restores the initial S1 context");
  }
  const auto& setup = pdu.init_msg().value.init_context_setup_request();
  ue.mme_id = setup->mme_ue_s1ap_id.value.value;
  const auto& list = setup->erab_to_be_setup_list_ctxt_su_req.value;
  if (ue.mme_id == old_mme_id || list.size() != (ims ? 2 : 1)) return false;
  const auto& item = list[0]->erab_to_be_setup_item_ctxt_su_req();
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (!check(item.erab_id == srsepc::data_bearer_id && item.gtp_teid.to_number() == ue.uplink_teid &&
                 item.nas_pdu_present && copy_nas(item.nas_pdu, nas) && accepted_tau(nas, ue, ims != nullptr),
             "Idle UE resumes the same SGW bearer and receives an authenticated TAU Accept")) {
    return false;
  }
  if (ims) {
    const auto& item_ims = list[1]->erab_to_be_setup_item_ctxt_su_req();
    if (!check(item_ims.erab_id == srsepc::ims_bearer_id && item_ims.gtp_teid.to_number() == ims->uplink_teid &&
                   item_ims.erab_level_qos_params.qci == 5 && !item_ims.nas_pdu_present,
               "Restore the original IMS GTP tunnel and QCI after idle TAU")) return false;
  }

  pdu.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_INIT_CONTEXT_SETUP);
  auto& response = pdu.successful_outcome().value.init_context_setup_resp();
  response->mme_ue_s1ap_id.value = ue.mme_id;
  response->enb_ue_s1ap_id.value = ue.enb_id;
  auto& erabs = response->erab_setup_list_ctxt_su_res.value;
  erabs.resize(ims ? 2 : 1);
  for (size_t i = 0; i < erabs.size(); ++i) {
    erabs[i].load_info_obj(ASN1_S1AP_ID_ERAB_SETUP_ITEM_CTXT_SU_RES);
    auto& confirmed = erabs[i]->erab_setup_item_ctxt_su_res();
    confirmed.erab_id = i == 0 ? srsepc::data_bearer_id : srsepc::ims_bearer_id;
    confirmed.transport_layer_address.from_number(lab_enb_ip, 32);
    confirmed.gtp_teid.from_number(i == 0 ? lab_enb_teid + ue.enb_id - 1 : lab_ims_enb_teid);
  }
  if (!send_ue_s1(client, pdu)) return false;
  std::this_thread::sleep_for(milliseconds(220));
  return check(verify_bearer_data(ue) && (!ims || verify_bearer_data(*ims, lab_ims_enb_teid)),
               "Resume bidirectional traffic on the same IPv4 addresses after idle TAU");
}

bool verify_periodic_tau(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue)
{
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (!check(pack_periodic_tau(ue, false, nas) && send_uplink_nas(client, ue, nas) &&
                 receive_downlink_nas(transport, client, ue, nas) && accepted_tau(nas, ue) && verify_bearer_data(ue),
             "Keep the registered UE and its data tunnel through a periodic TAU")) {
    return false;
  }
  s1ap_pdu_c pdu;
  if (!release_fixture_connection(transport, client, ue) || !send_initial_periodic_tau(client, ue, false)) return false;
  ue.mme_id = 0;
  if (!check(receive_downlink_nas(transport, client, ue, nas) && accepted_tau(nas, ue) &&
                 receive_s1(transport, client, pdu) && pdu.type().value == s1ap_pdu_c::types_opts::init_msg &&
                 pdu.init_msg().proc_code == ASN1_S1AP_ID_UE_CONTEXT_RELEASE,
             "Periodic TAU without pending data releases only the signalling connection")) {
    return false;
  }
  pdu.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_UE_CONTEXT_RELEASE);
  auto& ended = pdu.successful_outcome().value.ue_context_release_complete();
  ended->mme_ue_s1ap_id.value = ue.mme_id;
  ended->enb_ue_s1ap_id.value = ue.enb_id;
  return send_ue_s1(client, pdu) && resume_fixture_bearers(transport, client, ue);
}

bool send_protected_esm(struct socket* client, fixture_ue& ue, const LIBLTE_BYTE_MSG_STRUCT& esm)
{
  LIBLTE_BYTE_MSG_STRUCT nas{};
  nas.msg[0] = (LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED << 4) | LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT;
  nas.msg[5] = static_cast<uint8_t>(ue.uplink_count++);
  std::memcpy(nas.msg + 6, esm.msg, esm.N_bytes);
  nas.N_bytes = 6 + esm.N_bytes;
  protect_uplink(nas, ue.integrity_key + 16);
  return send_uplink_nas(client, ue, nas);
}

bool verify_ims_pdn(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue, ims_mode mode)
{
  constexpr auto ims_ebi = srsepc::ims_bearer_id;
  constexpr uint8_t activate_pti = 27;
  constexpr uint8_t disconnect_pti = 29;
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT request{};
  request.proc_transaction_id = activate_pti;
  request.request_type = LIBLTE_MME_REQUEST_TYPE_INITIAL_REQUEST;
  request.pdn_type = LIBLTE_MME_PDN_TYPE_IPV4V6;
  request.esm_info_transfer_flag_present = true;
  request.esm_info_transfer_flag = LIBLTE_MME_ESM_INFO_TRANSFER_FLAG_REQUIRED;
  LIBLTE_BYTE_MSG_STRUCT esm{};
  LIBLTE_BYTE_MSG_STRUCT nas{};
  s1ap_pdu_c pdu;
  if (!check(liblte_mme_pack_pdn_connectivity_request_msg(&request, &esm) == LIBLTE_SUCCESS &&
                 send_protected_esm(client, ue, esm) && receive_downlink_nas(transport, client, ue, nas) &&
                 nas.N_bytes == 9 && check_downlink_integrity(nas, ue.integrity_key + 16) &&
                 nas.msg[6] == LIBLTE_MME_PD_EPS_SESSION_MANAGEMENT && nas.msg[7] == activate_pti &&
                 nas.msg[8] == LIBLTE_MME_MSG_TYPE_ESM_INFORMATION_REQUEST,
             "Request the missing APN through protected ESM information transfer")) return false;
  LIBLTE_MME_ESM_INFORMATION_RESPONSE_MSG_STRUCT info{};
  info.proc_transaction_id = activate_pti;
  info.apn_present = true;
  std::memcpy(info.apn.apn, "ims", sizeof("ims"));
  if (!check(liblte_mme_pack_esm_information_response_msg(&info, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0, &esm) ==
                 LIBLTE_SUCCESS &&
                 send_protected_esm(client, ue, esm) && receive_s1(transport, client, pdu) &&
                 pdu.type().value == s1ap_pdu_c::types_opts::init_msg && pdu.init_msg().proc_code == ASN1_S1AP_ID_ERAB_SETUP,
             "Open a secondary radio bearer for the protected IMS APN request")) return false;
  const auto& setup = pdu.init_msg().value.erab_setup_request();
  const auto& list = setup->erab_to_be_setup_list_bearer_su_req.value;
  if (list.size() != 1) return false;
  const auto& item = list[0]->erab_to_be_setup_item_bearer_su_req();
  fixture_ue ims = ue;
  ims.uplink_teid = item.gtp_teid.to_number();
  ims.sgw_address = item.transport_layer_address.to_number();
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT activate{};
  if (!check(item.erab_id == ims_ebi && item.erab_level_qos_params.qci == 5 && ims.uplink_teid != ue.uplink_teid &&
                 copy_nas(item.nas_pdu, nas) && check_downlink_integrity(nas, ue.integrity_key + 16) && nas.N_bytes > 9,
             "Use a separate IMS TEID and protect the QCI 5 activation request")) return false;
  esm.N_bytes = nas.N_bytes - 6;
  std::memcpy(esm.msg, nas.msg + 6, esm.N_bytes);
  const auto pcscf = fixture_ipv4(1).s_addr;
  if (!check(liblte_mme_unpack_activate_default_eps_bearer_context_request_msg(&esm, &activate) == LIBLTE_SUCCESS &&
                 activate.eps_bearer_id == ims_ebi && activate.proc_transaction_id == activate_pti &&
                 std::strcmp(activate.apn.apn, "ims") == 0 && activate.eps_qos.qci == 5 &&
                 activate.pdn_addr.pdn_type == LIBLTE_MME_PDN_TYPE_IPV4 &&
                 std::memcmp(activate.pdn_addr.addr, &pcscf, sizeof(pcscf) - 1) == 0 &&
                 activate.pdn_addr.addr[3] != ue.ip_suffix &&
                 activate.esm_cause_present && activate.esm_cause == LIBLTE_MME_ESM_CAUSE_PDN_TYPE_IPV4_ONLY_ALLOWED &&
                 activate.protocol_cnfg_opts_present && activate.protocol_cnfg_opts.N_opts == 1 &&
                 activate.protocol_cnfg_opts.opt[0].id == LIBLTE_MME_ADDITIONAL_PARAMETERS_DL_P_CSCF_IPV4_ADDRESS &&
                 activate.protocol_cnfg_opts.opt[0].len == sizeof(pcscf) &&
                 std::memcmp(activate.protocol_cnfg_opts.opt[0].contents, &pcscf, sizeof(pcscf)) == 0,
             "Discover the configured P-CSCF and receive a separate IMS IPv4 address")) return false;
  ims.ip_suffix = activate.pdn_addr.addr[3];

  // NAS can arrive before the radio acknowledgement.
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_MSG_STRUCT accept{};
  accept.eps_bearer_id = ims_ebi;
  accept.proc_transaction_id = activate_pti;
  if (liblte_mme_pack_activate_default_eps_bearer_context_accept_msg(&accept, &esm) != LIBLTE_SUCCESS ||
      !send_protected_esm(client, ue, esm)) return false;
  pdu.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_ERAB_SETUP);
  auto& response = pdu.successful_outcome().value.erab_setup_resp();
  response->mme_ue_s1ap_id.value = ue.mme_id;
  response->enb_ue_s1ap_id.value = ue.enb_id;
  response->erab_setup_list_bearer_su_res_present = true;
  auto& erabs = response->erab_setup_list_bearer_su_res.value;
  erabs.resize(1);
  erabs[0].load_info_obj(ASN1_S1AP_ID_ERAB_SETUP_ITEM_BEARER_SU_RES);
  auto& success = erabs[0]->erab_setup_item_bearer_su_res();
  success.erab_id = ims_ebi;
  success.transport_layer_address.from_number(lab_enb_ip, 32);
  success.gtp_teid.from_number(lab_ims_enb_teid);
  if (!send_ue_s1(client, pdu)) return false;
  std::this_thread::sleep_for(milliseconds(220));
  if (!check(verify_bearer_data(ims, lab_ims_enb_teid, mode) && verify_bearer_data(ue),
             "Exchange P-CSCF traffic and primary data over independent LTE tunnels") ||
      !release_fixture_connection(transport, client, ue) || !resume_fixture_bearers(transport, client, ue, &ims)) {
    return false;
  }

  LIBLTE_MME_PDN_DISCONNECT_REQUEST_MSG_STRUCT disconnect{};
  disconnect.proc_transaction_id = disconnect_pti;
  disconnect.linked_eps_bearer_id = ims_ebi;
  if (!check(liblte_mme_pack_pdn_disconnect_request_msg(&disconnect, &esm) == LIBLTE_SUCCESS &&
                 send_protected_esm(client, ue, esm) && receive_s1(transport, client, pdu) &&
                 pdu.type().value == s1ap_pdu_c::types_opts::init_msg && pdu.init_msg().proc_code == ASN1_S1AP_ID_ERAB_RELEASE,
             "A handset can disconnect only the IMS PDN")) return false;
  const auto& release = pdu.init_msg().value.erab_release_cmd();
  const auto& released = release->erab_to_be_released_list.value;
  LIBLTE_MME_DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT deactivate{};
  return check(released.size() == 1 && released[0]->erab_item().erab_id == ims_ebi && release->nas_pdu_present &&
                   copy_nas(release->nas_pdu.value, nas) && check_downlink_integrity(nas, ue.integrity_key + 16) &&
                   liblte_mme_unpack_deactivate_eps_bearer_context_request_msg(&nas, &deactivate) == LIBLTE_SUCCESS &&
                   deactivate.eps_bearer_id == ims_ebi && deactivate.proc_transaction_id == disconnect_pti &&
                   verify_bearer_data(ue),
               "Release IMS while primary IP and user data remain active");
}

namespace sms = srsepc::sms;

bool submit_pc_sms(uint16_t port, const char* number = "201")
{
  const SOCKET fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd == INVALID_SOCKET) {
    return false;
  }
  auto close = srsran::make_scope_exit([&]() { closesocket(fd); });
  sockaddr_in target{};
  target.sin_family = AF_INET;
  target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  target.sin_port = htons(port);
  const std::string request = std::string(number) + "\nPC test";
  const int request_size = static_cast<int>(request.size());
  const DWORD wait = 1000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&wait), sizeof(wait));
  if (connect(fd, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) != 0 ||
      send(fd, request.data(), request_size, 0) != request_size) {
    return false;
  }
  char response[64];
  const int length = recv(fd, response, sizeof(response), 0);
  return length > 0 && std::string(response, length) == "OK queued";
}

bool send_sms_nas(struct socket* client, fixture_ue& ue, const sms::bytes& payload)
{
  LIBLTE_MME_UPLINK_NAS_TRANSPORT_MSG_STRUCT uplink{};
  uplink.nas_msg.N_bytes = payload.size();
  std::memcpy(uplink.nas_msg.msg, payload.data(), payload.size());
  LIBLTE_BYTE_MSG_STRUCT nas{};
  if (liblte_mme_pack_uplink_nas_transport_msg(
          &uplink, LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED, ue.uplink_count++, &nas) != LIBLTE_SUCCESS) {
    return false;
  }
  protect_uplink(nas, ue.integrity_key + 16);
  return send_uplink_nas(client, ue, nas);
}

bool read_sms_nas(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue, sms::cp_message& cp)
{
  LIBLTE_BYTE_MSG_STRUCT nas{};
  LIBLTE_MME_DOWNLINK_NAS_TRANSPORT_MSG_STRUCT frame{};
  return receive_downlink_nas(transport, client, ue, nas) && check_downlink_integrity(nas, ue.integrity_key + 16) &&
         nas.N_bytes >= 9 && nas.msg[7] == LIBLTE_MME_MSG_TYPE_DOWNLINK_NAS_TRANSPORT &&
         liblte_mme_unpack_downlink_nas_transport_msg(&nas, &frame) == LIBLTE_SUCCESS &&
         sms::decode_cp(sms::bytes(frame.nas_msg.msg, frame.nas_msg.msg + frame.nas_msg.N_bytes), cp);
}

bool acknowledge(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue, const sms::bytes& expected,
                 const sms::bytes& origin = {})
{
  sms::cp_message cp;
  if (!read_sms_nas(transport, client, ue, cp) || cp.kind != sms::cp_message::type::data || cp.body.size() < 3 ||
      cp.body[0] != 1 || cp.body.size() < expected.size() ||
      !std::equal(expected.rbegin(), expected.rend(), cp.body.rbegin())) {
    return false;
  }
  const auto transaction = cp.transaction ^ 8;
  const auto reference = cp.body[1];
  if (!origin.empty()) {
    const size_t tpdu = 5 + cp.body[2]; // RP header, SMS centre address, empty destination and TPDU length.
    if (cp.body.size() < tpdu + 1 + origin.size() ||
        !std::equal(origin.begin(), origin.end(), cp.body.begin() + tpdu + 1)) return false;
  }
  return send_sms_nas(client, ue, sms::encode_cp(transaction, sms::cp_message::type::ack)) &&
         send_sms_nas(client, ue, sms::encode_cp(transaction, sms::cp_message::type::data, {2, reference})) &&
         read_sms_nas(transport, client, ue, cp) && cp.kind == sms::cp_message::type::ack;
}

bool resume_from_sms_paging(srsran::windows_sctp_udp& transport, struct socket* client, fixture_ue& ue)
{
  s1ap_pdu_c pdu;
  if (!receive_s1(transport, client, pdu) || pdu.type().value != s1ap_pdu_c::types_opts::init_msg ||
      pdu.init_msg().proc_code != ASN1_S1AP_ID_PAGING) {
    return false;
  }
  const auto& page = pdu.init_msg().value.paging();
  const auto& identity = page->ue_paging_id.value;
  if (page->cn_domain.value != asn1::s1ap::cn_domain_opts::ps ||
      identity.type().value != asn1::s1ap::ue_paging_id_c::types_opts::s_tmsi ||
      identity.s_tmsi().mmec.to_number() != ue.guti.guti.mme_code ||
      identity.s_tmsi().m_tmsi.to_number() != ue.guti.guti.m_tmsi) {
    return false;
  }

  uint8_t nas[4] = {(LIBLTE_MME_SECURITY_HDR_TYPE_SERVICE_REQUEST << 4) | LIBLTE_MME_PD_EPS_MOBILITY_MANAGEMENT,
                    static_cast<uint8_t>(ue.uplink_count & 31), 0, 0};
  uint8_t mac[4]{};
  srsran::security_128_eia2(ue.integrity_key + 16, ue.uplink_count++, 0, srsran::SECURITY_DIRECTION_UPLINK, nas, 2, mac);
  std::memcpy(nas + 2, mac + 2, 2);
  pdu.set_init_msg().load_info_obj(ASN1_S1AP_ID_INIT_UE_MSG);
  auto& initial = pdu.init_msg().value.init_ue_msg();
  initial->enb_ue_s1ap_id.value = ++ue.enb_id;
  initial->rrc_establishment_cause.value = asn1::s1ap::rrc_establishment_cause_opts::mt_access;
  set_ue_location(initial);
  initial->s_tmsi_present = true;
  initial->s_tmsi.value.mmec.from_number(ue.guti.guti.mme_code);
  initial->s_tmsi.value.m_tmsi.from_number(ue.guti.guti.m_tmsi);
  initial->nas_pdu.value.resize(sizeof(nas));
  std::memcpy(initial->nas_pdu.value.data(), nas, sizeof(nas));
  if (!send_ue_s1(client, pdu) || !receive_s1(transport, client, pdu) ||
      pdu.type().value != s1ap_pdu_c::types_opts::init_msg || pdu.init_msg().proc_code != ASN1_S1AP_ID_INIT_CONTEXT_SETUP) {
    return false;
  }
  const auto& setup = pdu.init_msg().value.init_context_setup_request();
  const auto& list = setup->erab_to_be_setup_list_ctxt_su_req.value;
  if (list.size() != 1 || list[0]->erab_to_be_setup_item_ctxt_su_req().gtp_teid.to_number() != ue.uplink_teid) {
    return false;
  }
  ue.mme_id = setup->mme_ue_s1ap_id.value.value;
  pdu.set_successful_outcome().load_info_obj(ASN1_S1AP_ID_INIT_CONTEXT_SETUP);
  auto& response = pdu.successful_outcome().value.init_context_setup_resp();
  response->mme_ue_s1ap_id.value = ue.mme_id;
  response->enb_ue_s1ap_id.value = ue.enb_id;
  auto& erabs = response->erab_setup_list_ctxt_su_res.value;
  erabs.resize(1);
  erabs[0].load_info_obj(ASN1_S1AP_ID_ERAB_SETUP_ITEM_CTXT_SU_RES);
  auto& confirmed = erabs[0]->erab_setup_item_ctxt_su_res();
  confirmed.erab_id = srsepc::data_bearer_id;
  confirmed.transport_layer_address.from_number(lab_enb_ip, 32);
  confirmed.gtp_teid.from_number(lab_enb_teid + ue.enb_id - 1);
  return send_ue_s1(client, pdu);
}

bool verify_sms(srsran::windows_sctp_udp& transport,
                struct socket* client,
                fixture_ue& first,
                uint16_t port,
                ims_mode mode,
                bool lab_combined,
                bool chat)
{
  fixture_ue second{"901700000000002", 2, 3};
  fixture_ue voice{"901700000000003", 3, 4, true};
  const bool ims = mode != ims_mode::none;
  second.expect_ims_vops = chat;
  voice.expect_ims_vops = chat || ims;
  if (!verify_attach(transport, client, second, true) ||
      !check(verify_attach(transport, client, voice, true), "Keep a voice-centric UE attached without offering SMS-only") ||
      (!ims && !verify_additional_pdn(transport, client, voice)) || !verify_periodic_tau(transport, client, voice) ||
      (ims && !verify_ims_pdn(transport, client, voice, mode))) {
    return false;
  }

  sms::user_data pc_text;
  if (!check(sms::encode_text("PC test", pc_text) && submit_pc_sms(port) &&
                 acknowledge(transport, client, first, pc_text.data,
                             chat ? sms::bytes{8, 0x81, 0x90, 0x50, 0x91, 0x54} : sms::bytes{}),
             "Deliver a PC SMS and complete the phone acknowledgement")) {
    return false;
  }
  if (lab_combined &&
      !check(release_fixture_connection(transport, client, voice) && submit_pc_sms(port, "203") &&
                 resume_from_sms_paging(transport, client, voice) && acknowledge(transport, client, voice, pc_text.data) &&
                 verify_bearer_data(voice),
             "Deliver SMS to the idle voice-centric UE on combined attach and recover the same data tunnel")) {
    return false;
  }

  const sms::bytes tp_submit{1, 0, 3, 0x81, 0x02, 0xF2, 0, 8, 2, 0, 'B'}; // Number 202.
  constexpr uint8_t reference = 0x2a;
  sms::bytes rp{0, reference, 0, 3, 0x81, 0x01, 0xF0, static_cast<uint8_t>(tp_submit.size())};
  rp.insert(rp.end(), tp_submit.begin(), tp_submit.end());
  sms::cp_message cp;
  if (!check(send_sms_nas(client, first, sms::encode_cp(3, sms::cp_message::type::data, rp)) &&
                   read_sms_nas(transport, client, first, cp) && cp.kind == sms::cp_message::type::ack &&
                   read_sms_nas(transport, client, first, cp) && cp.kind == sms::cp_message::type::data &&
                   cp.body == sms::bytes{3, reference} &&
                   send_sms_nas(client, first, sms::encode_cp(3, sms::cp_message::type::ack)) &&
                   acknowledge(transport, client, second, {0, 'B'}),
               "Route a protected SMS from the first to the second subscriber")) return false;
  if (!chat) return true;

  const sms::bytes alert_origin{3, 0x81, 0x18, 0xF1};
  if (!check(submit_pc_sms(port, "!201") && acknowledge(transport, client, first, pc_text.data, alert_origin) &&
                 submit_pc_sms(port, "!202") && acknowledge(transport, client, second, pc_text.data, alert_origin),
             "Deliver a local 811 broadcast to two selected phones")) return false;

  constexpr uint8_t chat_reference = 0x2b;
  const sms::bytes tp_pc{1, 0, 8, 0x81, 0x90, 0x50, 0x91, 0x54, 0, 0, 2, 0xc8, 0x34}; // GSM-7 “Hi”.
  sms::bytes rp_pc{0, chat_reference, 0, 3, 0x81, 0x01, 0xF0, static_cast<uint8_t>(tp_pc.size())};
  rp_pc.insert(rp_pc.end(), tp_pc.begin(), tp_pc.end());
  return check(send_sms_nas(client, first, sms::encode_cp(4, sms::cp_message::type::data, rp_pc)) &&
                   read_sms_nas(transport, client, first, cp) && cp.kind == sms::cp_message::type::ack &&
                   read_sms_nas(transport, client, first, cp) && cp.kind == sms::cp_message::type::data &&
                   cp.body == sms::bytes{3, chat_reference} &&
                   send_sms_nas(client, first, sms::encode_cp(4, sms::cp_message::type::ack)),
               "Accept GSM-7 from the handset to PC number 09051945");
}

bool verify_s1(const char* mme_address, uint16_t sms_port, ims_mode mode, bool lab_combined, bool chat)
{
  srsran::windows_sctp_udp transport;
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (!check(transport.open(local) == 0, "Bind loopback UDP test socket")) {
    return false;
  }

  std::unique_ptr<struct socket, decltype(&usrsctp_close)> client(
      usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, nullptr, nullptr, 0, nullptr), usrsctp_close);
  sockaddr_in target{};
  target.sin_family = AF_INET;
  target.sin_port   = htons(srsran::sctp_udp_port);
  if (!check(client && inet_pton(AF_INET, mme_address, &target.sin_addr) == 1, "Create SCTP test socket")) {
    return false;
  }

  sockaddr_conn destination{};
  destination.sconn_family = AF_CONN;
  destination.sconn_port = htons(36412);
  destination.sconn_addr = transport.register_peer(target);
  const int enable = 1;
  if (!check(usrsctp_set_non_blocking(client.get(), 1) == 0 &&
                 usrsctp_setsockopt(client.get(), IPPROTO_SCTP, SCTP_NODELAY, &enable, sizeof(enable)) == 0 &&
                 usrsctp_setsockopt(client.get(), IPPROTO_SCTP, SCTP_RECVRCVINFO, &enable, sizeof(enable)) == 0,
             "Configure S1AP receive metadata")) {
    return false;
  }
  if (!check(usrsctp_connect(client.get(), reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) == 0 ||
                 errno == EINPROGRESS || errno == EWOULDBLOCK,
             "Initiate SCTP association with the running MME")) {
    return false;
  }

  const auto deadline = steady_clock::now() + seconds(8);
  sctp_status status{};
  socklen_t status_size = sizeof(status);
  while (steady_clock::now() < deadline) {
    transport.poll();
    if (usrsctp_getsockopt(client.get(), IPPROTO_SCTP, SCTP_STATUS, &status, &status_size) == 0 &&
        status.sstat_state == SCTP_ESTABLISHED) {
      break;
    }
    std::this_thread::sleep_for(milliseconds(20));
  }
  if (!check(status.sstat_state == SCTP_ESTABLISHED, "SCTP association established")) {
    return false;
  }

  const auto& request = epc_test::s1_setup_request;
  s1ap_pdu_c pdu;
  fixture_ue primary{"901700000000001", 1, 2};
  primary.expect_ims_vops = chat;
  return check(send_s1(client.get(), request, sizeof(request), 0) && receive_s1(transport, client.get(), pdu) &&
                   pdu.type().value == s1ap_pdu_c::types_opts::successful_outcome &&
                   pdu.successful_outcome().proc_code == ASN1_S1AP_ID_S1_SETUP,
               "Decode S1 Setup Response from srsepc.exe") &&
         verify_attach(transport, client.get(), primary, sms_port != 0) &&
         (sms_port == 0 || verify_sms(transport, client.get(), primary, sms_port, mode, lab_combined, chat));
}

} // namespace

int main(int argc, char** argv)
{
  if (argc < 2 || argc > 6) {
    std::fprintf(stderr, "Usage: %s <MME IPv4 address> [SMS port [ims|ims-sip|ims-ipsec|ims-ring|ims-answer] [lab-combined] [chat]]\n", argv[0]);
    return 2;
  }
  char* end = nullptr;
  const long port = argc >= 3 ? std::strtol(argv[2], &end, 10) : 0;
  if (argc >= 3 && (*end != '\0' || port <= 0 || port > 65535)) {
    return 2;
  }
  ims_mode mode = ims_mode::none;
  bool lab_combined = false;
  bool chat = false;
  for (int i = 3; i < argc; ++i) {
    if (std::strcmp(argv[i], "ims") == 0) {
      mode = ims_mode::pdn;
    } else if (std::strcmp(argv[i], "ims-sip") == 0) {
      mode = ims_mode::udp_register;
    } else if (std::strcmp(argv[i], "ims-ipsec") == 0) {
      mode = ims_mode::ipsec_register;
    } else if (std::strcmp(argv[i], "ims-ring") == 0) {
      mode = ims_mode::ring_cancel;
    } else if (std::strcmp(argv[i], "ims-answer") == 0) {
      mode = ims_mode::ring_answer;
    } else if (std::strcmp(argv[i], "lab-combined") == 0) {
      lab_combined = true;
    } else if (std::strcmp(argv[i], "chat") == 0) {
      chat = true;
      fixture_subnet = "10.0.1.";
    } else {
      return 2;
    }
  }
  WSADATA winsock{};
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
    return 1;
  }
  const bool passed = verify_s1(argv[1], static_cast<uint16_t>(port), mode, lab_combined, chat);
  WSACleanup();
  return passed ? 0 : 1;
}

// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/sms_service.h"
#include "srsepc/hdr/mme/s1ap.h"
#include "srsran/adt/scope_exit.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <inttypes.h>
#include <iterator>
#include <mbedtls/version.h>
#include <mbedtls/sha256.h>
#ifndef _WIN32
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace srsepc {
namespace {

using socket_type = sms_service::socket_type;

void close_socket(socket_type fd)
{
#ifdef _WIN32
  closesocket(fd);
#else
  close(fd);
#endif
}

sockaddr_in loopback(uint16_t port)
{
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(port);
  return address;
}

constexpr unsigned max_queued_per_recipient = 16;
constexpr auto ttl = std::chrono::minutes(5);
constexpr auto retry_wait = std::chrono::seconds(30);
constexpr auto submit_window = std::chrono::minutes(2);
constexpr auto page_interval = std::chrono::seconds(15);
constexpr unsigned max_transmissions = 3;
constexpr uint8_t unassigned_number = 1;
constexpr uint8_t temporary_failure = 41;
constexpr uint8_t invalid_sms = 95;

} // namespace

sms_service::~sms_service()
{
  stop();
}

bool sms_service::start(const sms_args& options)
{
  if (options.port == 0 && options.subscribers.empty()) {
    return true;
  }
  config = options;
  config.pc_number = sms::normalize_number(options.pc_number);
  config.alert_number = sms::normalize_number(options.alert_number);
  config.service_centre = sms::normalize_number(options.service_centre);
  if (config.port == 0 || config.subscribers.empty() || config.pc_number.empty() || config.service_centre.empty()) {
    logger.error("SMS needs subscribers, a local port, and valid service numbers");
    return false;
  }
  if ((!options.alert_number.empty() && config.alert_number.empty()) || config.pc_number == config.alert_number) {
    logger.error("Invalid lab broadcast number");
    return false;
  }
  std::ifstream file(config.subscribers);
  if (!file) {
    logger.error("Could not read SMS subscriber mapping");
    return false;
  }
  std::string row;
  unsigned line = 0;
  while (std::getline(file, row)) {
    ++line;
    if (!row.empty() && row.back() == '\r') {
      row.pop_back();
    }
    if (row.empty() || row.front() == '#') {
      continue;
    }
    const auto separator = row.find(',');
    const auto number = separator == 15 ? sms::normalize_number(row.substr(separator + 1)) : std::string{};
    const auto identity = row.substr(0, separator);
    if (number.empty() || number == config.pc_number || number == config.alert_number ||
        identity.find_first_not_of("0123456789") != std::string::npos) {
      logger.error("Invalid SMS subscriber mapping at line %u", line);
      return false;
    }
    const uint64_t imsi = std::strtoull(identity.c_str(), nullptr, 10);
    if (imsi == 0 || !numbers.emplace(imsi, number).second || !subscribers.emplace(number, imsi).second ||
        numbers.size() > 256) {
      logger.error("Duplicate or invalid SMS subscriber mapping at line %u", line);
      return false;
    }
  }
  if (subscribers.empty() || file.bad()) {
    logger.error("No usable SMS subscribers");
    return false;
  }

  socket_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (socket_ == invalid_socket) {
    return false;
  }
  const auto endpoint = loopback(config.port);
  if (::bind(socket_, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) != 0) {
    logger.error("Could not bind SMS control socket on loopback port %u", config.port);
    stop();
    return false;
  }
  logger.info("Local SMS enabled for %zu subscriber(s), port %u", subscribers.size(), config.port);
  return true;
}

void sms_service::stop()
{
  if (socket_ != invalid_socket) {
    close_socket(socket_);
    socket_ = invalid_socket;
  }
  numbers.clear();
  subscribers.clear();
  inbox.clear();
  active_deliveries.clear();
  submitted.clear();
  fragments.clear();
  next_page.clear();
}

bool sms_service::record_chat(const std::string& origin, const std::string& destination, const std::string& text)
{
  if (config.chat_history.empty()) return false;
  const auto timestamp = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::string row = "\n" + std::to_string(timestamp) + '\t' + origin + '\t' + destination + '\t';
  constexpr char hex[] = "0123456789abcdef";
  for (const unsigned char ch : text) {
    row.push_back(hex[ch >> 4]);
    row.push_back(hex[ch & 15]);
  }
  row.push_back('\n');
  std::ofstream file(config.chat_history, std::ios::binary | std::ios::app);
  file.write(row.data(), row.size());
  file.close();
  if (!file) logger.error("Could not save the PC chat history");
  return bool(file);
}

bool sms_service::receive_for_pc(uint64_t imsi, const std::string& origin, sms::text_part part)
{
  if (config.chat_history.empty() || part.total > 16) return false;
  if (part.total == 1) return record_chat(origin, config.pc_number, part.text);

  const auto key = std::make_pair(imsi, part.reference);
  auto pending = fragments.find(key);
  if (pending == fragments.end()) {
    if (fragments.size() >= 256) return false;
    pending = fragments.emplace(key, multipart{std::vector<std::string>(part.total), clock::now() + ttl}).first;
  }
  auto& parts = pending->second.parts;
  if (parts.size() != part.total) return false;
  parts[part.index - 1] = std::move(part.text);
  if (std::any_of(parts.begin(), parts.end(), [](const std::string& chunk) { return chunk.empty(); })) return true;
  std::string full;
  for (const auto& chunk : parts) full += chunk;
  if (!record_chat(origin, config.pc_number, full)) return false;
  fragments.erase(pending);
  return true;
}

bool sms_service::queue(const std::string& origin, const std::string& destination, sms::user_data payload,
                        const std::string* chat_text)
{
  const auto target = subscribers.find(destination);
  if (target == subscribers.end()) {
    return false;
  }
  auto& messages = inbox[target->second];
  if (messages.size() >= max_queued_per_recipient) {
    return false;
  }
  if (chat_text && !config.chat_history.empty() && !record_chat(origin, destination, *chat_text)) return false;
  const auto expiry = chat_text ? clock::now() + ttl : clock::time_point::max();
  messages.push_back({next_id++, origin, std::move(payload), expiry});
  logger.info("SMS %" PRIu64 " queued for %s", messages.back().id, destination.c_str());
  return true;
}

void sms_service::read_command()
{
  std::array<char, 320> request;
  sockaddr_in peer{};
#ifdef _WIN32
  int size = sizeof(peer);
#else
  socklen_t size = sizeof(peer);
#endif
  const int count = recvfrom(socket_, request.data(), request.size(), 0, reinterpret_cast<sockaddr*>(&peer), &size);
  if (count <= 0 || peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
    return;
  }
  std::string response = "ERROR expected recipient and one UTF-8 message";
  if (static_cast<size_t>(count) < request.size()) {
    const std::string command(request.data(), count);
    const auto split = command.find('\n');
    const bool alert = command.front() == '!';
    const size_t start = alert ? 1 : 0;
    const auto number = split == std::string::npos || split <= start ? std::string{} :
                        sms::normalize_number(command.substr(start, split - start));
    sms::user_data payload;
    if (!number.empty() && (!alert || !config.alert_number.empty())) {
      const auto text = command.substr(split + 1);
      if (sms::encode_text(text, payload)) {
        response = queue(alert ? config.alert_number : config.pc_number, number, std::move(payload), &text) ?
                       "OK queued" : "ERROR recipient or chat storage unavailable";
      }
    }
  }
  sendto(socket_, response.data(), response.size(), 0, reinterpret_cast<const sockaddr*>(&peer), size);
}

void sms_service::poll(s1ap& connection)
{
  const auto now = clock::now();
  for (auto item = submitted.begin(); item != submitted.end();) {
    item = item->second.expires <= now ? submitted.erase(item) : std::next(item);
  }
  for (auto item = fragments.begin(); item != fragments.end();) {
    item = item->second.expires <= now ? fragments.erase(item) : std::next(item);
  }
  for (auto item = inbox.begin(); item != inbox.end();) {
    auto& messages = item->second;
    for (auto message = messages.begin(); message != messages.end();) {
      if (message->expires > now) {
        ++message;
        continue;
      }
      logger.warning("SMS %" PRIu64 " expired before acknowledgement", message->id);
      if (message == messages.begin()) active_deliveries.erase(item->first);
      message = messages.erase(message);
    }
    if (!messages.empty()) {
      deliver(connection, item->first, messages, now);
    }
    if (messages.empty()) {
      next_page.erase(item->first);
      item = inbox.erase(item);
    } else {
      ++item;
    }
  }
}

void sms_service::deliver(s1ap& connection, uint64_t recipient, std::deque<parcel>& messages, clock::time_point now)
{
  auto* subscriber = connection.find_nas_ctx_from_imsi(recipient);
  if (subscriber == nullptr || subscriber->m_emm_ctx.state != EMM_STATE_REGISTERED || !subscriber->supports_sms()) {
    return;
  }
  if (subscriber->m_ecm_ctx.state != ECM_STATE_CONNECTED) {
    auto& page = next_page[recipient];
    if (now >= page) {
      page = now + page_interval;
      connection.send_sms_paging(recipient);
    }
    return;
  }

  auto previous = active_deliveries.find(recipient);
  if (previous != active_deliveries.end()) {
    auto& attempt = previous->second;
    if (attempt.retry > now) {
      return;
    }
    if (attempt.attempts >= max_transmissions) {
      logger.warning("SMS %" PRIu64 " still awaiting phone acknowledgement", attempt.id);
      attempt.retry = now + submit_window;
      attempt.attempts = 0;
      return;
    }
    attempt.retry = now + retry_wait;
    if (subscriber->send_sms_nas(attempt.frame)) {
      ++attempt.attempts;
      logger.info("SMS %" PRIu64 " retransmitted", attempt.id);
    }
    return;
  }

  const auto& item = messages.front();
  const auto tpdu = sms::encode_deliver(item.origin, item.payload, std::chrono::system_clock::now());
  const auto reference = next_reference++;
  const auto transaction = static_cast<uint8_t>(reference % 7);
  auto frame = sms::encode_cp(transaction, sms::cp_message::type::data,
                             sms::encode_rp_mt(reference, config.service_centre, tpdu));
  if (frame.empty()) {
    logger.error("Could not encode SMS %" PRIu64, item.id);
    messages.pop_front();
    return;
  }
  const bool sent = subscriber->send_sms_nas(frame);
  active_deliveries.emplace(recipient, delivery{item.id, transaction, reference, std::move(frame), now + retry_wait, sent ? 1U : 0U});
  if (sent) {
    logger.info("SMS %" PRIu64 " sent to the phone", item.id);
  }
}

bool sms_service::receive(nas& subscriber, const sms::bytes& payload)
{
  const auto imsi = subscriber.m_emm_ctx.imsi;
  const auto origin = numbers.find(imsi);
  sms::cp_message cp;
  if (origin == numbers.end() || !sms::decode_cp(payload, cp)) {
    return false;
  }
  if (cp.kind == sms::cp_message::type::ack) {
    return true;
  }
  if (cp.kind == sms::cp_message::type::error) {
    auto pending = active_deliveries.find(imsi);
    if (pending != active_deliveries.end() && (pending->second.transaction ^ 8) == cp.transaction) {
      logger.warning("SMS %" PRIu64 " rejected at the CP layer", pending->second.id);
      inbox.at(imsi).pop_front();
      active_deliveries.erase(pending);
    }
    return true;
  }

  sms::rp_message rp;
  if (!sms::decode_rp(cp.body, rp)) {
    subscriber.send_sms_nas(sms::encode_cp(cp.transaction ^ 8, sms::cp_message::type::error, {invalid_sms}));
    return false;
  }
  const auto reply = static_cast<uint8_t>(cp.transaction ^ 8);
  const bool mobile_originated = (cp.transaction & 8) == 0;
  if (mobile_originated != (rp.kind == sms::rp_message::type::data_mo)) {
    return false;
  }
  if (!subscriber.send_sms_nas(sms::encode_cp(reply, sms::cp_message::type::ack))) {
    return false;
  }
  if (!mobile_originated) {
    auto pending = active_deliveries.find(imsi);
    if (pending != active_deliveries.end() && pending->second.transaction == reply &&
        pending->second.reference == rp.reference) {
      const auto id = pending->second.id;
      if (rp.kind == sms::rp_message::type::ack_mo) {
        logger.info("SMS %" PRIu64 " acknowledged by the phone", id);
      } else {
        logger.warning("SMS %" PRIu64 " rejected by the phone at the RP layer", id);
      }
      inbox.at(imsi).pop_front();
      active_deliveries.erase(pending);
    }
    return true;
  }

  const auto now = clock::now();
  std::array<uint8_t, 32> digest{};
#if MBEDTLS_VERSION_MAJOR >= 3
  const auto hash_status = mbedtls_sha256(rp.tpdu.data(), rp.tpdu.size(), digest.data(), 0);
#else
  const auto hash_status = mbedtls_sha256_ret(rp.tpdu.data(), rp.tpdu.size(), digest.data(), 0);
#endif
  if (hash_status != 0) return false;
  auto prior = submitted.find(imsi);
  if (prior == submitted.end() || prior->second.expires <= now || prior->second.reference != rp.reference ||
      prior->second.digest != digest) {
    sms::submit decoded;
    bool accepted = false;
    uint8_t cause = invalid_sms;
    if (sms::decode_submit(rp.tpdu, decoded)) {
      if (decoded.destination == config.pc_number && !config.chat_history.empty()) {
        sms::text_part part;
        cause = invalid_sms;
        if (sms::decode_text(decoded.payload, part)) {
          cause = temporary_failure;
          accepted = receive_for_pc(imsi, origin->second, std::move(part));
        }
      } else {
        cause = subscribers.count(decoded.destination) != 0 ? temporary_failure : unassigned_number;
        accepted = queue(origin->second, decoded.destination, std::move(decoded.payload));
      }
    }
    submitted[imsi] = {rp.reference, digest, accepted, cause, now + submit_window};
    prior = submitted.find(imsi);
  }
  const auto& result = prior->second;
  return subscriber.send_sms_nas(
      sms::encode_cp(reply, sms::cp_message::type::data, sms::encode_rp_result(rp.reference, result.accepted, result.cause)));
}

int sms_send_cli(int argc, char** argv)
{
  const bool alert = argc == 6 && std::string(argv[5]) == "--alert";
  if (argc != 5 && !alert) {
    std::fputs("Usage: srsepc --sms-send <port> <recipient> <utf8-file> [--alert]\n", stderr);
    return 2;
  }
  char* end = nullptr;
  const long port = std::strtol(argv[2], &end, 10);
  const auto number = sms::normalize_number(argv[3]);
  if (*end != '\0' || port <= 0 || port > 65535 || number.empty()) {
    std::fputs("Use a valid local port and recipient number.\n", stderr);
    return 2;
  }
  std::ifstream file(argv[4], std::ios::binary);
  std::array<char, 281> contents;
  file.read(contents.data(), contents.size());
  if (!file.eof() || file.bad() || file.gcount() == 0) {
    std::fputs("Could not read a single UTF-8 SMS from the file.\n", stderr);
    return 2;
  }
  std::string text(contents.data(), file.gcount());
  if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) {
    text.erase(0, 3);
  }
  const auto end_text = text.find_last_not_of("\r\n");
  text.resize(end_text == std::string::npos ? 0 : end_text + 1);
  sms::user_data payload;
  if (!sms::encode_text(text, payload)) {
    std::fputs("Use 1 to 70 UCS-2 characters in a UTF-8 file.\n", stderr);
    return 2;
  }

#ifdef _WIN32
  WSADATA winsock{};
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
    std::fputs("Could not initialize Winsock.\n", stderr);
    return 1;
  }
  auto cleanup = srsran::make_scope_exit([]() { WSACleanup(); });
#endif
  const auto fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd == sms_service::invalid_socket) {
    return 1;
  }
  auto close_fd = srsran::make_scope_exit([&]() { close_socket(fd); });
  const auto destination = loopback(static_cast<uint16_t>(port));
  const std::string request = (alert ? "!" : "") + number + '\n' + text;
  if (connect(fd, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) != 0 ||
      send(fd, request.data(), request.size(), 0) != static_cast<int>(request.size())) {
    std::fputs("Could not send to the local EPC SMS port.\n", stderr);
    return 1;
  }
  fd_set ready;
  FD_ZERO(&ready);
  FD_SET(fd, &ready);
  timeval timeout{2, 0};
#ifdef _WIN32
  const int selected = select(0, &ready, nullptr, nullptr, &timeout);
#else
  const int selected = select(fd + 1, &ready, nullptr, nullptr, &timeout);
#endif
  std::array<char, 128> response;
  const int length = selected > 0 ? recv(fd, response.data(), response.size(), 0) : 0;
  if (length <= 0) {
    std::fputs("No reply from the local EPC SMS port.\n", stderr);
    return 1;
  }
  const std::string status(response.data(), length);
  std::puts(status.c_str());
  return status == "OK queued" ? 0 : 1;
}

} // namespace srsepc

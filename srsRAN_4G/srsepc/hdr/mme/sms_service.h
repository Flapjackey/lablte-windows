// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_SMS_SERVICE_H
#define SRSEPC_SMS_SERVICE_H

#include "sms_codec.h"
#include "srsran/srslog/srslog.h"
#include "srsran/support/socket_headers.h"
#include <array>
#include <chrono>
#include <deque>
#include <map>
#include <string>

namespace srsepc {

class nas;
class s1ap;

struct sms_args {
  std::string subscribers;
  uint16_t    port = 0;
  bool        lab_combined_attach = false;
  std::string pc_number = "100";
  std::string alert_number;
  std::string chat_history;
  std::string service_centre = "100";
};

class sms_service
{
public:
#ifdef _WIN32
  using socket_type = SOCKET;
  static constexpr socket_type invalid_socket = INVALID_SOCKET;
#else
  using socket_type = int;
  static constexpr socket_type invalid_socket = -1;
#endif

  sms_service() = default;
  ~sms_service();
  sms_service(const sms_service&) = delete;
  sms_service& operator=(const sms_service&) = delete;

  bool start(const sms_args& config);
  void stop();
  socket_type socket_fd() const { return socket_; }
  bool subscribed(uint64_t imsi) const { return numbers.count(imsi) != 0; }
  bool lab_combined_attach_enabled() const { return config.lab_combined_attach; }
  void read_command();
  void poll(s1ap& connection);
  bool receive(nas& subscriber, const sms::bytes& payload);

private:
  using clock = std::chrono::steady_clock;
  struct parcel {
    uint64_t id;
    std::string origin;
    sms::user_data payload;
    clock::time_point expires;
  };
  struct delivery {
    uint64_t id;
    uint8_t transaction;
    uint8_t reference;
    sms::bytes frame;
    clock::time_point retry;
    unsigned attempts;
  };
  struct last_submit {
    uint8_t reference;
    std::array<uint8_t, 32> digest;
    bool accepted;
    uint8_t cause;
    clock::time_point expires;
  };
  struct multipart {
    std::vector<std::string> parts;
    clock::time_point expires;
  };

  bool queue(const std::string& origin, const std::string& destination, sms::user_data payload,
             const std::string* chat_text = nullptr);
  bool record_chat(const std::string& origin, const std::string& destination, const std::string& text);
  bool receive_for_pc(uint64_t imsi, const std::string& origin, sms::text_part part);
  void deliver(s1ap& connection, uint64_t recipient, std::deque<parcel>& messages, clock::time_point now);

  srslog::basic_logger& logger = srslog::fetch_basic_logger("SMS");
  sms_args config;
  socket_type socket_ = invalid_socket;
  std::map<uint64_t, std::string> numbers;
  std::map<std::string, uint64_t> subscribers;
  std::map<uint64_t, std::deque<parcel>> inbox;
  std::map<uint64_t, delivery> active_deliveries;
  std::map<uint64_t, last_submit> submitted;
  std::map<std::pair<uint64_t, uint16_t>, multipart> fragments;
  std::map<uint64_t, clock::time_point> next_page;
  uint64_t next_id = 1;
  uint8_t next_reference = 0;
};

int sms_send_cli(int argc, char** argv);

} // namespace srsepc

#endif

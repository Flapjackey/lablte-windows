#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winscard.h>

#include "card.h"

#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <sstream>
#include <utility>

namespace labsim {
namespace {

const Bytes usim_aid{0xA0, 0, 0, 0, 0x87, 0x10, 0x02};

std::string hex(unsigned value, unsigned width)
{
  char out[16]{};
  std::snprintf(out, sizeof(out), "%0*X", static_cast<int>(width), value);
  return out;
}

void check(LONG status, const char* operation)
{
  if (status != SCARD_S_SUCCESS) {
    throw CardError(std::string(operation) + " (PC/SC " + hex(static_cast<unsigned>(status), 8) + ")");
  }
}

struct Response {
  Bytes data;
  unsigned status = 0;
  bool ok() const { return status == 0x9000; }
};

class Session {
public:
  Session() = default;
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  ~Session()
  {
    if (transaction) {
      SCardEndTransaction(card, SCARD_RESET_CARD);
    }
    if (card) {
      SCardDisconnect(card, SCARD_LEAVE_CARD);
    }
    if (context) {
      SCardReleaseContext(context);
    }
  }

  void open()
  {
    check(SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, &context), "Open smart card service");
    DWORD count = 0;
    check(SCardListReadersW(context, nullptr, nullptr, &count), "Find USB card readers");
    std::vector<wchar_t> names(count);
    check(SCardListReadersW(context, nullptr, names.data(), &count), "Read USB card readers");
    std::vector<SCARD_READERSTATEW> states;
    const wchar_t* end = names.data() + count;
    for (const wchar_t* p = names.data(); p < end && *p; p += std::wcslen(p) + 1) {
      SCARD_READERSTATEW state{};
      state.szReader = p;
      states.push_back(state);
    }
    if (states.empty()) {
      throw CardError("No USB card reader found.");
    }
    check(SCardGetStatusChangeW(context, 0, states.data(), static_cast<DWORD>(states.size())), "Check card presence");
    const wchar_t* selected = nullptr;
    for (const auto& state : states) {
      if ((state.dwEventState & SCARD_STATE_PRESENT) && !(state.dwEventState & SCARD_STATE_MUTE)) {
        if (selected) {
          throw CardError("More than one smart card is present. Leave one engineering SIM in a reader.");
        }
        selected = state.szReader;
      }
    }
    if (!selected) {
      throw CardError("Insert the engineering SIM into the USB reader.");
    }
    DWORD active_protocol = 0;
    check(SCardConnectW(context, selected, SCARD_SHARE_EXCLUSIVE, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                        &card, &active_protocol), "Connect to the SIM (close other SIM editors if busy)");
    protocol = {active_protocol, sizeof(protocol)};
    check(SCardBeginTransaction(card), "Start card session");
    transaction = true;
  }

  void open_application_channel()
  {
    const auto opened = send({0x00, 0x70, 0x00, 0x00, 0x01});
    if (opened.ok() && opened.data.size() == 1 && opened.data[0] >= 1 && opened.data[0] <= 19) {
      channel = opened.data[0];
    }
  }

  Response select_aid(const Bytes& aid) const
  {
    Bytes command{0x00, 0xA4, 0x04, 0x04, static_cast<std::uint8_t>(aid.size())};
    command.insert(command.end(), aid.begin(), aid.end());
    if (protocol.dwProtocol == SCARD_PROTOCOL_T1) {
      command.push_back(0);
    }
    return send(command);
  }

  Response select_file(unsigned id) const
  {
    Bytes command{0x00, 0xA4, 0x00, 0x04, 2, static_cast<std::uint8_t>(id >> 8), static_cast<std::uint8_t>(id)};
    if (protocol.dwProtocol == SCARD_PROTOCOL_T1) command.push_back(0);
    return send(std::move(command));
  }

  Response send(Bytes command, bool secret = false) const
  {
    struct WipeOnExit {
      Bytes& command;
      bool secret;
      ~WipeOnExit() { if (secret) SecureZeroMemory(command.data(), command.size()); }
    } wipe{command, secret};

    const auto cla = static_cast<std::uint8_t>(channel <= 3 ? command[0] | channel :
                                               (command[0] & 0x80) | 0x40 | (channel - 4));
    command[0] = cla;
    Response out;
    for (int attempt = 0; attempt < 12; ++attempt) {
      std::array<std::uint8_t, 4096> incoming{};
      DWORD n = incoming.size();
      check(SCardTransmit(card, &protocol, command.data(), static_cast<DWORD>(command.size()), nullptr,
                          incoming.data(), &n), "Exchange command with SIM");
      if (n < 2) {
        throw CardError("SIM response lacks a status word.");
      }
      const auto hi = incoming[n - 2];
      const auto lo = incoming[n - 1];
      if (!secret && hi == 0x6C && command.size() == 5) {
        command[4] = lo;
        continue;
      }
      out.data.insert(out.data.end(), incoming.begin(), incoming.begin() + n - 2);
      if (hi == 0x61 || hi == 0x9F) {
        if (secret) {
          SecureZeroMemory(command.data(), command.size());
        }
        command = {static_cast<std::uint8_t>(cla & 0x7F), 0xC0, 0, 0, lo};
        continue;
      }
      out.status = (hi << 8) | lo;
      return out;
    }
    throw CardError("SIM response chaining exceeded the limit.");
  }

private:
  SCARDCONTEXT context = 0;
  SCARDHANDLE card = 0;
  SCARD_IO_REQUEST protocol{};
  bool transaction = false;
  std::uint8_t channel = 0;
};

Bytes read_card_id(const Session& session)
{
  if (!session.select_file(0x3F00).ok() || !session.select_file(0x2FE2).ok()) {
    return {};
  }
  auto result = session.send({0x00, 0xB0, 0, 0, 10});
  return result.ok() && result.data.size() == 10 ? std::move(result.data) : Bytes{};
}

bool spn_char(unsigned ch)
{
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
         ch == ' ' || ch == '-' || ch == '.';
}

Response read_spn(const Session& session)
{
  auto selected = session.select_aid(usim_aid);
  if (!selected.ok()) {
    return selected;
  }
  selected = session.select_file(0x6F46);
  return selected.ok() ? session.send({0x00, 0xB0, 0, 0, 17}) : selected;
}

std::string read_imsi(const Session& session)
{
  if (!session.select_aid(usim_aid).ok() || !session.select_file(0x6F07).ok()) {
    return {};
  }
  const auto response = session.send({0x00, 0xB0, 0, 0, 9});
  const auto& bytes = response.data;
  if (!response.ok() || bytes.size() != 9 || bytes[0] != 8 || (bytes[1] & 0xF) != 9) {
    return {};
  }
  std::string imsi;
  auto append_digit = [&](unsigned digit) {
    if (digit > 9) return false;
    imsi += static_cast<char>('0' + digit);
    return true;
  };
  if (!append_digit(bytes[1] >> 4)) return {};
  for (std::size_t n = 2; n < bytes.size(); ++n) {
    if (!append_digit(bytes[n] & 0xF) || !append_digit(bytes[n] >> 4)) return {};
  }
  return imsi;
}

void read_directory(const Session& session, CardInfo& info)
{
  if (!session.select_file(0x3F00).ok()) {
    return;
  }
  const auto selected = session.select_file(0x2F00);
  info.directory_status = selected.status;
  if (!selected.ok()) {
    return;
  }
  for (std::uint8_t record = 1; record <= 32; ++record) {
    const auto response = session.send({0x00, 0xB2, record, 0x04, 0});
    if (!response.ok()) {
      if (record == 1) info.directory_status = response.status;
      break;
    }
    const auto& data = response.data;
    if (data.size() < 2 || data[0] != 0x61 || data[1] > data.size() - 2) {
      continue;
    }
    const std::size_t end = data[1] + 2;
    for (std::size_t pos = 2; pos + 2 <= end;) {
      const auto tag = data[pos++];
      const auto len = data[pos++];
      if (len > end - pos) break;
      if (tag == 0x4F && len >= 5 && len <= 16) {
        std::string aid;
        for (std::size_t n = 0; n < len; ++n) aid += hex(data[pos + n], 2);
        info.directory_aids.push_back(std::move(aid));
      }
      pos += len;
    }
  }
}

void inspect_card_manager(const Session& session, CardInfo& info)
{
  auto selected = session.send({0x00, 0xA4, 0x04, 0x00, 0x00});
  if (!selected.ok()) {
    selected = session.select_aid({0xA0, 0, 0, 0x01, 0x51, 0, 0, 0});
    if (!selected.ok()) {
      selected = session.select_aid({0xA0, 0, 0, 0, 0x03, 0, 0, 0});
    }
  }
  info.card_manager_status = selected.status;
  if (selected.ok()) {
    const auto recognition = session.send({0x80, 0xCA, 0x00, 0x66, 0});
    info.recognition_status = recognition.status;
    info.globalplatform_recognition_tag = recognition.ok() && !recognition.data.empty() && recognition.data[0] == 0x66;
    info.cplc_status = session.send({0x80, 0xCA, 0x9F, 0x7F, 0}).status;
  }
}

unsigned hex_digit(wchar_t value)
{
  if (value >= L'0' && value <= L'9') return value - L'0';
  if (value >= L'A' && value <= L'F') return value - L'A' + 10;
  if (value >= L'a' && value <= L'f') return value - L'a' + 10;
  throw CardError("ADM1 must contain exactly 16 hexadecimal digits.");
}

} // namespace

CardInfo inspect()
{
  Session session;
  session.open();
  CardInfo info;
  inspect_card_manager(session, info);
  info.card_id = read_card_id(session);
  read_directory(session, info);
  session.open_application_channel();
  const std::pair<const char*, Bytes> aids[] = {
      {"USIM", usim_aid},
      {"ISIM", {0xA0, 0, 0, 0, 0x87, 0x10, 0x04}},
      {"ARA-D", {0xA0, 0, 0, 0x01, 0x51, 0x44, 0x41, 0x43, 0}},
      {"ARA-M", {0xA0, 0, 0, 0x01, 0x51, 0x41, 0x43, 0x4C, 0}},
      {"PKCS#15", {0xA0, 0, 0, 0, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35}},
  };
  for (const auto& [name, aid] : aids) {
    info.applications.push_back({name, session.select_aid(aid).status});
  }
  info.imsi = read_imsi(session);
  const auto result = read_spn(session);
  info.spn_status = result.status;
  info.spn_readable = result.ok() && result.data.size() == info.spn_bytes.size();
  if (info.spn_readable) {
    std::copy(result.data.begin(), result.data.end(), info.spn_bytes.begin());
    const auto first = result.data.begin() + 1;
    const auto padding = std::find(first, result.data.end(), 0xFF);
    const bool simple = std::all_of(first, padding, spn_char) &&
                        std::all_of(padding, result.data.end(), [](auto c) { return c == 0xFF; });
    info.spn = simple ? std::string(first, padding) : "[Other SIM text encoding]";
    // VERIFY without a data field queries the counter. No ADM credential is sent.
    info.adm_status = session.send({0x00, 0x20, 0, 0x0A}).status;
    info.spn_editable = simple && !info.card_id.empty() && info.adm_status != 0x63C0 && info.adm_status != 0x6983;
  }
  return info;
}

Spn encode_spn(const std::string& name, std::uint8_t display_flags)
{
  if (name.empty() || name.size() > 16 || !std::all_of(name.begin(), name.end(), spn_char)) {
    throw CardError("Use 1 to 16 characters: A-Z, a-z, 0-9, space, hyphen or period.");
  }
  Spn bytes;
  bytes.fill(0xFF);
  bytes[0] = display_flags;
  std::copy(name.begin(), name.end(), bytes.begin() + 1);
  return bytes;
}

void save_spn(const CardInfo& original, const std::string& name, const wchar_t* adm_hex)
{
  if (!original.spn_editable || !adm_hex || std::wcslen(adm_hex) != 16) {
    throw CardError("Read an editable SIM and enter its 16 hexadecimal ADM1 digits.");
  }
  const auto desired = encode_spn(name, original.spn_bytes[0]);
  if (desired == original.spn_bytes) return;

  Session session;
  session.open();
  if (read_card_id(session) != original.card_id) {
    throw CardError("The card changed. Read it again before writing.");
  }
  // Use the basic channel for ADM1 verification and the associated file update.
  const auto current = read_spn(session);
  if (!current.ok() || current.data.size() != original.spn_bytes.size() ||
      !std::equal(current.data.begin(), current.data.end(), original.spn_bytes.begin())) {
    throw CardError("SPN changed since the last read. Read the SIM again.");
  }
  const auto adm_status = session.send({0x00, 0x20, 0, 0x0A}).status;
  if (adm_status == 0x63C0 || adm_status == 0x6983) {
    throw CardError("ADM1 is blocked on this SIM.");
  }
  for (int pos = 0; pos < 16; ++pos) hex_digit(adm_hex[pos]);
  Bytes verify{0x00, 0x20, 0, 0x0A, 8, 0, 0, 0, 0, 0, 0, 0, 0};
  for (int index = 0; index < 8; ++index) {
    verify[5 + index] = static_cast<std::uint8_t>((hex_digit(adm_hex[2 * index]) << 4) | hex_digit(adm_hex[2 * index + 1]));
  }
  const auto verified = session.send(std::move(verify), true);
  if (!verified.ok()) {
    throw CardError("ADM1 rejected (" + hex(verified.status, 4) + "). Check the reference and key with the card supplier before retrying.");
  }
  Bytes update{0x00, 0xD6, 0, 0, static_cast<std::uint8_t>(desired.size())};
  update.insert(update.end(), desired.begin(), desired.end());
  try {
    const auto written = session.send(std::move(update));
    const auto readback = session.send({0x00, 0xB0, 0, 0, static_cast<std::uint8_t>(desired.size())});
    if (readback.ok() && readback.data == Bytes(desired.begin(), desired.end())) return;
    if (readback.ok() && readback.data == current.data) {
      throw CardError("SPN remains unchanged. Update status " + hex(written.status, 4) + ".");
    }
  } catch (const CardError& error) {
    throw CardError(std::string(error.what()) + " Read the SIM again before another write.");
  }
  throw CardError("Could not verify the new SPN. Read the SIM again before another write.");
}

std::string report(const CardInfo& card)
{
  std::ostringstream out;
  for (const auto& app : card.applications) {
    out << app.name << ": " << (app.select_status == 0x9000 ? "available" :
                                   app.select_status == 0x6A82 ? "not found" : "not confirmed")
        << " (" << hex(app.select_status, 4) << ")\n";
  }
  out << "\nEF.DIR (" << hex(card.directory_status, 4) << ")\n";
  for (const auto& aid : card.directory_aids) out << "  " << aid << "\n";
  out << "\nCard Manager SELECT: " << hex(card.card_manager_status, 4) << "\n";
  if (card.card_manager_status == 0x9000) {
    out << "GlobalPlatform recognition: " << (card.globalplatform_recognition_tag ? "present" : "not confirmed")
        << " (" << hex(card.recognition_status, 4) << ")\n"
        << "CPLC: " << hex(card.cplc_status, 4) << "\n";
  }
  out << "\nUSIM service provider name: " << (card.spn_readable ? card.spn : "unavailable")
      << " (" << hex(card.spn_status, 4) << ")\n";
  if ((card.adm_status & 0xFFF0) == 0x63C0) {
    out << "ADM1 attempts remaining: " << (card.adm_status & 0x0F) << "\n";
  } else if (card.adm_status != 0) {
    out << "ADM1 status query: " << hex(card.adm_status, 4) << "\n";
  }
  out << "SPN editor: " << (card.spn_editable ? "available with ADM1" : "unavailable") << "\n";
  return out.str();
}

} // namespace labsim

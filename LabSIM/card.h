#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace labsim {

using Bytes = std::vector<std::uint8_t>;
using Spn = std::array<std::uint8_t, 17>;

struct AppInfo {
  std::string name;
  unsigned select_status;
};

struct CardInfo {
  std::vector<AppInfo> applications;
  std::vector<std::string> directory_aids;
  unsigned directory_status = 0;
  unsigned card_manager_status = 0;
  unsigned cplc_status = 0;
  unsigned recognition_status = 0;
  bool globalplatform_recognition_tag = false;
  std::string spn;
  std::string imsi;
  bool spn_readable = false;
  bool spn_editable = false;
  unsigned spn_status = 0;
  unsigned adm_status = 0;

  // Used to detect card swaps and external edits. Never shown or exported.
  Bytes card_id;
  Spn spn_bytes{};
};

struct CardError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

CardInfo inspect();
Spn encode_spn(const std::string& name, std::uint8_t display_flags);
void save_spn(const CardInfo& original, const std::string& name, const wchar_t* adm_hex);
std::string report(const CardInfo& card);

} // namespace labsim

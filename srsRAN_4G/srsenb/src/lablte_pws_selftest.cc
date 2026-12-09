// SPDX-License-Identifier: AGPL-3.0-or-later
// Offline codec, queue, buffer and metadata checks. No RF, sockets or device access.
#include "srsenb/hdr/cbs_encoding/cbs_encoder.h"
#include "srsenb/hdr/stack/mac/sched_interface.h"
#include "srsenb/hdr/stack/rrc/packed_sib_buffer.h"
#include "srsran/asn1/rrc.h"
#include "srsran/asn1/asn1_utils.h"
#include "lablte_pws_model.h"
#include <algorithm>
#include <codecvt>
#include <locale>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace asn1;
using namespace asn1::rrc;
void require(bool ok, const char* reason) { if (!ok) throw std::runtime_error(reason); }

// Decode the UCS-2 pages independently, including lengths and padding.
std::u16string decode_pages(const std::vector<uint8_t>& bytes) {
  require(!bytes.empty(), "empty CB data");
  const size_t count = bytes[0];
  require(count > 0 && count <= 15 && bytes.size() == 1 + count * 83, "invalid page count");
  std::u16string text;
  for (size_t p = 0; p < count; ++p) {
    const size_t offset = 1 + p * 83;
    const size_t n = bytes[offset + 82];
    require(n > 0 && n <= 82 && n % 2 == 0, "invalid page length");
    for (size_t i = 0; i < n; i += 2)
      text.push_back(static_cast<char16_t>((uint16_t(bytes[offset + i]) << 8) | bytes[offset + i + 1]));
    for (size_t i = n; i < 82; ++i) require(bytes[offset + i] == 0, "nonzero padding");
  }
  return text;
}

void roundtrip(std::ostream& log, const std::string& input, const std::u16string& expected, bool multiple) {
  std::vector<uint8_t> cb, recovered;
  require(srsenb::cbs_encoder::fill_cb_data_ucs2(cb, input) == 0, "CBS encoding failed");
  constexpr size_t segment_size = 100;
  const size_t segments = (cb.size() + segment_size - 1) / segment_size;
  require(segments > 0 && segments <= 64 && (segments > 1) == multiple, "unexpected segment count");
  log << "[CBS] bytes=" << cb.size() << " pages=" << unsigned(cb[0]) << " segments=" << segments << '\n';
  for (size_t i = 0; i < segments; ++i) {
    const size_t offset = i * segment_size;
    const size_t n = std::min(segment_size, cb.size() - offset);
    // Synthetic non-emergency fixture ID used in the repository's existing tests.
    sib_info_item_c item;
    auto& sib = item.set_sib12_v920();
    sib.msg_id_r9.from_number(43);
    sib.serial_num_r9.from_number(1);
    sib.data_coding_scheme_r9_present = i == 0;
    if (i == 0) sib.data_coding_scheme_r9.from_number(0x48);
    sib.warning_msg_segment_num_r9 = i;
    sib.warning_msg_segment_type_r9 = i + 1 == segments ?
      sib_type12_r9_s::warning_msg_segment_type_r9_e_::last_segment :
      sib_type12_r9_s::warning_msg_segment_type_r9_e_::not_last_segment;
    sib.warning_msg_segment_r9.resize(n);
    std::copy_n(cb.data() + offset, n, sib.warning_msg_segment_r9.data());
    bcch_dl_sch_msg_s tx;
    tx.msg.set_c1().set_sys_info().crit_exts.set_sys_info_r8().sib_type_and_info.push_back(item);
    std::array<uint8_t, 4096> memory{};
    bit_ref writer(memory.data(), memory.size());
    require(tx.pack(writer) == SRSASN_SUCCESS, "ASN.1 pack failed");
    bcch_dl_sch_msg_s rx;
    cbit_ref reader(memory.data(), writer.distance_bytes());
    require(rx.unpack(reader) == SRSASN_SUCCESS, "ASN.1 unpack failed");
    require(rx.msg.type().value == bcch_dl_sch_msg_type_c::types_opts::c1, "not C1");
    require(rx.msg.c1().type() == bcch_dl_sch_msg_type_c::c1_c_::types::sys_info, "not system information");
    const auto& list = rx.msg.c1().sys_info().crit_exts.sys_info_r8().sib_type_and_info;
    require(list.size() == 1 && list[0].type().value == sib_info_item_c::types::sib12_v920, "not SIB12");
    const auto& got = list[0].sib12_v920();
    require(got.msg_id_r9.to_number() == 43 && got.serial_num_r9.to_number() == 1, "identity mismatch");
    require(got.warning_msg_segment_num_r9 == i, "segment index mismatch");
    require(got.data_coding_scheme_r9_present == (i == 0), "DCS presence mismatch");
    if (i == 0) require(got.data_coding_scheme_r9.to_number() == 0x48, "DCS mismatch");
    require(got.warning_msg_segment_type_r9.value == (i + 1 == segments ?
      sib_type12_r9_s::warning_msg_segment_type_r9_e_::last_segment :
      sib_type12_r9_s::warning_msg_segment_type_r9_e_::not_last_segment), "last segment mismatch");
    require(got.warning_msg_segment_r9.size() == n, "length mismatch");
    recovered.insert(recovered.end(), got.warning_msg_segment_r9.data(), got.warning_msg_segment_r9.data() + n);
    log << "[RRC] SIB12 segment " << i + 1 << '/' << segments << " ASN.1 round-trip OK (" << writer.distance_bytes() << " bytes)\n";
  }
  require(recovered == cb, "payload mismatch");
  require(decode_pages(recovered) == expected, "UCS-2 decoded text mismatch");
  log << "[RX] UCS-2 text and CB data match\n";
}
// Keep user input in the abstract queue. The codec uses fixed fixtures only.
void check_queue(std::ostream& log, const std::string& text) {
  const pws_model::Bytes expected(text.begin(), text.end());
  std::vector<pws_model::Frame> frames;
  constexpr size_t chunk_size = 32;
  for (size_t offset = 0; offset < expected.size(); offset += chunk_size) {
    const auto end = std::min(offset + chunk_size, expected.size());
    frames.push_back({static_cast<unsigned>(frames.size()), end == expected.size(),
                      {expected.begin() + offset, expected.begin() + end}});
  }

  pws_model::Queue queue;
  queue.start(frames, 0, 100);
  pws_model::Receiver receiver(static_cast<unsigned>(frames.size()));
  pws_model::Frame frame{};
  unsigned tick = 0;
  while (queue.pop(tick++, frame)) receiver.accept(frame);
  require(receiver.join() == expected, "virtual queue round-trip mismatch");

  pws_model::Receiver reordered(static_cast<unsigned>(frames.size()));
  for (auto part = frames.rbegin(); part != frames.rend(); ++part) {
    reordered.accept(*part);
    reordered.accept(*part);
  }
  require(reordered.join() == expected, "virtual queue reorder or duplicate mismatch");
  queue.start(frames, 0, 1);
  require(!queue.pop(1, frame), "virtual queue expiry mismatch");
  queue.start(frames, 0, 100);
  queue.cancel();
  require(!queue.pop(0, frame), "virtual queue cancellation mismatch");
  log << "[MODEL] round-trip, duplicate, reorder, expiry and cancellation OK\n";
}

void check_rrc_buffer_and_mac_metadata(std::ostream& log) {
  using cell_cfg_sib = srsenb::sched_interface::cell_cfg_sib;
  // Opaque fixtures for storage checks. They do not represent encoded messages.
  const std::array<std::vector<uint8_t>, 3> fixtures{{{0x11, 0x22, 0x33}, {0x44, 0x55}, {0x66}}};
  const auto make_buffer = [](const std::vector<uint8_t>& bytes) {
    auto storage = std::make_unique<srsran::byte_buffer_t>(bytes.size());
    std::copy(bytes.begin(), bytes.end(), storage->begin());
    return storage;
  };
  srsenb::packed_sib_buffer buffer(make_buffer(fixtures.front()));

  require(!buffer.is_segmented() && buffer.get_nof_segments() == 1, "RRC single buffer count mismatch");
  const auto& initial = *buffer.get();
  require(std::equal(fixtures.front().begin(), fixtures.front().end(), initial.begin(), initial.end()),
          "RRC single buffer bytes mismatch");
  log << "[RRC-BUFFER] SINGLE PASS\n";

  cell_cfg_sib single;
  require(single.empty(), "MAC single metadata should start empty");
  single.add_segment(initial.size());
  single.set_period_rf(16);
  require(!single.empty() && !single.is_segmented() && single.get_current_segment_idx() == 0 &&
          single.get_length() == fixtures.front().size() && single.get_period_rf() == 16,
          "MAC single metadata mismatch");
  log << "[MAC-META] SINGLE PASS (length and period metadata)\n";

  for (size_t i = 1; i < fixtures.size(); ++i) buffer.set_segment(make_buffer(fixtures[i]));
  require(buffer.is_segmented() && buffer.get_nof_segments() == fixtures.size(), "RRC segmented buffer count mismatch");
  cell_cfg_sib multiple;
  multiple.set_period_rf(32);
  for (unsigned i = 0; i < buffer.get_nof_segments(); ++i) multiple.add_segment(buffer.get_segment(i)->size());
  require(multiple.is_segmented() && multiple.get_period_rf() == 32, "MAC segmented metadata mismatch");

  constexpr unsigned cycles = 3;
  for (size_t step = 0; step < cycles * fixtures.size(); ++step) {
    const auto index = multiple.get_current_segment_idx();
    require(index == step % fixtures.size(), "MAC segment order mismatch");
    const auto& expected = fixtures[index];
    const auto& segment = *buffer.get_segment(index);
    require(multiple.get_length() == expected.size(), "MAC segment length mismatch");
    require(std::equal(expected.begin(), expected.end(), segment.begin(), segment.end()), "RRC segment bytes mismatch");
    log << "[MAC-META] step=" << step << " index=" << index << " bytes=" << multiple.get_length() << '\n';
    multiple.advance_segment();
  }
  require(multiple.get_current_segment_idx() == 0, "MAC segment wraparound mismatch");
  log << "[RRC-BUFFER] MULTI PASS (order, lengths and contents)\n";
  log << "[MAC-META] MULTI PASS (three wraps, length/order/content)\n";
}
}

int main() {
  std::ofstream log("pws-selftest.log", std::ios::trunc);
  if (!log) { std::cerr << "Cannot open pws-selftest.log\n"; return 2; }
  log << "LabLTE PWS offline self-test v0.4\n[MODE] NO_RF / NO_UHD / NO_CBC / NO_EPC\n";
  log << "[V04] BUILD=LABLTE_NEUTRAL_MAC_METADATA_01 / OFFLINE_ONLY\n";
  try {
    srslog::init();
    const std::string short_text = u8"[TEST] \u0422\u0435\u0441\u0442";
    const std::u16string short_expected = u"[TEST] \u0422\u0435\u0441\u0442";
    roundtrip(log, short_text, short_expected, false);
    std::string long_text = "[TEST] ";
    std::u16string long_expected = u"[TEST] ";
    for (int i = 0; i < 12; ++i) {
      long_text += u8"\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 ";
      long_expected += u"\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 ";
    }
    roundtrip(log, long_text, long_expected, true);

    check_rrc_buffer_and_mac_metadata(log);
    check_queue(log, long_text);
    std::ifstream input{"pws-input.txt", std::ios::binary};
    if (input) {
      std::array<char, 1201> buffer{};
      input.read(buffer.data(), buffer.size());
      const auto count = input.gcount();
      require(count > 0 && count <= 1200 && input.eof() && !input.bad(), "invalid model input length");
      const std::string custom(buffer.data(), static_cast<size_t>(count));
      std::wstring_convert<std::codecvt_utf8<char16_t>, char16_t> converter;
      const auto characters = converter.from_bytes(custom);
      require(!characters.empty() && characters.size() <= 300 && converter.converted() == custom.size() &&
              characters.find_first_not_of(u" ") != characters.npos, "invalid model input");
      for (const auto ch : characters) {
        require(ch >= 32 && !(ch >= 0xd800 && ch <= 0xdfff), "unsupported character");
      }
      log << "[CUSTOM] user fixture for the virtual queue\n";
      check_queue(log, "[TEST] " + custom);
    }
    log << "[V04] PASS (neutral RRC buffer and MAC metadata)\n";
    log << "[RESULT] PASS (offline codec, virtual queue, RRC buffer and MAC metadata)\n";
    log.flush();
    return log ? 0 : 2;
  } catch (const std::exception& e) {
    log << "[RESULT] FAIL: " << e.what() << '\n';
    return 1;
  }
}

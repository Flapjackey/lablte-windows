#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "local_check.h"
#include <windows.h>

#include "lte_bands.h"

#include <array>
#include <deque>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace lablte {
namespace fs = std::filesystem;
inline constexpr auto pc_number = "09051945";
inline constexpr auto alert_number = "811";
inline constexpr auto phone_gateway = "10.0.1.1";

struct Subscriber {
    // Same order as the HSS CSV, with a local SMS number appended.
    enum Field { name, auth, imsi, key, op_type, op, amf, sqn, qci, ip, number, field_count };
    std::array<std::string, field_count> values;
};

struct Settings {
    std::wstring plmn = L"99999";
    unsigned earfcn = 2525;
    double tx_gain = 8.0;
    unsigned rx_gain = 35;
    unsigned resource_blocks = 15;
    bool internet = false;
};

struct ChannelWidth {
    unsigned resource_blocks;
    const wchar_t* mhz;
    unsigned clock_hz;
    unsigned half_width_steps;
};

inline constexpr std::array<ChannelWidth, 6> channel_widths{{
    {6, L"1,4", 23040000, 7}, {15, L"3", 23040000, 15}, {25, L"5", 23040000, 25},
    {50, L"10", 23040000, 50}, {75, L"15", 30720000, 75}, {100, L"20", 46080000, 100}
}};
inline constexpr int tx_gain_steps = 359; // 0.25 dB per step, up to 89.75 dB.
inline constexpr int rx_gain_max = 76;

size_t channel_width_index(unsigned resource_blocks);
void validate_settings(const Settings& settings);

std::string utf8(const std::wstring& text);
std::wstring wide(const std::string& text);
std::string read(const fs::path& path);
void save(const fs::path& path, const std::string& text);
void validate(const std::vector<Subscriber>& rows);
std::vector<Subscriber> import_subscribers(const fs::path& hss, const fs::path& sms);
fs::path install_directory();
fs::path data_directory();
std::wstring detect_radio();
bool elevated();
bool autostart_enabled();
void set_autostart(bool enabled);

class Station {
public:
    enum class State { off, core, radio, online, stopping, failed };
    enum class Internet { off, starting, ready, unavailable };

    Station(fs::path install, fs::path data);
    ~Station();
    Station(const Station&) = delete;
    Station& operator=(const Station&) = delete;

    State state() const { return state_; }
    bool busy() const { return state_ != State::off && state_ != State::failed; }
    bool radio_fault_recent() const;
    Internet internet() const { return internet_; }
    const fs::path& data() const { return data_; }
    const fs::path& run() const { return run_; }
    void start(const Settings& settings, const std::vector<Subscriber>& rows);
    void stop(bool fault = false);
    void tick();
    void submit_sms(const std::vector<std::string>& numbers, std::string message, bool alert = false);
    const std::string& active_plmn() const { return active_plmn_; }
    bool sms_ready() const { return state_ == State::online && sms_enabled_ && sms_numbers_.empty() && !sms_; }
    void log(const std::wstring& message) const;
    std::wstring drain();
    std::string status_csv() const;

private:
    HANDLE launch(const fs::path& exe, const std::wstring& args, const wchar_t* output,
                  DWORD priority_class = NORMAL_PRIORITY_CLASS, bool in_job = true);
    void start_internet();
    void poll_internet();
    void finish();
    void advance_sms();

    fs::path install_, data_, run_;
    HANDLE job_ = nullptr, stop_event_ = nullptr, epc_ = nullptr, enb_ = nullptr, sms_ = nullptr, nat_ = nullptr;
    std::wstring stop_name_;
    std::string active_plmn_;
    State state_ = State::off;
    Internet internet_ = Internet::off;
    bool epc_ready_ = false, internet_requested_ = false;
    bool failed_ = false, s1_ready_ = false, enb_started_ = false;
    ULONGLONG deadline_ = 0, last_radio_fault_ = 0;
    ULONGLONG internet_deadline_ = 0;
    std::array<std::uintmax_t, 5> offsets_{};
    std::deque<std::string> sms_numbers_;
    bool sms_alert_ = false, sms_enabled_ = false;
    LocalCheck local_check_;
};

std::vector<Subscriber> load_subscribers(const fs::path& data);
void save_subscribers(const fs::path& data, const std::vector<Subscriber>& rows);
}

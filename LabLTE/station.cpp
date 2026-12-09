#include "station.h"
#include "language.h"

#include <iphlpapi.h>
#include <setupapi.h>
#include <shlobj.h>

#include <algorithm>
#include <cmath>
#include <cwchar>
#include <fstream>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace lablte {
namespace {

using F = Subscriber;
constexpr auto sms_port = L"4086";
constexpr auto sgi_prefix = "10.0.1.";
constexpr std::string_view legacy_sgi_prefix = "198.18.143.";
constexpr unsigned short check_port = 8080;
constexpr auto registry_path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr const wchar_t* streams[] = {L"station.log", L"epc.log", L"enb.log", L"sms.log", L"internet.log"};

fs::path resolved_directory(const fs::path& path)
{
    const HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return {};
    std::wstring name(32768, L'\0');
    const auto length = GetFinalPathNameByHandleW(handle, name.data(), static_cast<DWORD>(name.size()), FILE_NAME_OPENED);
    CloseHandle(handle);
    if (!length || length >= name.size()) return {};
    name.resize(length);
    return fs::path(name);
}

std::uint64_t time_ticks(FILETIME time)
{
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

unsigned prune_logs(const fs::path& directory, const fs::path& active)
{
    struct Session {
        fs::path path;
        std::uint64_t modified;
        std::uintmax_t bytes;
    };
    std::error_code error;
    const auto root = resolved_directory(directory);
    if (root.empty()) return 0;
    static const std::wregex session_name(LR"(\d{8}-\d{6}-\d+)");
    std::vector<Session> sessions;
    for (fs::directory_iterator entry(directory, fs::directory_options::skip_permission_denied, error), end;
         !error && entry != end; entry.increment(error)) {
        const auto path = entry->path();
        if (path.filename() == active.filename() || !std::regex_match(path.filename().wstring(), session_name)) continue;
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) ||
            !(attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        if (resolved_directory(path).parent_path() != root) continue;
        std::uintmax_t bytes = 0;
        bool flat = true;
        for (fs::directory_iterator file(path, error), last; !error && file != last; file.increment(error)) {
            const auto flags = GetFileAttributesW(file->path().c_str());
            if (flags == INVALID_FILE_ATTRIBUTES || (flags & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
                flat = false;
                break;
            }
            bytes += file->file_size(error);
        }
        if (flat && !error) sessions.push_back({path, time_ticks(attributes.ftLastWriteTime), bytes});
        error.clear();
    }
    constexpr unsigned max_sessions = 30;
    constexpr std::uintmax_t max_bytes = 512 * 1024 * 1024;
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const auto cutoff = time_ticks(now) - 14ULL * 24 * 60 * 60 * 10000000;
    std::sort(sessions.begin(), sessions.end(), [](const Session& a, const Session& b) {
        return a.modified > b.modified;
    });
    unsigned kept = 0, removed = 0;
    std::uintmax_t bytes = 0;
    for (const auto& session : sessions) {
        if (session.modified >= cutoff && kept < max_sessions && session.bytes <= max_bytes - bytes) {
            ++kept;
            bytes += session.bytes;
        } else {
            fs::remove_all(session.path, error);
            if (!error) ++removed;
        }
    }
    return removed;
}

std::string uplink_dns()
{
    constexpr auto fallback = "1.1.1.1";
    DWORD interface_index = 0;
    if (GetBestInterface(inet_addr(fallback), &interface_index) != NO_ERROR) return fallback;
    ULONG size = 0;
    if (GetPerAdapterInfo(interface_index, nullptr, &size) != ERROR_BUFFER_OVERFLOW) return fallback;
    std::vector<unsigned char> storage(size);
    auto* info = reinterpret_cast<PIP_PER_ADAPTER_INFO>(storage.data());
    if (GetPerAdapterInfo(interface_index, info, &size) != NO_ERROR) return fallback;
    for (auto* server = &info->DnsServerList; server; server = server->Next) {
        const auto* address = server->IpAddress.String;
        const auto ipv4 = ntohl(inet_addr(address));
        if (ipv4 != 0 && ipv4 != INADDR_NONE && (ipv4 >> 24) != 127 && address != std::string_view(phone_gateway)) {
            return address;
        }
    }
    return fallback;
}

bool digits(const std::string& value, size_t count)
{
    return value.size() == count && value.find_first_not_of("0123456789") == std::string::npos;
}

bool hex(const std::string& value, size_t count)
{
    return value.size() == count && value.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
}

auto fields(std::string line)
{
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::vector<std::string> result;
    for (size_t pos = 0;;) {
        const auto comma = line.find(',', pos);
        result.push_back(line.substr(pos, comma - pos));
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return result;
}

std::vector<std::vector<std::string>> records(const fs::path& path)
{
    auto content = read(path);
    if (content.compare(0, 3, "\xEF\xBB\xBF") == 0) content.erase(0, 3);
    std::istringstream input(content);
    std::vector<std::vector<std::string>> rows;
    for (std::string line; std::getline(input, line);) {
        const auto start = line.find_first_not_of(" \t\r");
        if (start != std::string::npos && line[start] != '#') rows.push_back(fields(line));
    }
    return rows;
}

std::vector<Subscriber> read_users(const fs::path& path, size_t columns)
{
    std::vector<Subscriber> users;
    for (auto& fields : records(path)) {
        if (fields.size() != columns) throw std::runtime_error(tr("Неверное число полей в CSV абонентов.", "Wrong number of fields in the subscriber CSV."));
        Subscriber row;
        std::move(fields.begin(), fields.end(), row.values.begin());
        auto& ip = row.values[F::ip];
        if (ip.compare(0, legacy_sgi_prefix.size(), legacy_sgi_prefix) == 0) {
            ip.replace(0, legacy_sgi_prefix.size(), sgi_prefix);
        }
        users.push_back(std::move(row));
    }
    return users;
}

std::string serialize(const std::vector<Subscriber>& rows, size_t columns)
{
    std::string result;
    for (const auto& row : rows) {
        for (size_t field = 0; field < columns; ++field) {
            if (field) result.push_back(',');
            result += row.values[field];
        }
        result.push_back('\n');
    }
    return result;
}

void merge_sqn(std::vector<Subscriber>& rows, const fs::path& data)
{
    const auto path = data / L"hss-runtime.csv";
    if (!fs::exists(path)) return;
    for (const auto& old : read_users(path, F::number)) {
        const auto& v = old.values;
        for (auto& row : rows) {
            auto& target = row.values;
            if (target[F::imsi] == v[F::imsi] && target[F::auth] == v[F::auth] &&
                _stricmp(target[F::key].c_str(), v[F::key].c_str()) == 0 &&
                target[F::op_type] == v[F::op_type] && _stricmp(target[F::op].c_str(), v[F::op].c_str()) == 0 &&
                hex(v[F::sqn], 12) && std::stoull(v[F::sqn], nullptr, 16) > std::stoull(target[F::sqn], nullptr, 16)) {
                target[F::sqn] = v[F::sqn];
            }
        }
    }
}

void close(HANDLE& handle)
{
    if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    handle = nullptr;
}

bool exited(HANDLE handle)
{
    return !handle || WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
}

std::string format_time(const char* format)
{
    const auto now = std::time(nullptr);
    std::tm time{};
    localtime_s(&time, &now);
    char text[48]{};
    std::strftime(text, sizeof(text), format, &time);
    return text;
}

std::wstring executable_path()
{
    std::wstring path(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!length || length == path.size()) throw std::runtime_error(tr("Не удалось определить путь приложения.", "Could not locate the application."));
    path.resize(length);
    return path;
}

void write_config(const fs::path& install, const fs::path& run, const Settings& settings, bool has_sms,
                  const std::string& dns)
{
    const auto& channel = channel_widths[channel_width_index(settings.resource_blocks)];
    const auto plmn = utf8(settings.plmn);
    const auto cell = "\nmcc = " + plmn.substr(0, 3) + "\nmnc = " + plmn.substr(3);
    auto rr = read(install / "config" / "rr.conf");
    const auto earfcn = rr.find("dl_earfcn = 3350;");
    if (earfcn == std::string::npos) throw std::runtime_error(tr("Ошибка шаблона rr.conf.", "Invalid rr.conf template."));
    rr.replace(earfcn, std::string("dl_earfcn = 3350;").size(),
               "dl_earfcn = " + std::to_string(settings.earfcn) + ";");
    save(run / "rr.conf", rr);
    auto sib = read(install / "config" / "sib.conf");
    sib = std::regex_replace(sib, std::regex(R"(\bt310\s*=\s*200;)"), "t310 = 1000;");
    sib = std::regex_replace(sib, std::regex(R"(\bn310\s*=\s*1;)"), "n310 = 2;");
    if (channel.resource_blocks == 6) {
        sib = std::regex_replace(sib, std::regex(R"(\bprach_freq_offset\s*=\s*4;)"), "prach_freq_offset = 0;");
    }
    save(run / "sib.conf", sib);
    auto rb = read(install / "config" / "rb.conf");
    rb += "\nsrb2_config = { rlc_config = { enb_specific = { dl_max_retx_thresh = 8; }; }; };\n";
    save(run / "rb.conf", rb);
    auto epc = "[mme]" + cell +
        "\ntac = 0x0007\nmme_bind_addr = 127.0.0.1\nfull_net_name = LabLTE\nshort_net_name = LabLTE"
        "\napn = internet\nsend_emm_information = false\ntau_minutes = 30\ndns_addr = " + dns +
        "\nencryption_algo = EEA2\nintegrity_algo = EIA2"
        "\nregistered_ues_file = online.csv"
        "\nlab_vops_compatibility = true"
        "\n[hss]\ndb_file = ../../hss-runtime.csv"
        "\n[spgw]\ngtpu_bind_addr = 127.0.0.1\nsgi_if_addr = " + std::string(phone_gateway) + "\nsgi_if_name = LabLTE-Alpha"
        "\n[log]\nfilename = stdout\nall_level = info\nall_hex_limit = 0\n";
    if (has_sms) {
        epc += "[sms]\nsubscribers = sms.csv\nport = " + utf8(sms_port) + "\nlab_combined_attach = true\npc_number = " +
               pc_number + "\nalert_number = " + alert_number + "\nchat_history = ../../chats.tsv\n";
    }
    save(run / "epc.conf", epc);
    save(run / "enb.conf", "[enb]\nenb_id = 0x19a\nname = LabLTE" + cell +
        "\nmme_addr = 127.0.0.1\ns1c_bind_addr = 127.0.0.2\ngtp_bind_addr = 127.0.0.2\nn_prb = " +
        std::to_string(channel.resource_blocks) +
        "\n[rf]\ndevice_name = uhd\ndevice_args = type=b200,tx_subdev_spec=A:A,rx_subdev_spec=A:A,"
        "rx_only=false,num_recv_frames=128,num_send_frames=64,master_clock_rate=" + std::to_string(channel.clock_hz) +
        "\ndl_earfcn = " + std::to_string(settings.earfcn) + "\ntx_gain = " + std::to_string(settings.tx_gain) +
        "\nrx_gain = " + std::to_string(settings.rx_gain) + "\n[scheduler]\npdsch_max_mcs = 3"
        "\n[log]\nfilename = stdout\nall_level = warning\nrf_level = info\nrrc_level = info\ns1ap_level = info"
        "\ngtpu_level = " + (settings.internet ? std::string("warning") : "info") +
        "\nall_hex_limit = 0\n[expert]\nrrc_inactivity_timer = 180000"
        "\nmetrics_period_secs = " + (settings.internet ? std::string("1.0") : "0.25") +
        "\nreport_json_enable = true\nreport_json_filename = enb-metrics.json"
        "\neea_pref_list = EEA2, EEA1, EEA0\neia_pref_list = EIA2, EIA1\n");
}

} // namespace

size_t channel_width_index(unsigned resource_blocks)
{
    const auto it = std::find_if(channel_widths.begin(), channel_widths.end(), [&](const ChannelWidth& width) {
        return width.resource_blocks == resource_blocks;
    });
    if (it == channel_widths.end()) throw std::runtime_error(tr("Выберите стандартную ширину канала LTE.", "Choose a standard LTE bandwidth."));
    return static_cast<size_t>(it - channel_widths.begin());
}

void validate_settings(const Settings& settings)
{
    const auto plmn = utf8(settings.plmn);
    if (!digits(plmn, 5) && !digits(plmn, 6)) {
        throw std::runtime_error(tr("PLMN должен содержать 5 или 6 цифр.", "PLMN must contain 5 or 6 digits."));
    }
    if (!std::isfinite(settings.tx_gain) || settings.tx_gain < 0 || settings.tx_gain > tx_gain_steps / 4.0 ||
        settings.rx_gain > rx_gain_max) {
        throw std::runtime_error(tr("Усиление вне диапазона B210.", "Gain is outside the B210 range."));
    }
    const auto* band = lte_band_for_earfcn(settings.earfcn);
    if (!band) throw std::runtime_error(tr("DL EARFCN вне поддерживаемых диапазонов LTE FDD.", "DL EARFCN is outside the supported LTE FDD bands."));
    const auto width = channel_width_index(settings.resource_blocks);
    if (!(band->bandwidths & (1u << width))) {
        throw std::runtime_error(tr("Эта ширина не предусмотрена для выбранного LTE Band.", "This bandwidth is unavailable for the selected LTE band."));
    }
    const auto offset = settings.earfcn - band->first_earfcn;
    const auto guard = channel_widths[width].half_width_steps;
    if (offset < guard || band->channels - offset < guard) {
        throw std::runtime_error(tr("При такой ширине канал выйдет за границы Band. Сдвиньте DL EARFCN к центру или уменьшите ширину.", "The channel would extend outside the band. Move DL EARFCN toward the centre or reduce bandwidth."));
    }
}

std::string utf8(const std::wstring& text)
{
    if (text.empty()) return {};
    const auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (!length) throw std::runtime_error(tr("Неверная кодировка текста.", "Invalid text encoding."));
    std::string out(length, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), length, nullptr, nullptr);
    return out;
}

std::wstring wide(const std::string& text)
{
    if (text.empty()) return {};
    const auto input_size = static_cast<int>(text.size());
    const auto length = MultiByteToWideChar(CP_UTF8, 0, text.data(), input_size, nullptr, 0);
    std::wstring out(length, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), input_size, out.data(), length);
    return out;
}

std::string read(const fs::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error(tr("Не удалось открыть файл ", "Could not open ") + utf8(path.filename().wstring()));
    std::ostringstream data;
    data << input.rdbuf();
    if (input.bad()) throw std::runtime_error(tr("Ошибка чтения файла ", "Could not read ") + utf8(path.filename().wstring()));
    return data.str();
}

void save(const fs::path& path, const std::string& text)
{
    auto temporary = path;
    temporary += L".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.close();
    if (!out || !MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw std::runtime_error(tr("Не удалось сохранить файл ", "Could not save ") + utf8(path.filename().wstring()));
    }
}

void validate(const std::vector<Subscriber>& rows)
{
    std::set<std::string> imsis, numbers, ips;
    for (const auto& row : rows) {
        const auto& v = row.values;
        const auto name_start = v[F::name].find_first_not_of(" \t");
        if (name_start == std::string::npos || v[F::name][name_start] == '#' || v[F::name].size() > 100 ||
            v[F::name].find_first_of(",\r\n") != std::string::npos ||
            !digits(v[F::imsi], 15) || v[F::imsi] == "000000000000000" ||
            (v[F::auth] != "mil" && v[F::auth] != "xor") || !hex(v[F::key], 32) ||
            (v[F::op_type] != "op" && v[F::op_type] != "opc") || !hex(v[F::op], 32) ||
            !hex(v[F::amf], 4) || !hex(v[F::sqn], 12) || !digits(v[F::qci], 1) || v[F::qci] == "0") {
            throw std::runtime_error(tr("Проверьте имя, IMSI, алгоритм, длину ключей, AMF, SQN и QCI (1–9).", "Check the name, IMSI, algorithm, key lengths, AMF, SQN and QCI (1–9)."));
        }
        if (!imsis.insert(v[F::imsi]).second) throw std::runtime_error(tr("IMSI уже есть в базе.", "This IMSI is already in the database."));
        if (!v[F::number].empty()) {
            const auto digits_only = v[F::number][0] == '+' ? v[F::number].substr(1) : v[F::number];
            if (digits_only.empty() || digits_only.size() > 15 || !digits(digits_only, digits_only.size()) ||
                digits_only == pc_number || digits_only == alert_number || !numbers.insert(digits_only).second) {
                throw std::runtime_error(tr("Нужен уникальный SMS-номер до 15 цифр. Номера 09051945 и 811 зарезервированы.", "Enter a unique SMS number of up to 15 digits. 09051945 and 811 are reserved."));
            }
        }
        if (v[F::ip] != "dynamic") {
            const std::string prefix = sgi_prefix;
            const auto suffix = v[F::ip].find(prefix) == 0 ? v[F::ip].substr(prefix.size()) : "";
            if (suffix.empty() || suffix.size() > 3 || !digits(suffix, suffix.size()) || suffix[0] == '0' ||
                std::stoi(suffix) < 2 || std::stoi(suffix) > 254 || !ips.insert(v[F::ip]).second) {
                throw std::runtime_error(tr("Нужен уникальный адрес 10.0.1.2–254 или dynamic.", "Enter a unique address in 10.0.1.2–254 or dynamic."));
            }
        }
    }
}

std::vector<Subscriber> import_subscribers(const fs::path& hss, const fs::path& sms)
{
    auto rows = read_users(hss, F::number);
    if (rows.empty()) throw std::runtime_error(tr("В выбранном HSS CSV нет абонентов.", "The selected HSS CSV contains no subscribers."));
    if (!sms.empty()) {
        auto mapping = records(sms);
        for (const auto& item : mapping) {
            if (item.size() != 2) throw std::runtime_error(tr("SMS CSV должен содержать IMSI и номер.", "The SMS CSV must contain an IMSI and a number."));
            const auto row = std::find_if(rows.begin(), rows.end(), [&](const Subscriber& user) {
                return user.values[F::imsi] == item[0];
            });
            if (row == rows.end() || !row->values[F::number].empty()) {
                throw std::runtime_error(tr("В SMS CSV найден неизвестный или повторный IMSI.", "The SMS CSV contains an unknown or duplicate IMSI."));
            }
            row->values[F::number] = item[1];
        }
    }
    validate(rows);
    return rows;
}

std::vector<Subscriber> load_subscribers(const fs::path& data)
{
    const auto catalog = data / "subscribers.csv";
    if (!fs::exists(catalog)) return {};
    auto rows = read_users(catalog, F::field_count);
    validate(rows);
    merge_sqn(rows, data);
    return rows;
}

void save_subscribers(const fs::path& data, const std::vector<Subscriber>& rows)
{
    validate(rows);
    save(data / "subscribers.csv", serialize(rows, F::field_count));
}

fs::path install_directory()
{
    return fs::path(executable_path()).parent_path();
}

fs::path data_directory()
{
    PWSTR local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local))) {
        throw std::runtime_error(tr("Не удалось открыть каталог данных Windows.", "Could not open the Windows application data directory."));
    }
    fs::path path(local);
    CoTaskMemFree(local);
    return path / L"LabLTE";
}

std::wstring detect_radio()
{
    const auto list = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (list == INVALID_HANDLE_VALUE) return L"";
    std::wstring result;
    for (DWORD i = 0;; ++i) {
        SP_DEVINFO_DATA info{};
        info.cbSize = sizeof(info);
        if (!SetupDiEnumDeviceInfo(list, i, &info)) break;
        wchar_t instance[512]{};
        if (SetupDiGetDeviceInstanceIdW(list, &info, instance, 512, nullptr) &&
            (_wcsnicmp(instance, L"USB\\VID_2500&PID_0020\\", 22) == 0 ||
             _wcsnicmp(instance, L"USB\\VID_2500&PID_0020&", 22) == 0)) {
            result = instance;
            break;
        }
    }
    SetupDiDestroyDeviceInfoList(list);
    return result;
}

bool elevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION status{};
    DWORD size = 0;
    const auto ok = GetTokenInformation(token, TokenElevation, &status, sizeof(status), &size);
    close(token);
    return ok && status.TokenIsElevated;
}

bool autostart_enabled()
{
    std::wstring value(32768, L'\0');
    DWORD bytes = static_cast<DWORD>(value.size() * sizeof(wchar_t));
    if (RegGetValueW(HKEY_CURRENT_USER, registry_path, L"LabLTE", RRF_RT_REG_SZ,
                     nullptr, value.data(), &bytes) != ERROR_SUCCESS) return false;
    return std::wstring(value.c_str()) == L"\"" + executable_path() + L"\"";
}

void set_autostart(bool enabled)
{
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, registry_path, 0, nullptr, 0, KEY_SET_VALUE,
                        nullptr, &key, nullptr) != ERROR_SUCCESS) throw std::runtime_error(tr("Нет доступа к автозапуску.", "Could not access the Windows autostart setting."));
    const auto command = L"\"" + executable_path() + L"\"";
    const auto result = enabled
        ? RegSetValueExW(key, L"LabLTE", 0, REG_SZ, reinterpret_cast<const BYTE*>(command.c_str()),
                         static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)))
        : RegDeleteValueW(key, L"LabLTE");
    RegCloseKey(key);
    if (result != ERROR_SUCCESS && (enabled || result != ERROR_FILE_NOT_FOUND)) {
        throw std::runtime_error(tr("Не удалось изменить автозапуск Windows.", "Could not change the Windows autostart setting."));
    }
}

Station::Station(fs::path install, fs::path data) : install_(std::move(install)), data_(std::move(data))
{
    fs::create_directories(data_ / "logs");
}

Station::~Station()
{
    if (stop_event_) SetEvent(stop_event_);
    if (enb_) WaitForSingleObject(enb_, 3000);
    if (epc_) WaitForSingleObject(epc_, 3000);
    if (nat_) WaitForSingleObject(nat_, 3000);
    finish();
}

void Station::log(const std::wstring& message) const
{
    const auto path = run_.empty() ? data_ / "station.log" : run_ / "station.log";
    std::ofstream output(path, std::ios::binary | std::ios::app);
    output << format_time("%H:%M:%S") << "  " << utf8(message) << '\n';
}

HANDLE Station::launch(const fs::path& exe, const std::wstring& args, const wchar_t* output,
                       DWORD priority_class, bool in_job)
{
    const auto executable = install_ / "engine" / exe;
    const auto file = run_ / output;
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE log_handle = CreateFileW(file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    &inherit, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (log_handle == INVALID_HANDLE_VALUE || input == INVALID_HANDLE_VALUE) {
        close(log_handle);
        close(input);
        throw std::runtime_error(tr("Не удалось открыть потоки процесса.", "Could not open the process streams."));
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = startup.hStdError = log_handle;
    startup.hStdInput = input;
    PROCESS_INFORMATION process{};
    auto command = L"\"" + executable.wstring() + L"\" " + args;
    const auto images = (install_ / "uhd").wstring();
    SetEnvironmentVariableW(L"UHD_IMAGES_DIR", images.c_str());
    const auto started = CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                                        CREATE_SUSPENDED | CREATE_NO_WINDOW | priority_class,
                                        nullptr, run_.c_str(), &startup, &process);
    const auto error = GetLastError();
    close(log_handle);
    close(input);
    if (!started) {
        throw std::runtime_error(tr("Ошибка запуска ", "Could not start ") + utf8(exe.filename().wstring()) + " (Windows " + std::to_string(error) + ").");
    }
    if ((in_job && !AssignProcessToJobObject(job_, process.hProcess)) || ResumeThread(process.hThread) == DWORD(-1)) {
        TerminateProcess(process.hProcess, 1);
        close(process.hThread);
        close(process.hProcess);
        throw std::runtime_error(tr("Не удалось привязать процесс к сеансу станции.", "Could not assign the process to the station session."));
    }
    close(process.hThread);
    return process.hProcess;
}

void Station::start_internet()
{
    try {
        wchar_t system[MAX_PATH]{};
        const auto size = GetSystemDirectoryW(system, MAX_PATH);
        if (size == 0 || size >= MAX_PATH) throw std::runtime_error(tr("Не найден системный каталог Windows.", "Could not find the Windows system directory."));
        const auto shell = fs::path(system) / "WindowsPowerShell" / "v1.0" / "powershell.exe";
        const auto script = install_ / "Internet.ps1";
        nat_ = launch(shell, L"-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + script.wstring() +
                       L"\" -Controller " + std::to_wstring(GetCurrentProcessId()) + L" -Core " +
                       std::to_wstring(GetProcessId(epc_)) + L" -StopEvent \"" + stop_name_ + L"\"",
                      L"internet.log", NORMAL_PRIORITY_CLASS, false);
        internet_ = Internet::starting;
        internet_deadline_ = GetTickCount64() + 12000;
    } catch (const std::exception& error) {
        internet_ = Internet::unavailable;
        log(tr(L"Интернет недоступен. ", L"Internet unavailable. ") + wide(error.what()));
    }
}

void Station::poll_internet()
{
    if (internet_ == Internet::ready && exited(nat_)) {
        internet_ = Internet::unavailable;
        log(tr(L"WinNAT остановился. Канал LTE работает в локальном режиме.", L"WinNAT stopped. LTE is operating in local mode."));
    }
    if (internet_ != Internet::starting && (internet_ != Internet::unavailable || exited(nat_))) return;
    std::error_code error;
    const auto status_file = run_ / "internet-status.txt";
    if (fs::exists(status_file, error)) {
        try {
            if (read(status_file).compare(0, 5, "ready") == 0 && !exited(nat_)) {
                internet_ = Internet::ready;
                log(tr(L"WinNAT готов для абонентов LTE.", L"WinNAT is ready for LTE subscribers."));
                return;
            }
        } catch (const std::exception&) {
            // PowerShell may still be writing the status file.
        }
    }
    if (internet_ == Internet::starting && (exited(nat_) || GetTickCount64() >= internet_deadline_)) {
        internet_ = Internet::unavailable;
        log(tr(L"Интернет не подтвердил готовность. Подробности в internet.log.", L"Internet setup did not confirm readiness. See internet.log."));
    }
}

void Station::start(const Settings& settings, const std::vector<Subscriber>& rows)
{
    if (busy()) return;
    if (!elevated()) throw std::runtime_error(tr("Для запуска LTE и создания адаптера Wintun нужны права администратора.", "Starting LTE and creating the Wintun adapter require administrator rights."));
    if (detect_radio().empty()) throw std::runtime_error(tr("Windows пока не видит USB-устройство B200/B210.", "Windows has not detected a B200/B210 over USB."));
    auto active = rows;
    if (active.empty()) throw std::runtime_error(tr("Добавьте абонента или импортируйте HSS CSV.", "Add a subscriber or import an HSS CSV."));
    validate(active);
    merge_sqn(active, data_);
    validate_settings(settings);
    const auto plmn = utf8(settings.plmn);
    const auto in_plmn = [&](const Subscriber& row) {
        return row.values[F::imsi].compare(0, plmn.size(), plmn) == 0;
    };
    if (std::none_of(active.begin(), active.end(), in_plmn)) {
        throw std::runtime_error(tr("В базе нет абонента с выбранным PLMN.", "No subscribers match the selected PLMN."));
    }

    failed_ = s1_ready_ = enb_started_ = false;
    epc_ready_ = false;
    internet_requested_ = settings.internet;
    internet_ = Internet::off;
    last_radio_fault_ = 0;
    offsets_ = {};
    run_ = data_ / "logs" / (format_time("%Y%m%d-%H%M%S") + "-" + std::to_string(GetTickCount64()));
    fs::create_directory(run_);
    if (const auto removed = prune_logs(data_ / "logs", run_)) {
        log(tr(L"Автоочистка журналов · удалено старых сеансов ", L"Log cleanup · old sessions removed ") + std::to_wstring(removed));
    }
    std::string sms_map;
    for (const auto& row : active) {
        const auto& v = row.values;
        if (in_plmn(row) && !v[F::number].empty()) sms_map += v[F::imsi] + ',' + v[F::number] + '\n';
    }
    sms_enabled_ = !sms_map.empty();
    try {
        save(data_ / "hss-runtime.csv", serialize(active, F::number));
        if (sms_enabled_) save(run_ / "sms.csv", sms_map);
        const auto dns = settings.internet ? uplink_dns() : phone_gateway;
        write_config(install_, run_, settings, sms_enabled_, dns);
        if (settings.internet) log(tr(L"Запрошен интернет через ПК · DNS ", L"Internet via PC requested · DNS ") + wide(dns));
        job_ = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!job_ || !SetInformationJobObject(job_, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            throw std::runtime_error(tr("Не удалось создать сеанс станции.", "Could not create the station session."));
        }
        stop_name_ = L"Local\\LabLTE-Stop-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        stop_event_ = CreateEventW(nullptr, TRUE, FALSE, stop_name_.c_str());
        if (!stop_event_) throw std::runtime_error(tr("Не удалось создать событие остановки.", "Could not create the station stop event."));
        const auto& channel = channel_widths[channel_width_index(settings.resource_blocks)];
        const auto band = lte_band_for_earfcn(settings.earfcn);
        log(tr(L"Запуск LTE · PLMN ", L"Starting LTE · PLMN ") + settings.plmn + L" · B" + std::to_wstring(band->number) +
            L" · EARFCN " + std::to_wstring(settings.earfcn) +
            L" · " + channel.mhz + tr(L" МГц / ", L" MHz / ") + std::to_wstring(channel.resource_blocks) + L" PRB");
        log(L"B210 · TX " + std::to_wstring(settings.tx_gain) + tr(L" дБ · RX ", L" dB · RX ") +
            std::to_wstring(settings.rx_gain) + tr(L" дБ · clock ", L" dB · clock ") + std::to_wstring(channel.clock_hz) + tr(L" Гц", L" Hz"));
        log(tr(L"Совместимость VoPS включена для лабораторной сети.",
               L"VoPS compatibility is enabled for the lab network."));
        epc_ = launch(L"srsepc.exe", L"epc.conf --station-stop-event " + stop_name_, L"epc.log");
        active_plmn_ = plmn;
        state_ = State::core;
        deadline_ = GetTickCount64() + 20000;
    } catch (...) {
        failed_ = true;
        log(tr(L"Ошибка подготовки сети.", L"Network setup failed."));
        finish();
        throw;
    }
}

void Station::stop(bool fault)
{
    if (!busy() || state_ == State::stopping) return;
    failed_ = fault;
    state_ = State::stopping;
    deadline_ = GetTickCount64() + 9000;
    log(tr(L"Остановка eNB и EPC.", L"Stopping eNB and EPC."));
    local_check_.stop();
    if (stop_event_) SetEvent(stop_event_);
    sms_numbers_.clear();
}

void Station::finish()
{
    local_check_.stop();
    close(job_);
    close(sms_);
    close(enb_);
    close(epc_);
    close(nat_);
    close(stop_event_);
    sms_numbers_.clear();
    if (!run_.empty()) {
        std::error_code ignored;
        fs::remove(run_ / "message.txt", ignored);
    }
    state_ = failed_ ? State::failed : State::off;
    internet_ = Internet::off;
}

void Station::tick()
{
    if (!busy()) return;
    if (state_ == State::stopping) {
        if (exited(epc_) && exited(enb_) && exited(sms_) && exited(nat_)) {
            log(tr(L"Сеанс завершён.", L"Session ended."));
            finish();
        } else if (GetTickCount64() >= deadline_) {
            log(tr(L"Тайм-аут остановки. Завершаю оставшиеся процессы.", L"Shutdown timed out. Terminating remaining processes."));
            failed_ = true;
            finish();
        }
        return;
    }
    try {
        if (exited(epc_)) throw std::runtime_error(tr("Процесс EPC завершился.", "The EPC process exited."));
        if (enb_ && exited(enb_)) throw std::runtime_error(tr("Процесс eNB завершился.", "The eNB process exited."));
        if (state_ == State::core && !epc_ready_ && fs::exists(run_ / "online.csv")) {
            epc_ready_ = true;
            if (internet_requested_) start_internet();
            deadline_ = GetTickCount64() + 15000;
            const int error = local_check_.start(phone_gateway, check_port);
            if (error) {
                log(tr(L"Проверка HTTP недоступна на 10.0.1.1:8080 · ошибка Winsock ", L"HTTP test unavailable at 10.0.1.1:8080 · Winsock error ") + std::to_wstring(error));
            } else {
                log(tr(L"Проверка данных на телефоне · http://10.0.1.1:8080/", L"Phone data test · http://10.0.1.1:8080/"));
            }
        }
        poll_internet();
        if (state_ == State::core && epc_ready_ && internet_ != Internet::starting) {
            enb_ = launch(L"srsenb.exe", L"enb.conf --station-stop-event " + stop_name_, L"enb.log",
                          ABOVE_NORMAL_PRIORITY_CLASS);
            state_ = State::radio;
            deadline_ = GetTickCount64() + 45000;
            log(tr(L"EPC готов. eNB запущен с приоритетом AboveNormal.", L"EPC ready. eNB started with AboveNormal priority."));
        }
        if (state_ == State::radio && s1_ready_ && enb_started_) {
            state_ = State::online;
            log(tr(L"eNB и EPC подтвердили S1. Станция работает.", L"eNB and EPC confirmed S1. Station online."));
        }
        if (state_ == State::online && !s1_ready_) {
            state_ = State::radio;
            deadline_ = GetTickCount64() + 45000;
            log(tr(L"Связь eNB с ядром прервалась. Ожидаю восстановления S1.", L"eNB disconnected from the core. Waiting for S1 recovery."));
        }
        if ((state_ == State::core || state_ == State::radio) && GetTickCount64() >= deadline_) {
            throw std::runtime_error(tr("LTE не подтвердил готовность. Подробности в EPC/eNB журнале.", "LTE startup timed out. See the EPC and eNB logs."));
        }
        const auto peer = local_check_.tick([&](const std::string& address) {
            std::istringstream snapshot(status_csv());
            for (std::string line; std::getline(snapshot, line);) {
                const auto row = fields(std::move(line));
                if (row.size() == 3 && row[2] == address) return true;
            }
            return false;
        });
        if (!peer.empty()) log(tr(L"Получен запрос абонента ", L"Received request from ") + wide(peer) + tr(L" · отправлен HTTP 200.", L" · sent HTTP 200."));
        advance_sms();
    } catch (const std::exception& error) {
        log(wide(error.what()));
        stop(true);
    }
}

void Station::submit_sms(const std::vector<std::string>& numbers, std::string message, bool alert)
{
    if (state_ != State::online) throw std::runtime_error(tr("Сначала запустите сеть.", "Start the station first."));
    if (!sms_enabled_) throw std::runtime_error(tr("В текущем PLMN нет абонентов с SMS-номерами.", "No subscribers in this PLMN have SMS numbers."));
    if (sms_ || !sms_numbers_.empty()) throw std::runtime_error(tr("Предыдущая отправка ещё обрабатывается.", "The previous send is still in progress."));
    if (numbers.empty()) throw std::runtime_error(tr("Выберите абонентов с SMS-номерами.", "Select subscribers with SMS numbers."));
    while (!message.empty() && (message.back() == '\r' || message.back() == '\n')) message.pop_back();
    const auto decoded = wide(message);
    if (decoded.empty() || decoded.size() > 70 || std::any_of(decoded.begin(), decoded.end(), [](wchar_t ch) {
        return ch >= 0xD800 && ch <= 0xDFFF;
    })) throw std::runtime_error(tr("Введите до 70 символов UCS-2.", "Enter up to 70 UCS-2 characters."));
    save(run_ / "message.txt", message);
    sms_numbers_.assign(numbers.begin(), numbers.end());
    sms_alert_ = alert;
    log(std::wstring(alert ? tr(L"Рассылка 811 · получателей ", L"811 broadcast · recipients ") : tr(L"Запрошена отправка SMS · получателей ", L"SMS requested · recipients ")) +
        std::to_wstring(numbers.size()));
}

void Station::advance_sms()
{
    if (sms_ && !exited(sms_)) return;
    if (sms_) {
        DWORD status = 1;
        GetExitCodeProcess(sms_, &status);
        log(tr(L"SMS для ", L"SMS for ") + wide(sms_numbers_.front()) +
            (status == 0 ? tr(L" принято в очередь. Подтверждение придёт от телефона.", L" queued. Waiting for the handset acknowledgement.") : tr(L" не принято ядром.", L" rejected by the core.")));
        close(sms_);
        sms_numbers_.pop_front();
        if (sms_numbers_.empty()) {
            std::error_code ignored;
            fs::remove(run_ / "message.txt", ignored);
        }
    }
    if (!sms_numbers_.empty()) {
        try {
            sms_ = launch(L"srsepc.exe", std::wstring(L"--sms-send ") + sms_port + L" " +
                          wide(sms_numbers_.front()) + L" message.txt" + (sms_alert_ ? L" --alert" : L""), L"sms.log");
        } catch (const std::exception& error) {
            log(wide(error.what()));
            sms_numbers_.clear();
            std::error_code ignored;
            fs::remove(run_ / "message.txt", ignored);
        }
    }
}

std::wstring Station::drain()
{
    static constexpr const wchar_t* tags[] = {L"CTL", L"EPC", L"eNB", L"SMS", L"NAT"};
    std::wstring result;
    for (size_t i = 0; i < offsets_.size(); ++i) {
        if (run_.empty() && i != 0) break;
        const auto path = (run_.empty() ? data_ : run_) / streams[i];
        std::error_code error;
        const auto size = fs::file_size(path, error);
        if (error || size <= offsets_[i]) continue;
        std::ifstream file(path, std::ios::binary);
        file.seekg(static_cast<std::streamoff>(offsets_[i]));
        std::string chunk(static_cast<size_t>(std::min<std::uintmax_t>(size - offsets_[i], 32768)), '\0');
        file.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        chunk.resize(static_cast<size_t>(file.gcount()));
        const auto last_line = chunk.rfind('\n');
        if (last_line == std::string::npos && chunk.size() < 32768) continue;
        if (last_line != std::string::npos) chunk.resize(last_line + 1);
        offsets_[i] += chunk.size();
        std::istringstream lines(chunk);
        for (std::string line; std::getline(lines, line);) {
            if (i == 2) {
                if (line.find("S1Setup procedure completed successfully") != std::string::npos) s1_ready_ = true;
                if (line.find("S1AP socket closed.") != std::string::npos) s1_ready_ = false;
                if (line.find("==== eNodeB started ===") != std::string::npos) enb_started_ = true;
                const bool uhd_fault = line.find("[RF ") != std::string::npos &&
                    (line.find(" Underflow") != std::string::npos ||
                     line.find(" Late (detected in asynchronous thread)") != std::string::npos);
                if (uhd_fault || line.find("Max RLC retx reached for rnti=") != std::string::npos) {
                    last_radio_fault_ = GetTickCount64();
                }
            }
            if (!line.empty() && line.back() == '\r') line.pop_back();
            result += L"[" + std::wstring(tags[i]) + L"] " + wide(line) + L"\r\n";
        }
    }
    return result;
}

bool Station::radio_fault_recent() const
{
    return state_ == State::online && last_radio_fault_ != 0 && GetTickCount64() - last_radio_fault_ < 15000;
}

std::string Station::status_csv() const
{
    if (!busy() || state_ == State::stopping) return {};
    try {
        return read(run_ / "online.csv");
    } catch (const std::exception&) {
        return {};
    }
}

} // namespace lablte

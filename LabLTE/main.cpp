#include "station.h"
#include "alert_link.h"
#include "pws_selftest.h"
#include "pws_reference.h"
#include <memory>
#include "language.h"
#include "../LabSIM/card.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <ctime>
#include <fstream>
#include <future>
#include <optional>
#include <sstream>

namespace {

using namespace lablte;
using F = Subscriber;
using State = Station::State;

constexpr auto ink = RGB(36, 34, 28);
constexpr auto paper = RGB(243, 238, 224);
constexpr auto white = RGB(254, 251, 242);
constexpr auto wine = RGB(78, 35, 40);
constexpr auto olive = RGB(64, 78, 54);
constexpr auto sand = RGB(217, 207, 183);
constexpr auto amber = RGB(240, 182, 91);
constexpr auto muted = RGB(111, 102, 87);
constexpr auto terminal = RGB(43, 42, 34);

enum Control {
    start = 100, stop, restart, users_tab, logs_tab, settings_tab, autorun, open_logs, elevate,
    add_user, read_card, edit_user, import_users, send_sms, save_user, cancel_user, save_settings,
    chats_tab, chat_send, alert_all, alerts_tab, alert_connect, pws_test, pws_run, pws_cancel, pws_docs,
    message_edit, subscriber_list, log_edit, plmn_edit, earfcn_edit, band_combo,
    tx_slider, rx_slider, width_slider, language_combo, internet_check,
    chat_list, chat_history, chat_compose, alert_list, alert_host, alert_key, alert_text, pws_input, pws_output, pws_country,
    first_field = 250
};
enum class Page { users, logs, settings, editor, chats, alerts, pws };

const offline_pws::Reference& selected_pws_reference(HWND combo)
{
    const auto index = static_cast<size_t>(SendMessageW(combo, CB_GETCURSEL, 0, 0));
    return offline_pws::references[index < offline_pws::references.size() ? index : 0];
}

struct Caption {
    int id;
    const wchar_t* russian;
    const wchar_t* english;
};

struct ChatEntry {
    std::wstring heading;
    std::wstring body;
    bool queued;
};

std::wstring text(HWND control)
{
    const auto length = GetWindowTextLengthW(control);
    std::wstring result(length + 1, L'\0');
    GetWindowTextW(control, result.data(), length + 1);
    result.resize(length);
    return result;
}

bool yes(HWND window, const wchar_t* prompt)
{
    return MessageBoxW(window, prompt, L"LabLTE", MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2) == IDYES;
}

int slider_pos(HWND slider)
{
    return static_cast<int>(SendMessageW(slider, TBM_GETPOS, 0, 0));
}

std::wstring tx_gain_text(int steps)
{
    static constexpr const wchar_t* fraction[] = {L"", L",25", L",5", L",75"};
    auto label = std::to_wstring(steps / 4) + fraction[steps % 4];
    if (language == Language::english) std::replace(label.begin(), label.end(), L',', L'.');
    return label;
}

std::wstring frequency(unsigned tenths)
{
    auto label = std::to_wstring(tenths / 10);
    if (tenths % 10) label += std::wstring(tr(L",", L".")) + std::to_wstring(tenths % 10);
    return label;
}

std::wstring band_frequencies(const LteBand& band)
{
    return L"DL " + frequency(band.dl_low) + L"–" + frequency(band.dl_low + band.channels) +
           L"  /  UL " + frequency(band.ul_low) + L"–" + frequency(band.ul_low + band.channels) + tr(L" МГц", L" MHz");
}

std::optional<unsigned> earfcn_value(HWND field)
{
    const auto value = text(field);
    if (value.empty() || value.find_first_not_of(L"0123456789") != std::wstring::npos) return std::nullopt;
    return static_cast<unsigned>(std::stoul(value));
}

std::optional<fs::path> csv_file(HWND owner, const wchar_t* title)
{
    wchar_t file[32768]{};
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrTitle = title;
    dialog.lpstrFilter = tr(L"Базы CSV (*.csv)\0*.csv\0Все файлы\0*.*\0",
                            L"CSV files (*.csv)\0*.csv\0All files\0*.*\0");
    dialog.lpstrFile = file;
    dialog.nMaxFile = static_cast<DWORD>(std::size(file));
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (!GetOpenFileNameW(&dialog)) return std::nullopt;
    return fs::path(file);
}

std::string chat_number(const Subscriber& user)
{
    const auto& number = user.values[F::number];
    return !number.empty() && number.front() == '+' ? number.substr(1) : number;
}

std::string chat_text(const std::string& encoded)
{
    if (encoded.empty() || encoded.size() % 2 != 0 || encoded.size() > 9000) return {};
    std::string result;
    result.reserve(encoded.size() / 2);
    for (size_t i = 0; i < encoded.size(); i += 2) {
        unsigned value = 0;
        const auto end = encoded.data() + i + 2;
        const auto decoded = std::from_chars(end - 2, end, value, 16);
        if (decoded.ec != std::errc{} || decoded.ptr != end || value == 0) return {};
        result.push_back(static_cast<char>(value));
    }
    return result;
}

struct App {
    explicit App(HINSTANCE instance) : instance(instance), station(install_directory(), data_directory()) {}
    ~App();

    HINSTANCE instance;
    HWND window = nullptr;
    Station station;
    Settings settings;
    std::vector<Subscriber> users;
    std::wstring radio;
    std::string last_snapshot;
    std::vector<std::string> chat_peers, alert_recipients;
    std::map<std::string, std::deque<ChatEntry>> chat_entries;
    std::vector<Caption> captions;
    std::map<std::string, std::wstring> chat_drafts;
    std::string draft_peer;
    std::uintmax_t chat_offset = 0;
    std::vector<size_t> width_choices;
    Page page = Page::users;
    std::array<HWND, static_cast<int>(first_field) + F::field_count> controls{};
    HFONT body = nullptr, mono = nullptr, title = nullptr, brand = nullptr;
    HBRUSH paper_brush = nullptr, white_brush = nullptr, terminal_brush = nullptr;
    unsigned dpi = 96;
    bool admin = elevated(), closing = false, restarting = false, auto_recover = false;
    int edited = -1;
    ULONGLONG next_usb = 0;
    unsigned missed_usb = 0;
    ULONGLONG retry_at = 0, online_since = 0;
    size_t recovery_attempts = 0;
    std::future<labsim::CardInfo> pending_card;
    std::optional<AlertEndpoint> alert_endpoint;
    std::future<AlertResult> pending_alert;
    AlertResult current_alert{AlertState::offline, {}};
    ULONGLONG next_alert_poll = 0;
    std::shared_ptr<std::atomic_bool> pws_cancel_token;
    std::future<PwsSelftestResult> pending_pws;
    std::uint64_t remote_pws_job{};
    DiagnosticReport diagnostic_report;
    void start_pws(const offline_pws::Reference& reference, bool remote = false);
    void poll_pws();

    int px(int value) const { return MulDiv(value, dpi, 96); }
    HWND c(int id) const { return controls[id]; }
    void init();
    void apply_language();
    void choose_language();
    void place(int id, int x, int y, int width, int height, bool visible = true);
    void layout();
    void paint();
    void draw_button(const DRAWITEMSTRUCT& item);
    void action(int id);
    void tick();
    void show(Page target);
    void render_users();
    void load_chat_choices();
    void refresh_alert_targets();
    void read_chat();
    void show_chat();
    void send_chat();
    void toggle_alert_link();
    void poll_alert_link();
    void render_alert_link();
    std::string selected_chat() const;
    void begin_edit(int row, const labsim::CardInfo* card = nullptr);
    void refresh_controls();
    void append_log(std::wstring text);
    void report(const std::exception& error);
    void save_station_settings();
    const LteBand& selected_band() const;
    void choose_band();
    void configure_width_slider(const LteBand& band, unsigned preferred_prb);
    void launch_station();
    void schedule_recovery();
};

App::~App()
{
    if (pws_cancel_token) pws_cancel_token->store(true);
    if (pending_pws.valid()) pending_pws.wait();
    for (const auto font : {body, mono, title, brand}) if (font) DeleteObject(font);
    for (const auto brush : {paper_brush, white_brush, terminal_brush}) if (brush) DeleteObject(brush);
}

void App::init()
{
    try {
        const auto preference = station.data() / "language.txt";
        if (fs::exists(preference) && read(preference).compare(0, 2, "en") == 0) language = Language::english;
    } catch (const std::exception& error) {
        station.log(wide(error.what()));
    }
    dpi = GetDpiForWindow(window);
    const auto font = [&](int size, int weight, const wchar_t* face) {
        return CreateFontW(-px(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
    };
    body = font(15, FW_MEDIUM, L"Segoe UI");
    mono = font(13, FW_NORMAL, L"Consolas");
    title = font(39, FW_NORMAL, L"Georgia");
    brand = font(35, FW_BOLD, L"Georgia");
    paper_brush = CreateSolidBrush(paper);
    white_brush = CreateSolidBrush(white);
    terminal_brush = CreateSolidBrush(terminal);

    const auto make = [&](int id, const wchar_t* type, const wchar_t* value, DWORD style, DWORD ex = 0) {
        controls[id] = CreateWindowExW(ex, type, value, WS_CHILD | WS_TABSTOP | style, 0, 0, 0, 0, window,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
        SendMessageW(c(id), WM_SETFONT, reinterpret_cast<WPARAM>(body), FALSE);
    };
    const auto button = [&](int id, const wchar_t* ru, const wchar_t* en) {
        make(id, L"BUTTON", tr(ru, en), BS_OWNERDRAW);
        captions.push_back({id, ru, en});
    };
    button(start, L"  Запустить LTE", L"  Start LTE");
    button(stop, L"  Остановить", L"  Stop");
    button(restart, L"  Перезапустить", L"  Restart");
    button(users_tab, L"Абоненты", L"Subscribers");
    button(logs_tab, L"Журнал", L"Log");
    button(settings_tab, L"Настройки", L"Settings");
    button(chats_tab, L"Чаты", L"Chats");
    button(alerts_tab, L"Связь оповещений", L"Alert link");
    button(alert_connect, L"Подключить", L"Connect");
    button(pws_test, L"CMAS / PWS", L"CMAS / PWS");
    button(pws_run, L"Запустить тест", L"Run test");
    button(pws_cancel, L"Отменить тест", L"Cancel test");
    button(pws_docs, L"Официальная справка", L"Official documentation");
    make(pws_country, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL);
    make(pws_input, L"EDIT", L"Учебная проверка: шторм", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(pws_input), EM_SETLIMITTEXT, 300, 0);
    make(pws_output, L"EDIT", L"NO RF / NO UHD / OFFLINE", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    EnableWindow(c(pws_cancel), FALSE);
    button(autorun, L"Автозапуск выключен", L"Autostart off");
    button(open_logs, L"Папка журналов", L"Open logs");
    button(elevate, L"Права администратора…", L"Run as administrator…");
    button(add_user, L"Новый", L"New");
    button(read_card, L"Считать SIM", L"Read SIM");
    button(edit_user, L"Редактировать", L"Edit");
    button(import_users, L"Импорт CSV", L"Import CSV");
    button(send_sms, L"Отправить выбранным", L"Send to selected");
    button(chat_send, L"Отправить", L"Send");
    button(alert_all, L"Выбрать всех", L"Select all");
    button(save_user, L"Сохранить", L"Save");
    button(cancel_user, L"Отмена", L"Cancel");
    button(save_settings, L"Сохранить настройки", L"Save settings");
    make(message_edit, L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(message_edit), EM_SETLIMITTEXT, 70, 0);
    make(chat_list, L"LISTBOX", L"", LBS_NOTIFY | WS_VSCROLL | LBS_NOINTEGRALHEIGHT, WS_EX_CLIENTEDGE);
    make(alert_list, L"LISTBOX", L"", LBS_EXTENDEDSEL | LBS_NOTIFY | WS_VSCROLL | LBS_NOINTEGRALHEIGHT,
         WS_EX_CLIENTEDGE);
    make(chat_history, L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(chat_history), EM_SETLIMITTEXT, 260000, 0);
    make(chat_compose, L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(chat_compose), EM_SETLIMITTEXT, 70, 0);
    make(alert_host, L"EDIT", L"127.0.0.1", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(alert_host), EM_SETLIMITTEXT, 253, 0);
    make(alert_key, L"EDIT", L"", ES_AUTOHSCROLL | ES_PASSWORD, WS_EX_CLIENTEDGE);
    SendMessageW(c(alert_key), EM_SETLIMITTEXT, 64, 0);
    make(alert_text, L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    make(log_edit, L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(c(log_edit), WM_SETFONT, reinterpret_cast<WPARAM>(mono), FALSE);
    SendMessageW(c(log_edit), EM_SETLIMITTEXT, 140000, 0);
    make(subscriber_list, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER, WS_EX_CLIENTEDGE);
    ListView_SetExtendedListViewStyle(c(subscriber_list), LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    ListView_SetBkColor(c(subscriber_list), white);
    ListView_SetTextBkColor(c(subscriber_list), white);
    ListView_SetTextColor(c(subscriber_list), ink);
    for (int i = 0; i < 5; ++i) {
        LVCOLUMNW column{};
        column.mask = LVCF_WIDTH;
        column.cx = px(i == 2 ? 152 : 130);
        ListView_InsertColumn(c(subscriber_list), i, &column);
    }
    make(plmn_edit, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER, WS_EX_CLIENTEDGE);
    make(earfcn_edit, L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER, WS_EX_CLIENTEDGE);
    make(band_combo, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL);
    make(language_combo, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL);
    SendMessageW(c(language_combo), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Русский"));
    SendMessageW(c(language_combo), CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"English"));
    make(internet_check, L"BUTTON", L"", BS_AUTOCHECKBOX);
    SendMessageW(c(band_combo), CB_SETDROPPEDWIDTH, px(429), 0);
    SendMessageW(c(plmn_edit), EM_SETLIMITTEXT, 6, 0);
    SendMessageW(c(earfcn_edit), EM_SETLIMITTEXT, 5, 0);
    const auto slider = [&](int id, int maximum, int ticks, int page_step) {
        make(id, TRACKBAR_CLASSW, L"", TBS_HORZ | TBS_AUTOTICKS);
        SendMessageW(c(id), TBM_SETRANGEMAX, FALSE, maximum);
        SendMessageW(c(id), TBM_SETTICFREQ, ticks, 0);
        SendMessageW(c(id), TBM_SETPAGESIZE, 0, page_step);
    };
    slider(tx_slider, tx_gain_steps, 40, 20);
    slider(rx_slider, rx_gain_max, 10, 5);
    slider(width_slider, static_cast<int>(channel_widths.size()) - 1, 1, 1);
    for (int i = 0; i < F::field_count; ++i) {
        const auto style = i == F::key || i == F::op ? ES_AUTOHSCROLL | ES_PASSWORD : ES_AUTOHSCROLL;
        make(first_field + i, L"EDIT", L"", style, WS_EX_CLIENTEDGE);
        SendMessageW(c(first_field + i), EM_SETLIMITTEXT, 100, 0);
    }
    try {
        users = load_subscribers(station.data());
        const auto file = station.data() / "settings.txt";
        if (fs::exists(file)) {
            std::istringstream input(read(file));
            std::string plmn;
            Settings stored;
            if (!(input >> plmn >> stored.earfcn >> stored.tx_gain)) {
                throw std::runtime_error(tr("Не удалось прочитать сохранённые настройки LTE.", "Could not read the saved LTE settings."));
            }
            stored.plmn = wide(plmn);
            if (input >> std::ws && input.peek() != std::char_traits<char>::eof()) {
                if (!(input >> stored.rx_gain >> stored.resource_blocks)) {
                    throw std::runtime_error(tr("Не удалось прочитать усиление RX или ширину LTE.", "Could not read the RX gain or LTE bandwidth."));
                }
                std::string legacy_vops;
                if (input >> legacy_vops) input >> stored.internet;
            }
            validate_settings(stored);
            settings = std::move(stored);
        }
    } catch (const std::exception& error) {
        report(error);
    }
    apply_language();
    show(Page::users);
    station.log(L"LabLTE 1.1.0 · Windows");
    SetTimer(window, 1, 400, nullptr);
    tick();
}

void App::apply_language()
{
    const auto english = language == Language::english;
    SendMessageW(c(language_combo), CB_SETCURSEL, english ? 1 : 0, 0);
    SetWindowTextW(window, tr(L"LabLTE · Лабораторная станция", L"LabLTE · Lab station"));
    for (const auto& caption : captions) SetWindowTextW(c(caption.id), tr(caption.russian, caption.english));
    if (autostart_enabled()) SetWindowTextW(c(autorun), tr(L"Автозапуск включён", L"Autostart on"));
    if (pending_card.valid()) SetWindowTextW(c(read_card), tr(L"Читаю SIM…", L"Reading SIM…"));
    SetWindowTextW(c(internet_check), tr(L"Интернет через ПК", L"Internet via PC"));

    const wchar_t* headings[] = {tr(L"Абонент", L"Subscriber"), tr(L"Номер", L"Number"), L"IMSI",
                                 tr(L"Регистрация", L"Registration"), L"IPv4"};
    for (int i = 0; i < static_cast<int>(std::size(headings)); ++i) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT;
        column.pszText = const_cast<wchar_t*>(headings[i]);
        ListView_SetColumn(c(subscriber_list), i, &column);
    }
    const auto band = c(band_combo);
    const auto selected = SendMessageW(band, CB_GETCURSEL, 0, 0);
    SendMessageW(band, CB_RESETCONTENT, 0, 0);
    for (const auto& item : lte_bands) {
        const auto label = L"B" + std::to_wstring(item.number) + L"   " + band_frequencies(item);
        SendMessageW(band, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
    }
    SendMessageW(band, CB_SETCURSEL, selected == CB_ERR ? 0 : selected, 0);
    const auto country = c(pws_country);
    const auto country_index = SendMessageW(country, CB_GETCURSEL, 0, 0);
    SendMessageW(country, CB_RESETCONTENT, 0, 0);
    for (const auto& reference : offline_pws::references) {
        const auto label = wide(std::string(tr(reference.russian, reference.english)) + " · " + std::string(reference.system));
        SendMessageW(country, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
    }
    SendMessageW(country, CB_SETCURSEL, country_index == CB_ERR ? 0 : country_index, 0);
    load_chat_choices();
    show_chat();
    render_alert_link();
    render_users();
    InvalidateRect(window, nullptr, FALSE);
}

void App::choose_language()
{
    const auto selection = SendMessageW(c(language_combo), CB_GETCURSEL, 0, 0);
    if (selection == CB_ERR) return;
    const auto next = selection == 1 ? Language::english : Language::russian;
    if (next == language) return;
    try {
        save(station.data() / "language.txt", next == Language::english ? "en\n" : "ru\n");
    } catch (...) {
        SendMessageW(c(language_combo), CB_SETCURSEL, language == Language::english ? 1 : 0, 0);
        throw;
    }
    language = next;
    apply_language();
}

void App::place(int id, int x, int y, int width, int height, bool visible)
{
    MoveWindow(c(id), px(x), px(y), px(std::max(0, width)), px(height), TRUE);
    ShowWindow(c(id), visible ? SW_SHOWNA : SW_HIDE);
}

void App::layout()
{
    if (!body) return;
    RECT rect{};
    GetClientRect(window, &rect);
    const int width = MulDiv(rect.right, 96, dpi);
    const int height = MulDiv(rect.bottom, 96, dpi);
    constexpr int left = 252;
    const int content = width - left - 28;
    place(start, 22, 160, 180, 39);
    place(stop, 22, 204, 180, 37);
    place(restart, 22, 246, 180, 37);
    place(elevate, 22, 298, 180, 36, !admin);
    place(pws_test, 22, 345, 180, 37);
    const bool pws_page = page == Page::pws;
    place(pws_country, left, 175, 375, 195, pws_page);
    place(pws_docs, left + 387, 173, 206, 33, pws_page);
    place(pws_input, left, 245, content, 32, pws_page);
    place(pws_run, left, 290, 160, 36, pws_page);
    place(pws_cancel, left + 172, 290, 160, 36, pws_page);
    place(pws_output, left, 365, content, std::max(80, height - 396), pws_page);
    place(autorun, 22, height - 108, 180, 35);
    place(open_logs, 22, height - 67, 180, 35);
    place(users_tab, left, 93, 120, 34);
    place(logs_tab, left + 125, 93, 120, 34);
    place(settings_tab, left + 250, 93, 120, 34);
    place(chats_tab, left + 375, 93, 120, 34);
    place(alerts_tab, left + 500, 93, std::min(content - 500, 195), 34);
    const bool user_page = page == Page::users;
    const bool editing = page == Page::editor;
    const bool setting = page == Page::settings;
    const bool chat = page == Page::chats;
    const bool link = page == Page::alerts;
    place(alert_host, left, 173, std::min(content - 170, 375), 31, link);
    place(alert_key, left, 237, std::min(content - 170, 375), 31, link);
    place(alert_connect, left + std::min(content - 170, 375) + 10, 237, 145, 31, link);
    place(alert_text, left, 370, content, height - 405, link);
    const bool alert = chat && selected_chat() == alert_number;
    const int dialog_x = left + 226;
    const int dialog_width = content - 226;
    const int history_y = alert ? 274 : 179;
    place(chat_list, left, 149, 210, height - 177, chat);
    place(alert_list, dialog_x, 176, dialog_width - 136, 80, alert);
    place(alert_all, width - 153, 176, 125, 34, alert);
    place(chat_history, dialog_x, history_y, dialog_width, height - history_y - 117, chat);
    place(chat_compose, dialog_x, height - 99, dialog_width - 160, 63, chat);
    place(chat_send, width - 174, height - 99, 146, 39, chat);
    place(add_user, left, 142, 82, 34, user_page);
    place(read_card, left + 90, 142, 113, 34, user_page);
    place(edit_user, left + 211, 142, 135, 34, user_page);
    place(import_users, left + 354, 142, 118, 34, user_page);
    place(subscriber_list, left, 187, content, height - 332, user_page);
    ListView_SetColumnWidth(c(subscriber_list), 0, px(std::max(140, content - 517)));
    ListView_SetColumnWidth(c(subscriber_list), 1, px(106));
    ListView_SetColumnWidth(c(subscriber_list), 2, px(142));
    ListView_SetColumnWidth(c(subscriber_list), 3, px(136));
    ListView_SetColumnWidth(c(subscriber_list), 4, px(119));
    place(message_edit, left, height - 107, content - 205, 72, user_page);
    place(send_sms, width - 224, height - 107, 196, 43, user_page);
    place(log_edit, left, 145, content, height - 179, page == Page::logs);
    place(band_combo, left, 177, std::min(content - 280, 288), 310, setting);
    const int band_box_width = std::min(content - 280, 288);
    place(plmn_edit, left + band_box_width + 16, 177, 115, 29, setting);
    place(earfcn_edit, left + band_box_width + 147, 177, 112, 29, setting);
    const int slider_width = std::min(content - 128, 595);
    place(tx_slider, left, 286, slider_width, 31, setting);
    place(rx_slider, left, 355, slider_width, 31, setting);
    place(width_slider, left, 424, slider_width, 31, setting);
    place(save_settings, left, 487, 186, 36, setting);
    place(language_combo, left + 210, 495, 165, 100, setting);
    place(internet_check, left + 405, 492, 180, 28, setting);
    const int column_width = std::min(300, (content - 28) / 2);
    for (int i = 0; i < F::field_count; ++i) {
        place(first_field + i, left + (i / 6) * (column_width + 28), 173 + (i % 6) * 58,
              column_width, 29, editing);
    }
    place(save_user, left, 542, 135, 36, editing);
    place(cancel_user, left + 144, 542, 110, 36, editing);
    InvalidateRect(window, nullptr, FALSE);
}

void App::paint()
{
    PAINTSTRUCT context{};
    const auto dc = BeginPaint(window, &context);
    RECT bounds{};
    GetClientRect(window, &bounds);
    const int width = MulDiv(bounds.right, 96, dpi);
    const int height = MulDiv(bounds.bottom, 96, dpi);
    const auto block = [&](int x, int y, int w, int h, COLORREF color) {
        RECT area{px(x), px(y), px(x + w), px(y + h)};
        const auto brush = CreateSolidBrush(color);
        FillRect(dc, &area, brush);
        DeleteObject(brush);
    };
    const auto label = [&](int x, int y, const std::wstring& value, HFONT font, COLORREF color) {
        SelectObject(dc, font);
        SetTextColor(dc, color);
        SetBkMode(dc, TRANSPARENT);
        TextOutW(dc, px(x), px(y), value.c_str(), static_cast<int>(value.size()));
    };
    FillRect(dc, &bounds, paper_brush);
    block(0, 0, 225, height, wine);
    block(0, 0, 225, 7, amber);
    block(225, 0, 6, height, sand);
    label(22, 26, L"LabLTE", brand, white);
    label(23, 74, tr(L"ЛАБОРАТОРНАЯ СТАНЦИЯ", L"LAB STATION"), mono, sand);
    const auto state = station.state();
    const auto radio_fault = station.radio_fault_recent();
    const wchar_t* state_text = tr(L"Сеть остановлена", L"Station stopped");
    switch (state) {
        case State::core: state_text = tr(L"Запуск ядра", L"Starting EPC"); break;
        case State::radio: state_text = tr(L"Подключение eNB", L"Connecting eNB"); break;
        case State::online: state_text = radio_fault ? tr(L"Сбой радиосвязи", L"Radio fault") : tr(L"Станция запущена", L"Station online"); break;
        case State::stopping: state_text = tr(L"Остановка", L"Stopping"); break;
        case State::failed: state_text = tr(L"Сбой станции", L"Station fault"); break;
        default: break;
    }
    block(23, 116, 10, 10, state == State::online && !radio_fault ? RGB(176, 202, 117) : amber);
    label(42, 110, state_text, body, white);
    label(23, height - 144, wide(LABLTE_VERSION), mono, sand);
    const auto heading = page == Page::pws ? L"CMAS / PWS" : page == Page::alerts ? tr(L"Связь оповещений", L"Alert link") :
                         page == Page::chats ? L"Чаты" : page == Page::logs ? tr(L"Журнал станции", L"Station log") :
                         page == Page::settings ? tr(L"Настройки", L"Settings") :
                         page == Page::editor ? (edited < 0 ? tr(L"Новый абонент", L"New subscriber") :
                             tr(L"Карточка абонента", L"Subscriber details")) : tr(L"Абоненты", L"Subscribers");
    label(251, 29, heading, title, ink);
    const int signal_x = width - 217;
    block(signal_x, 31, 189, 47, sand);
    for (int i = 0; i < 4; ++i) block(signal_x + 12 + i * 6, 62 - (i + 1) * 4, 3, (i + 1) * 4,
                                         radio.empty() ? muted : olive);
    label(signal_x + 45, 37, L"B210  /  USB", mono, ink);
    label(signal_x + 45, 55, radio.empty() ? tr(L"Не обнаружен", L"Not detected") : tr(L"Обнаружен", L"Detected"), mono, ink);
    block(252, 131, width - 280, 1, muted);

    if (page == Page::users) {
        label(253, height - 133, tr(L"SMS  /  выберите одного или нескольких абонентов", L"SMS  /  Select one or more subscribers"), body, ink);
        label(width - 223, height - 54, std::to_wstring(GetWindowTextLengthW(c(message_edit))) + L" / 70", mono, muted);
    } else if (page == Page::chats) {
        const auto current = selected_chat();
        const bool alert = current == alert_number;
        label(478, 150, alert ? tr(L"811 · Получатели рассылки", L"811 · Broadcast recipients") : tr(L"Номер ПК  09051945", L"PC number  09051945"), body, muted);
        label(width - 173, height - 53, std::to_wstring(GetWindowTextLengthW(c(chat_compose))) + L" / 70", mono, muted);
    } else if (page == Page::pws) {
        label(253, 148, tr(L"Страна для справки", L"Country reference"), body, ink);
        label(253, 219, tr(L"Учебный текст для модели очереди", L"Test text for the queue model"), body, ink);
        label(253, 339, tr(L"Офлайн-проверки кодека, очереди, RRC и MAC", L"Offline codec, queue, RRC and MAC checks"), body, ink);
    } else if (page == Page::alerts) {
        label(253, 148, tr(L"IP или имя ПК с OsmoCBC · TCP 12346", L"OsmoCBC address or hostname · TCP 12346"), body, ink);
        label(253, 213, tr(L"Ключ подключения из OsmoCBC", L"Connection key from OsmoCBC"), body, ink);
        const wchar_t* state = L"";
        switch (current_alert.state) {
            case AlertState::offline: state = tr(L"Канал отключён", L"Channel disconnected"); break;
            case AlertState::connecting: state = tr(L"Подключаюсь…", L"Connecting…"); break;
            case AlertState::connected: state = tr(L"Защищённое соединение активно", L"Encrypted connection active"); break;
            case AlertState::unreachable: state = tr(L"OsmoCBC недоступен. Повторяю попытку…", L"OsmoCBC unreachable. Retrying…"); break;
            case AlertState::rejected: state = tr(L"Проверьте ключ и часы на обоих ПК.", L"Check the key and both computers’ clocks."); break;
            case AlertState::invalid_response: state = tr(L"Ответ OsmoCBC не прошёл проверку.", L"OsmoCBC response could not be verified."); break;
        }
        label(253, 282, state, body, current_alert.state == AlertState::connected ? olive : wine);
        if (current_alert.emission) {
            block(252, 310, width - 280, 29, amber);
            label(261, 315, tr(L"ВЫБРОС · ИГРОВОЕ ОПОВЕЩЕНИЕ", L"EMISSION · GAME ALERT"), mono, ink);
        }
        label(253, 345, tr(L"Текущее игровое оповещение", L"Current game alert"), body, ink);
    } else if (page == Page::settings) {
        const int band_box_width = std::min(width - 560, 288);
        label(253, 153, L"LTE Band · FDD", body, ink);
        label(253 + band_box_width + 16, 153, L"PLMN", body, ink);
        label(253 + band_box_width + 147, 153, L"DL EARFCN", body, ink);
        const auto& band = selected_band();
        label(253, 215, band_frequencies(band), mono, ink);
        const auto earfcn = earfcn_value(c(earfcn_edit));
        if (earfcn && lte_band_for_earfcn(*earfcn) == &band) {
            const auto offset = *earfcn - band.first_earfcn;
            label(253, 234, tr(L"Центр DL ", L"DL centre ") + frequency(band.dl_low + offset) +
                  L" / UL " + frequency(band.ul_low + offset) + tr(L" МГц", L" MHz"), mono, olive);
        } else {
            label(253, 234, tr(L"DL EARFCN вне выбранного Band", L"DL EARFCN is outside the selected band"), mono, wine);
        }
        const int slider_width = std::min(width - 408, 595);
        const int value_x = 266 + slider_width;
        const auto& channel = channel_widths[width_choices[slider_pos(c(width_slider))]];
        label(253, 266, tr(L"Усиление TX · передача", L"TX gain"), body, ink);
        label(253, 335, tr(L"Усиление RX · приём", L"RX gain"), body, ink);
        label(253, 404, tr(L"Ширина канала LTE", L"LTE bandwidth"), body, ink);
        label(value_x, 292, tx_gain_text(slider_pos(c(tx_slider))) + tr(L" дБ", L" dB"), mono, olive);
        label(value_x, 361, std::to_wstring(slider_pos(c(rx_slider))) + tr(L" дБ", L" dB"), mono, olive);
        label(value_x, 423, std::wstring(channel.mhz) + tr(L" МГц", L" MHz"), mono, olive);
        label(value_x, 441, std::to_wstring(channel.resource_blocks) + L" PRB", mono, muted);
        const auto range = [&](int y, const std::wstring& min, const std::wstring& max) {
            label(257, y, min, mono, muted);
            label(252 + slider_width - 63, y, max, mono, muted);
        };
        range(314, tr(L"0 дБ", L"0 dB"), tr(L"89,75 дБ", L"89.75 dB"));
        range(383, tr(L"0 дБ", L"0 dB"), tr(L"76 дБ", L"76 dB"));
        range(452, std::wstring(channel_widths[width_choices.front()].mhz) + tr(L" МГц", L" MHz"),
                   std::wstring(channel_widths[width_choices.back()].mhz) + tr(L" МГц", L" MHz"));
        label(462, 472, tr(L"Язык приложения", L"Language"), body, ink);
        label(253, 544, tr(L"Новые параметры применяются при следующем запуске LTE.", L"LTE settings apply when the station starts again."), body, muted);
        label(253, 569, tr(L"APN телефона  internet     ·     Проверка  http://10.0.1.1:8080/", L"Phone APN  internet     ·     Test  http://10.0.1.1:8080/"), mono, muted);
        const wchar_t* nat_status[] = {L"", tr(L"Запуск WinNAT…", L"Starting WinNAT…"), tr(L"WinNAT активен", L"WinNAT active"), tr(L"WinNAT недоступен", L"WinNAT unavailable")};
        label(746, 569, nat_status[static_cast<size_t>(station.internet())], mono, muted);
    } else if (page == Page::editor) {
        const wchar_t* names[] = {tr(L"Имя", L"Name"), tr(L"Алгоритм (mil / xor)", L"Algorithm (mil / xor)"), tr(L"IMSI (15 цифр)", L"IMSI (15 digits)"), L"Ki (32 hex)",
                                  tr(L"Тип OP (op / opc)", L"OP type (op / opc)"), L"OP / OPc (32 hex)", L"AMF (4 hex)", L"SQN (12 hex)",
                                  L"QCI (1–9)", tr(L"IP-адрес / dynamic", L"IP address / dynamic"), tr(L"Номер для SMS", L"SMS number")};
        const int content = width - 280;
        const int column = std::min(300, (content - 28) / 2);
        for (int i = 0; i < F::field_count; ++i) label(253 + (i / 6) * (column + 28), 151 + (i % 6) * 58,
                                                   names[i], body, ink);
        label(252, 507, tr(L"Ki и OP/OPc берутся из профиля персонализации SIM.", L"Use Ki and OP/OPc from the SIM personalisation profile."), body, muted);
    }
    EndPaint(window, &context);
}

void App::draw_button(const DRAWITEMSTRUCT& item)
{
    const auto id = item.CtlID;
    const bool disabled = item.itemState & ODS_DISABLED;
    const bool pressed = item.itemState & ODS_SELECTED;
    const bool active_tab = (id == users_tab && (page == Page::users || page == Page::editor)) ||
                            (id == logs_tab && page == Page::logs) || (id == settings_tab && page == Page::settings) ||
                            (id == chats_tab && page == Page::chats) || (id == alerts_tab && page == Page::alerts) || (id == pws_test && page == Page::pws);
    const bool prominent = id == start || id == send_sms || id == chat_send || id == save_user || id == save_settings ||
                           id == alert_connect || active_tab;
    const auto background = disabled ? sand : prominent ? (pressed ? wine : olive) : pressed ? sand : white;
    const auto foreground = disabled ? muted : prominent ? white : ink;
    const auto brush = CreateSolidBrush(background);
    FillRect(item.hDC, &item.rcItem, brush);
    DeleteObject(brush);
    if (!prominent) FrameRect(item.hDC, &item.rcItem, reinterpret_cast<HBRUSH>(GetStockObject(GRAY_BRUSH)));
    SetBkMode(item.hDC, TRANSPARENT);
    SetTextColor(item.hDC, foreground);
    SelectObject(item.hDC, body);
    auto label = text(item.hwndItem);
    RECT area = item.rcItem;
    DrawTextW(item.hDC, label.data(), static_cast<int>(label.size()), &area,
              DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS);
    if (item.itemState & ODS_FOCUS) {
        InflateRect(&area, -px(4), -px(4));
        DrawFocusRect(item.hDC, &area);
    }
}

void App::show(Page target)
{
    page = target;
    if (page == Page::chats) {
        load_chat_choices();
        refresh_alert_targets();
        read_chat();
        show_chat();
    }
    if (page == Page::settings) {
        const auto* band = lte_band_for_earfcn(settings.earfcn);
        SendMessageW(c(band_combo), CB_SETCURSEL, band - lte_bands.data(), 0);
        configure_width_slider(*band, settings.resource_blocks);
        SetWindowTextW(c(plmn_edit), settings.plmn.c_str());
        SetWindowTextW(c(earfcn_edit), std::to_wstring(settings.earfcn).c_str());
        SendMessageW(c(tx_slider), TBM_SETPOS, TRUE, std::lround(settings.tx_gain * 4.0));
        SendMessageW(c(rx_slider), TBM_SETPOS, TRUE, settings.rx_gain);
        SendMessageW(c(internet_check), BM_SETCHECK, settings.internet ? BST_CHECKED : BST_UNCHECKED, 0);
    }
    layout();
    refresh_controls();
    for (const auto id : {users_tab, logs_tab, settings_tab, chats_tab, alerts_tab, pws_test}) InvalidateRect(c(id), nullptr, TRUE);
}

std::string App::selected_chat() const
{
    const auto selected = SendMessageW(c(chat_list), LB_GETCURSEL, 0, 0);
    return selected >= 0 && static_cast<size_t>(selected) < chat_peers.size() ? chat_peers[selected] : std::string{};
}

void App::load_chat_choices()
{
    const auto previous = selected_chat();
    const auto list = c(chat_list);
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    chat_peers.clear();
    const auto add = [&](const std::string& number, const std::wstring& label) {
        const auto index = SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
        if (index >= 0) {
            chat_peers.push_back(number);
            if (previous == number) SendMessageW(list, LB_SETCURSEL, index, 0);
        }
    };
    add(alert_number, tr(L"811 · Аварийный", L"811 · Emergency"));
    for (const auto& user : users) {
        const auto number = chat_number(user);
        if (!number.empty()) add(number, wide(user.values[F::name]) + L" · " + wide(number));
    }
    if (SendMessageW(list, LB_GETCURSEL, 0, 0) == LB_ERR) {
        SendMessageW(list, LB_SETCURSEL, chat_peers.size() > 1 ? 1 : 0, 0);
    }
}

void App::refresh_alert_targets()
{
    const auto list = c(alert_list);
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    alert_recipients.clear();
    const auto plmn = station.busy() ? station.active_plmn() : utf8(settings.plmn);
    for (const auto& user : users) {
        const auto number = chat_number(user);
        if (number.empty() || user.values[F::imsi].compare(0, plmn.size(), plmn) != 0) continue;
        const auto label = wide(user.values[F::name]) + L" · " + wide(number);
        if (SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str())) >= 0) {
            alert_recipients.push_back(number);
        }
    }
}

void App::read_chat()
{
    const auto path = station.data() / "chats.tsv";
    std::error_code error;
    const auto bytes = fs::file_size(path, error);
    if (error || bytes == chat_offset) return;
    if (bytes < chat_offset) {
        chat_offset = 0;
        chat_entries.clear();
    }
    std::ifstream file(path, std::ios::binary);
    file.seekg(static_cast<std::streamoff>(chat_offset));
    bool changed = false;
    const auto current = selected_chat();
    for (unsigned count = 0; count < 256; ++count) {
        std::string line;
        if (!std::getline(file, line) || file.eof()) break;
        chat_offset += line.size() + 1;
        std::istringstream row(line);
        std::string epoch, from, to, encoded;
        if (!std::getline(row, epoch, '\t') || !std::getline(row, from, '\t') ||
            !std::getline(row, to, '\t') || !std::getline(row, encoded)) continue;
        const auto key = from == alert_number ? from : from == pc_number ? to : to == pc_number ? from : "";
        if (key.empty()) continue;
        const auto body = chat_text(encoded);
        if (body.empty()) continue;
        std::time_t timestamp = 0;
        const auto parsed = std::from_chars(epoch.data(), epoch.data() + epoch.size(), timestamp);
        std::tm local{};
        if (parsed.ec != std::errc{} || parsed.ptr != epoch.data() + epoch.size() || localtime_s(&local, &timestamp)) continue;
        wchar_t time[32]{};
        std::wcsftime(time, std::size(time), L"%d.%m %H:%M", &local);
        auto display = std::wstring(time) + L"  " + wide(from);
        if (from == alert_number) display += L" → " + wide(to);
        auto& history = chat_entries[key];
        history.push_back({std::move(display), wide(body), to != pc_number});
        if (history.size() > 120) history.pop_front();
        changed = changed || key == current;
    }
    if (changed && page == Page::chats) show_chat();
}

void App::show_chat()
{
    const auto current = selected_chat();
    if (current != draft_peer) {
        if (!draft_peer.empty()) chat_drafts[draft_peer] = text(c(chat_compose));
        draft_peer = current;
        const auto draft = chat_drafts.find(current);
        SetWindowTextW(c(chat_compose), draft == chat_drafts.end() ? L"" : draft->second.c_str());
    }
    const auto rows = chat_entries.find(current);
    std::wstring history;
    if (rows != chat_entries.end()) {
        for (const auto& row : rows->second) {
            history += row.heading;
            if (row.queued) history += tr(L"  ·  принято ядром", L"  ·  accepted by EPC");
            history += L"\r\n" + row.body + L"\r\n\r\n";
        }
    }
    const auto control = c(chat_history);
    SetWindowTextW(control, history.c_str());
    SendMessageW(control, EM_SETSEL, -1, -1);
    SendMessageW(control, EM_SCROLLCARET, 0, 0);
    SetWindowTextW(c(chat_send), current == alert_number ? tr(L"Отправить от 811", L"Send from 811") : L"Отправить");
}

void App::send_chat()
{
    const auto target = selected_chat();
    if (target.empty()) throw std::runtime_error(tr("Выберите диалог.", "Select a conversation."));
    std::vector<std::string> destinations;
    const bool alert = target == alert_number;
    if (alert) {
        for (size_t i = 0; i < alert_recipients.size(); ++i) {
            if (SendMessageW(c(alert_list), LB_GETSEL, i, 0) > 0) destinations.push_back(alert_recipients[i]);
        }
        if (destinations.empty()) throw std::runtime_error(tr("Выберите получателей 811.", "Select the recipients for 811."));
        const auto prompt = tr(L"Отправить SMS от 811? Получателей: ", L"Send a message from 811? Recipients: ") + std::to_wstring(destinations.size());
        if (!yes(window, prompt.c_str())) return;
    } else {
        const auto user = std::find_if(users.begin(), users.end(), [&](const Subscriber& row) {
            return chat_number(row) == target;
        });
        if (user == users.end() || user->values[F::imsi].compare(0, station.active_plmn().size(), station.active_plmn()) != 0) {
            throw std::runtime_error(tr("Абонент относится к другому PLMN.", "This subscriber belongs to a different PLMN."));
        }
        destinations.push_back(target);
    }
    station.submit_sms(destinations, utf8(text(c(chat_compose))), alert);
    SetWindowTextW(c(chat_compose), L"");
}

void App::render_users()
{
    const auto list = c(subscriber_list);
    if (ListView_GetItemCount(list) != static_cast<int>(users.size())) ListView_DeleteAllItems(list);
    std::map<std::string, std::pair<std::string, std::string>> online;
    std::istringstream csv(last_snapshot);
    for (std::string line; std::getline(csv, line);) {
        const auto a = line.find(',');
        const auto b = line.find(',', a == std::string::npos ? a : a + 1);
        if (a == 15 && b != std::string::npos) online.emplace(line.substr(0, a),
            std::make_pair(line.substr(a + 1, b - a - 1), line.substr(b + 1)));
    }
    for (int row = 0; row < static_cast<int>(users.size()); ++row) {
        const auto& values = users[row].values;
        auto name = wide(values[F::name]);
        if (row >= ListView_GetItemCount(list)) {
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = name.data();
            ListView_InsertItem(list, &item);
        } else {
            ListView_SetItemText(list, row, 0, name.data());
        }
        const auto found = online.find(values[F::imsi]);
        std::wstring cols[] = {wide(values[F::number]), wide(values[F::imsi]),
            found == online.end() ? tr(L"Вне сети", L"Offline") : found->second.first == "connected" ? tr(L"Контекст в EPC", L"EPC context") : tr(L"Зарегистрирован", L"Registered"),
            found == online.end() ? L"" : wide(found->second.second)};
        for (int col = 0; col < 4; ++col) ListView_SetItemText(list, row, col + 1, cols[col].data());
    }
}

void App::begin_edit(int row, const labsim::CardInfo* card)
{
    if (station.busy()) throw std::runtime_error(tr("Остановите LTE для редактирования базы.", "Stop LTE before editing subscribers."));
    edited = row;
    Subscriber entry{{"", "mil", "", "", "opc", "", "8000", "000000000000", "9", "dynamic", ""}};
    if (row >= 0) entry = users.at(row);
    if (card && row < 0) {
        entry.values[F::imsi] = card->imsi;
        entry.values[F::name] = card->spn;
    }
    for (int i = 0; i < F::field_count; ++i) SetWindowTextW(c(first_field + i), wide(entry.values[i]).c_str());
    show(Page::editor);
}

void App::refresh_controls()
{
    const bool busy = station.busy();
    for (const auto id : {add_user, import_users, edit_user, save_user}) EnableWindow(c(id), !busy);
    EnableWindow(c(read_card), !busy && !pending_card.valid());
    EnableWindow(c(start), !busy && page != Page::editor);
    EnableWindow(c(stop), (busy && station.state() != State::stopping) || retry_at != 0);
    EnableWindow(c(restart), busy && station.state() != State::stopping);
    EnableWindow(c(send_sms), station.sms_ready());
    EnableWindow(c(chat_send), station.sms_ready());
}

void App::append_log(std::wstring message)
{
    if (message.empty()) return;
    const auto control = c(log_edit);
    const auto previous = GetWindowTextLengthW(control);
    if (previous > 90000) {
        SendMessageW(control, EM_SETSEL, 0, previous - 40000);
        SendMessageW(control, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(L""));
    }
    if (message.size() > 90000) message.erase(0, message.size() - 90000);
    SendMessageW(control, EM_SETSEL, -1, -1);
    SendMessageW(control, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(message.c_str()));
    SendMessageW(control, EM_SCROLLCARET, 0, 0);
}

void App::report(const std::exception& error)
{
    const auto reason = wide(error.what());
    station.log(reason);
    MessageBoxW(window, reason.c_str(), L"LabLTE", MB_OK | MB_ICONWARNING);
}

void App::save_station_settings()
{
    const auto plmn = text(c(plmn_edit));
    const auto earfcn = earfcn_value(c(earfcn_edit));
    if (!earfcn || lte_band_for_earfcn(*earfcn) != &selected_band()) {
        throw std::runtime_error(tr("Введите DL EARFCN из выбранного LTE Band.", "Enter a DL EARFCN within the selected band."));
    }
    const auto& channel = channel_widths[width_choices[slider_pos(c(width_slider))]];
    Settings next{plmn, *earfcn, slider_pos(c(tx_slider)) / 4.0,
                  static_cast<unsigned>(slider_pos(c(rx_slider))), channel.resource_blocks,
                  SendMessageW(c(internet_check), BM_GETCHECK, 0, 0) == BST_CHECKED};
    validate_settings(next);
    save(station.data() / "settings.txt", utf8(plmn) + "\n" + std::to_string(next.earfcn) + "\n" +
         std::to_string(next.tx_gain) + "\n" + std::to_string(next.rx_gain) + "\n" +
         std::to_string(next.resource_blocks) + "\n-\n" + (next.internet ? "1\n" : "0\n"));
    settings = std::move(next);
    station.log(tr(L"Настройки сохранены. Действуют со следующего запуска LTE.", L"Settings saved. They apply when LTE starts again."));
    MessageBoxW(window, tr(L"Настройки сохранены.", L"Settings saved."), L"LabLTE", MB_OK | MB_ICONINFORMATION);
}

const LteBand& App::selected_band() const
{
    return lte_bands.at(static_cast<size_t>(SendMessageW(c(band_combo), CB_GETCURSEL, 0, 0)));
}

void App::configure_width_slider(const LteBand& band, unsigned preferred_prb)
{
    width_choices.clear();
    for (size_t i = 0; i < channel_widths.size(); ++i) {
        if (band.bandwidths & (1u << i)) width_choices.push_back(i);
    }
    const auto nearest = std::min_element(width_choices.begin(), width_choices.end(), [&](size_t a, size_t b) {
        const auto distance = [&](size_t index) {
            return std::abs(static_cast<int>(channel_widths[index].resource_blocks) - static_cast<int>(preferred_prb));
        };
        return distance(a) < distance(b);
    });
    SendMessageW(c(width_slider), TBM_SETRANGEMAX, TRUE, width_choices.size() - 1);
    SendMessageW(c(width_slider), TBM_SETTICFREQ, 1, 0);
    SendMessageW(c(width_slider), TBM_SETPOS, TRUE, nearest - width_choices.begin());
}

void App::choose_band()
{
    const auto previous = channel_widths[width_choices[slider_pos(c(width_slider))]].resource_blocks;
    const auto& band = selected_band();
    configure_width_slider(band, previous);
    SetWindowTextW(c(earfcn_edit), std::to_wstring(band.first_earfcn + band.channels / 2).c_str());
    InvalidateRect(window, nullptr, FALSE);
}

void App::launch_station()
{
    station.start(settings, users);
    last_snapshot.clear();
    render_users();
    // Keep application-level history in the log view while each session also has its own files.
    refresh_controls();
    InvalidateRect(window, nullptr, FALSE);
}

void App::schedule_recovery()
{
    constexpr std::array<unsigned, 3> delay_seconds{2, 5, 15};
    if (!auto_recover || closing) return;
    if (recovery_attempts == delay_seconds.size()) {
        auto_recover = false;
        station.log(tr(L"Автовосстановление LTE остановлено после трёх попыток.", L"LTE recovery stopped after three attempts."));
        return;
    }
    const auto delay = delay_seconds[recovery_attempts];
    retry_at = GetTickCount64() + delay * 1000;
    station.log(tr(L"Повторный запуск LTE через ", L"LTE will retry in ") + std::to_wstring(delay) + tr(L" с при доступном B210.", L" s if the B210 is available."));
}

void App::action(int id)
{
    if (closing) return;
    switch (id) {
        case start:
            retry_at = recovery_attempts = 0;
            launch_station();
            auto_recover = true;
            break;
        case stop:
            auto_recover = restarting = false;
            retry_at = 0;
            station.stop();
            break;
        case restart:
            restarting = true;
            retry_at = recovery_attempts = 0;
            station.stop();
            break;
        case users_tab: show(Page::users); break;
        case logs_tab: show(Page::logs); break;
        case settings_tab: show(Page::settings); break;
        case chats_tab: show(Page::chats); break;
        case alerts_tab: show(Page::alerts); break;
        case alert_connect: toggle_alert_link(); break;
        case pws_test: show(Page::pws); break;
        case pws_run: start_pws(selected_pws_reference(c(pws_country))); break;
        case pws_docs: {
            const auto url = wide(selected_pws_reference(c(pws_country)).url);
            if (reinterpret_cast<INT_PTR>(ShellExecuteW(window, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32) {
                throw std::runtime_error(tr("Не удалось открыть справку в браузере.",
                                            "Could not open the documentation in a browser."));
            }
            break;
        }
        case pws_cancel:
            if (pws_cancel_token) pws_cancel_token->store(true);
            EnableWindow(c(pws_cancel), FALSE);
            break;
        case chat_send: send_chat(); break;
        case alert_all: SendMessageW(c(alert_list), LB_SETSEL, TRUE, -1); break;
        case autorun: {
            const auto enabled = !autostart_enabled();
            set_autostart(enabled);
            SetWindowTextW(c(autorun), enabled ? tr(L"Автозапуск включён", L"Autostart on") :
                                                 tr(L"Автозапуск выключен", L"Autostart off"));
            station.log(enabled ? tr(L"Приложение запустится при входе в Windows.", L"LabLTE will open when you sign in to Windows.") : tr(L"Автозапуск отключён.", L"Autostart disabled."));
            break;
        }
        case open_logs: {
            const auto path = station.run().empty() ? station.data() / "logs" : station.run();
            ShellExecuteW(window, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        }
        case elevate: {
            const auto program = install_directory() / L"LabLTE.exe";
            if (reinterpret_cast<INT_PTR>(ShellExecuteW(window, L"runas", program.c_str(), L"--reopen",
                                                        nullptr, SW_SHOWNORMAL)) > 32) DestroyWindow(window);
            break;
        }
        case add_user: begin_edit(-1); break;
        case read_card:
            if (!pending_card.valid()) {
                pending_card = std::async(std::launch::async, labsim::inspect);
                SetWindowTextW(c(read_card), tr(L"Читаю SIM…", L"Reading SIM…"));
            }
            break;
        case edit_user: {
            const auto row = ListView_GetNextItem(c(subscriber_list), -1, LVNI_SELECTED);
            if (row == -1) throw std::runtime_error(tr("Выберите абонента.", "Select a subscriber."));
            begin_edit(row);
            break;
        }
        case import_users: {
            if (station.busy()) throw std::runtime_error(tr("Остановите LTE для импорта.", "Stop LTE before importing subscribers."));
            const auto source = csv_file(window, tr(L"Откройте HSS CSV с профилями SIM", L"Open the HSS CSV with SIM profiles"));
            if (!source) break;
            const auto mapping = csv_file(window, tr(L"Выберите SMS CSV или нажмите «Отмена» для импорта без номеров", L"Choose an SMS CSV or select Cancel to import without numbers"));
            auto imported = import_subscribers(*source, mapping.value_or(fs::path{}));
            auto next = users;
            for (auto& row : imported) {
                const auto existing = std::find_if(next.begin(), next.end(), [&](const Subscriber& user) {
                    return user.values[F::imsi] == row.values[F::imsi];
                });
                if (existing == next.end()) next.push_back(std::move(row));
                else {
                    if (row.values[F::number].empty()) row.values[F::number] = existing->values[F::number];
                    *existing = std::move(row);
                }
            }
            if (!yes(window, tr(L"Импорт обновит совпадающие IMSI и добавит новые. Продолжить?", L"Import will update matching IMSIs and add new subscribers. Continue?"))) break;
            save_subscribers(station.data(), next);
            users = load_subscribers(station.data());
            render_users();
            station.log(tr(L"Импорт базы завершён. Абонентов: ", L"Import complete. Subscribers: ") + std::to_wstring(users.size()));
            break;
        }
        case save_user: {
            if (station.busy()) throw std::runtime_error(tr("Остановите LTE для редактирования базы.", "Stop LTE before editing subscribers."));
            Subscriber entry;
            for (int i = 0; i < F::field_count; ++i) entry.values[i] = utf8(text(c(first_field + i)));
            auto next = users;
            if (edited < 0) next.push_back(std::move(entry));
            else next.at(edited) = std::move(entry);
            save_subscribers(station.data(), next);
            users = load_subscribers(station.data());
            render_users();
            station.log(tr(L"Карточка абонента сохранена.", L"Subscriber saved."));
            for (int i = 0; i < F::field_count; ++i) SetWindowTextW(c(first_field + i), L"");
            show(Page::users);
            break;
        }
        case cancel_user:
            for (int i = 0; i < F::field_count; ++i) SetWindowTextW(c(first_field + i), L"");
            show(Page::users);
            break;
        case save_settings: save_station_settings(); break;
        case send_sms: {
            std::vector<std::string> numbers;
            for (int row = -1; (row = ListView_GetNextItem(c(subscriber_list), row, LVNI_SELECTED)) >= 0;) {
                const auto& user = users.at(row);
                const auto& number = user.values[F::number];
                if (number.empty()) throw std::runtime_error(tr("У одного из выбранных абонентов не указан SMS-номер.", "A selected subscriber has no SMS number."));
                if (user.values[F::imsi].compare(0, station.active_plmn().size(), station.active_plmn()) != 0) {
                    throw std::runtime_error(tr("Один из абонентов относится к другому PLMN.", "A selected subscriber belongs to a different PLMN."));
                }
                numbers.push_back(number);
            }
            if (numbers.size() > 1 && !yes(window, tr(L"Отправить сообщение всем выбранным абонентам?", L"Send the message to all selected subscribers?"))) break;
            station.submit_sms(numbers, utf8(text(c(message_edit))));
            SetWindowTextW(c(message_edit), L"");
            break;
        }
    }
    refresh_controls();
}

void App::render_alert_link()
{
    SetWindowTextW(c(alert_connect), alert_endpoint ? tr(L"Отключить", L"Disconnect") : tr(L"Подключить", L"Connect"));
    EnableWindow(c(alert_connect), alert_endpoint.has_value() || !pending_alert.valid());
    EnableWindow(c(alert_host), !alert_endpoint);
    EnableWindow(c(alert_key), !alert_endpoint);
    auto content = current_alert.text;
    if (content.empty() && current_alert.state == AlertState::connected)
        content = tr(L"Нет активного оповещения.", L"No active alert.");
    if (content != text(c(alert_text))) SetWindowTextW(c(alert_text), content.c_str());
    if (page == Page::alerts) {
        RECT status{};
        GetClientRect(window, &status);
        status.left = px(252);
        status.top = px(279);
        status.bottom = px(343);
        InvalidateRect(window, &status, FALSE);
    }
}

void App::toggle_alert_link()
{
    if (alert_endpoint) {
        alert_endpoint.reset();
        remote_pws_job = 0;
        diagnostic_report = {};
        current_alert = {AlertState::offline, {}};
        render_alert_link();
        return;
    }
    if (pending_alert.valid()) return;
    auto host = text(c(alert_host));
    if (host.empty() || host.find_first_not_of(L"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-.") != host.npos)
        throw std::runtime_error(tr("Введите IPv4-адрес или имя ПК с OsmoCBC.", "Enter the IPv4 address or hostname of OsmoCBC."));
    const auto key = alert_wire::decode_key(utf8(text(c(alert_key))));
    if (!key) throw std::runtime_error(tr("Вставьте 64 символа ключа из OsmoCBC.", "Paste the 64-character key from OsmoCBC."));
    alert_endpoint = AlertEndpoint{std::move(host), *key, alert_wire::encode_key(alert_wire::random_key()).substr(0, 16)};
    current_alert = {AlertState::connecting, {}};
    next_alert_poll = 0;
    render_alert_link();
    poll_alert_link();
}

void App::poll_alert_link()
{
    if (pending_alert.valid() && pending_alert.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
        AlertResult result{AlertState::invalid_response, {}};
        try { result = pending_alert.get(); }
        catch (const std::exception&) { }
        if (alert_endpoint) {
            const auto delay = result.state == AlertState::connected ? 2000 : 4000;
            next_alert_poll = GetTickCount64() + delay;
            if (result.reference && result.job > diagnostic_report.job && !pending_pws.valid()) {
                try {
                    SendMessageW(c(pws_country), CB_SETCURSEL, result.reference - offline_pws::references.data(), 0);
                    start_pws(*result.reference, true);
                    remote_pws_job = result.job;
                } catch (const std::exception& error) {
                    diagnostic_report = {result.job, 'F'};
                    station.log(L"[PWS offline] " + wide(error.what()));
                }
            }
            if (current_alert.state == result.state && current_alert.text == result.text && current_alert.emission == result.emission) return;
            current_alert = std::move(result);
        }
        render_alert_link();
    }
    if (alert_endpoint && !pending_alert.valid() && GetTickCount64() >= next_alert_poll) {
        next_alert_poll = GetTickCount64() + 4000;
        pending_alert = std::async(std::launch::async, poll_alert, *alert_endpoint, diagnostic_report);
    }
}

void App::start_pws(const offline_pws::Reference& reference, bool remote)
{
    if (pending_pws.valid()) return;
    const auto message = remote ? std::wstring(L"LabLTE offline diagnostics") : text(c(pws_input));
    if (message.empty() || message.size() > 300 || message.find_first_not_of(L" ") == message.npos)
        throw std::runtime_error(tr("Введите тестовый текст длиной от 1 до 300 символов.",
                                    "Enter a test text of 1-300 characters."));
    for (auto ch : message) if (ch < 32 || (ch >= 0xd800 && ch <= 0xdfff))
        throw std::runtime_error(tr("Допустимы только печатные символы UCS-2.",
                                    "Only printable UCS-2 characters are supported."));
    const auto install = install_directory(), data = station.data();
    auto token = std::make_shared<std::atomic_bool>(false);
    pending_pws = std::async(std::launch::async, [install, data, input = utf8(message), reference, remote, token] {
        return run_pws_selftest(install, data, input, reference, remote, *token);
    });
    pws_cancel_token = std::move(token);
    SetWindowTextW(c(pws_output), tr(L"Выполняются офлайн-проверки…", L"Running offline checks…"));
    EnableWindow(c(pws_input), FALSE);
    EnableWindow(c(pws_country), FALSE);
    EnableWindow(c(pws_run), FALSE);
    EnableWindow(c(pws_cancel), TRUE);
}

void App::poll_pws()
{
    if (!pending_pws.valid() || pending_pws.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return;
    char outcome = 'F';
    try {
        const auto result = pending_pws.get();
        auto contents = read(result.log);
        std::wstring display;
        for (auto ch : wide(contents)) {
            if (ch == L'\n' && (display.empty() || display.back() != L'\r')) display += L'\r';
            display += ch;
        }
        SetWindowTextW(c(pws_output), display.c_str());
        outcome = result.exit_code == 0 ? 'P' : result.exit_code == pws_cancelled ? 'C' : 'F';
        const auto status = outcome == 'P' ? L"PASS" : outcome == 'C' ? L"CANCELLED" : L"FAIL";
        station.log(std::wstring(L"[PWS offline] ") + status + L" | " + result.log.wstring());
    } catch (const std::exception& e) {
        auto error = wide(e.what());
        SetWindowTextW(c(pws_output), error.c_str());
        station.log(L"[PWS offline] FAIL: " + error);
    }
    if (remote_pws_job) {
        diagnostic_report = {remote_pws_job, outcome};
        remote_pws_job = 0;
        next_alert_poll = 0;
    }
    pws_cancel_token.reset();
    EnableWindow(c(pws_input), TRUE);
    EnableWindow(c(pws_country), TRUE);
    EnableWindow(c(pws_run), TRUE);
    EnableWindow(c(pws_cancel), FALSE);
}

void App::tick()
{
    poll_pws();
    poll_alert_link();
    if (GetTickCount64() >= next_usb) {
        next_usb = GetTickCount64() + 2000;
        auto device = detect_radio();
        missed_usb = device.empty() ? std::min(missed_usb + 1, 2u) : 0;
        if (device != radio && (!device.empty() || missed_usb == 2)) {
            radio = std::move(device);
            station.log(radio.empty() ? tr(L"B200/B210 отключён.", L"B200/B210 disconnected.") : tr(L"B200/B210 обнаружен через USB.", L"B200/B210 detected via USB."));
            if (radio.empty() && station.busy()) station.stop(true);
        }
    }
    if (pending_card.valid() && pending_card.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
        SetWindowTextW(c(read_card), tr(L"Считать SIM", L"Read SIM"));
        try {
            const auto card = pending_card.get();
            if (card.imsi.empty()) throw std::runtime_error(tr("На SIM нет читаемого IMSI. Заполните профиль персонализации.", "No readable IMSI on the SIM. Configure its personalisation profile."));
            const auto matching = std::find_if(users.begin(), users.end(), [&](const Subscriber& user) {
                return user.values[F::imsi] == card.imsi;
            });
            begin_edit(matching == users.end() ? -1 : static_cast<int>(matching - users.begin()), &card);
            station.log(tr(L"USIM считана через PC/SC.", L"USIM read via PC/SC."));
        } catch (const std::exception& error) {
            report(error);
        }
    }
    const auto previous = station.state();
    const auto previous_internet = station.internet();
    append_log(station.drain());
    station.tick();
    if (page == Page::chats) {
        if (previous != station.state()) refresh_alert_targets();
        read_chat();
    }
    const auto now = GetTickCount64();
    if (station.state() == Station::State::online) {
        if (previous != Station::State::online) online_since = now;
        if (now - online_since >= 60000) recovery_attempts = 0;
    }
    if (station.state() == Station::State::failed && previous != Station::State::failed && !restarting) {
        schedule_recovery();
    }
    if (station.internet() != previous_internet && page == Page::settings) InvalidateRect(window, nullptr, FALSE);
    if (station.state() != previous) refresh_controls();
    auto snapshot = station.status_csv();
    if (snapshot != last_snapshot) {
        last_snapshot = std::move(snapshot);
        render_users();
    }
    if (!station.busy()) {
        if (closing) {
            DestroyWindow(window);
            return;
        }
        if (restarting) {
            restarting = false;
            try {
                launch_station();
                auto_recover = true;
            } catch (const std::exception& error) { report(error); }
        } else if (retry_at && now >= retry_at && !radio.empty()) {
            retry_at = 0;
            ++recovery_attempts;
            station.log(tr(L"Автовосстановление LTE · попытка ", L"LTE recovery · attempt ") + std::to_wstring(recovery_attempts));
            try { launch_station(); }
            catch (const std::exception& error) {
                station.log(wide(error.what()));
                schedule_recovery();
            }
        }
    }
    refresh_controls();
    RECT status{0, 0, px(232), px(142)};
    InvalidateRect(window, &status, FALSE);
    RECT usb{};
    GetClientRect(window, &usb);
    usb.left = usb.right - px(225);
    usb.bottom = px(85);
    InvalidateRect(window, &usb, FALSE);
}

LRESULT CALLBACK dispatch(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_NCCREATE) {
        const auto create = reinterpret_cast<CREATESTRUCTW*>(lparam);
        auto app = static_cast<App*>(create->lpCreateParams);
        app->window = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
    }
    auto app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (!app) return DefWindowProcW(window, message, wparam, lparam);
    try {
        switch (message) {
            case WM_CREATE:
                app->init();
                return 0;
            case WM_GETMINMAXINFO: {
                auto limit = reinterpret_cast<MINMAXINFO*>(lparam);
                limit->ptMinTrackSize = { app->px(994), app->px(660) };
                return 0;
            }
            case WM_SIZE: app->layout(); return 0;
            case WM_PAINT: app->paint(); return 0;
            case WM_ERASEBKGND: return 1;
            case WM_DRAWITEM:
                app->draw_button(*reinterpret_cast<DRAWITEMSTRUCT*>(lparam));
                return TRUE;
            case WM_CTLCOLORSTATIC:
            case WM_CTLCOLOREDIT: {
                const auto dc = reinterpret_cast<HDC>(wparam);
                const bool log = reinterpret_cast<HWND>(lparam) == app->c(log_edit);
                SetTextColor(dc, log ? white : ink);
                SetBkColor(dc, log ? terminal : white);
                return reinterpret_cast<LRESULT>(log ? app->terminal_brush : app->white_brush);
            }
            case WM_COMMAND:
                if (HIWORD(wparam) == BN_CLICKED && LOWORD(wparam) < message_edit) app->action(LOWORD(wparam));
                if (LOWORD(wparam) == chat_list && HIWORD(wparam) == LBN_SELCHANGE) {
                    app->show_chat();
                    app->layout();
                }
                if (LOWORD(wparam) == band_combo && HIWORD(wparam) == CBN_SELCHANGE) app->choose_band();
                if (LOWORD(wparam) == language_combo && HIWORD(wparam) == CBN_SELCHANGE) app->choose_language();
                if (LOWORD(wparam) == earfcn_edit && HIWORD(wparam) == EN_CHANGE) InvalidateRect(window, nullptr, FALSE);
                if ((LOWORD(wparam) == message_edit || LOWORD(wparam) == chat_compose) && HIWORD(wparam) == EN_CHANGE) {
                    InvalidateRect(window, nullptr, FALSE);
                }
                return 0;
            case WM_HSCROLL:
                if (app->page == Page::settings) InvalidateRect(window, nullptr, FALSE);
                return 0;
            case WM_TIMER: app->tick(); return 0;
            case WM_CLOSE:
                app->auto_recover = false;
                if (app->station.busy()) {
                    app->restarting = false;
                    app->closing = true;
                    app->station.stop();
                    return 0;
                }
                DestroyWindow(window);
                return 0;
            case WM_QUERYENDSESSION:
                app->auto_recover = false;
                app->retry_at = 0;
                app->station.stop();
                return TRUE;
            case WM_DESTROY: KillTimer(window, 1); PostQuitMessage(0); return 0;
        }
    } catch (const std::exception& error) {
        app->report(error);
        return message == WM_CREATE ? -1 : 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR command, int show)
{
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\LabLTE-Desktop");
    if (!mutex) return 1;
    const auto result = WaitForSingleObject(mutex, std::wstring(command) == L"--reopen" ? 8000 : 0);
    if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) {
        if (auto existing = FindWindowW(L"LabLTEStation", nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        CloseHandle(mutex);
        return 0;
    }
    int exit_code = 0;
    try {
        INITCOMMONCONTROLSEX common{sizeof(common), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
        InitCommonControlsEx(&common);
        WNDCLASSW cls{};
        cls.lpfnWndProc = dispatch;
        cls.hInstance = instance;
        cls.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
        cls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        cls.lpszClassName = L"LabLTEStation";
        RegisterClassW(&cls);
        App app(instance);
        const unsigned dpi = GetDpiForSystem();
        const auto window = CreateWindowExW(0, cls.lpszClassName, L"LabLTE",
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(1190, dpi, 96),
            MulDiv(758, dpi, 96), nullptr, nullptr, instance, &app);
        if (!window) throw std::runtime_error(tr("Не удалось создать окно LabLTE.", "Could not create the LabLTE window."));
        ShowWindow(window, show);
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(window, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        exit_code = static_cast<int>(message.wParam);
    } catch (const std::exception& error) {
        MessageBoxW(nullptr, wide(error.what()).c_str(), L"LabLTE", MB_OK | MB_ICONERROR);
        exit_code = 1;
    }
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    return exit_code;
}

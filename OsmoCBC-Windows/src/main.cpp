// SPDX-License-Identifier: AGPL-3.0-or-later
#include "service.hpp"
#include "transport.hpp"
#include "dashboard.hpp"
#include "alert_link.hpp"

#include <Windows.h>
#include <shellapi.h>
#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <thread>
#include <utility>
#include <httplib.h>
#include <nlohmann/json.hpp>

namespace {
using namespace std::chrono_literals;
using nlohmann::json;
constexpr std::string_view api = "/api/ecbe/v1";
std::atomic_bool stopping{};

BOOL WINAPI console_handler(DWORD type)
{
    switch (type) {
    case CTRL_C_EVENT: case CTRL_BREAK_EVENT: case CTRL_CLOSE_EVENT:
        stopping.store(true);
        return TRUE;
    default:
        return FALSE;
    }
}

void text_response(httplib::Response& response, cbc::ApiResult result)
{
    response.status = result.status;
    response.set_content(std::move(result.message), "text/plain; charset=utf-8");
}

void json_response(httplib::Response& response, const json& data)
{
    if (data.is_null()) {
        text_response(response, {404, "Unknown message ID"});
        return;
    }
    response.set_content(data.dump(), "application/json");
}

void setup_http(httplib::Server& server, cbc::Service& service, const cbc::AlertLink& alerts)
{
    server.new_task_queue = [] { return new httplib::ThreadPool(8, 32); };
    server.set_payload_max_length(32 * 1024);
    server.set_read_timeout(3, 0);
    server.set_write_timeout(3, 0);
    server.set_keep_alive_timeout(2);
    server.Get(R"(/|/dashboard/overview)", [&service, &alerts](const auto& request, auto& response) {
        response.set_header("Cache-Control", "no-store");
        response.set_header("X-Content-Type-Options", "nosniff");
        response.set_header("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'");
        response.set_content(cbc::render_dashboard(service, alerts.overview(request), request.path != "/"),
                             "text/html; charset=utf-8");
    });
    server.Post(std::string(api) + "/message", [&](const auto& request, auto& response) {
        std::optional<cbc::Message> message;
        try {
            std::size_t depth{};
            const auto limited = [&](int level, json::parse_event_t, json&) {
                depth = (std::max)(depth, static_cast<std::size_t>(level));
                if (depth > 32)
                    throw std::invalid_argument("JSON nesting exceeds 32 levels");
                return true;
            };
            message = cbc::parse_message(json::parse(request.body, limited));
        } catch (const json::exception& error) {
            text_response(response, {400, error.what()});
            return;
        } catch (const std::invalid_argument& error) {
            text_response(response, {400, error.what()});
            return;
        }
        text_response(response, service.create(std::move(*message)));
    });
    server.Delete(std::string(api) + "/message/([^/]+)", [&](const auto& request, auto& response) {
        const auto id = cbc::parse_id(request.matches[1].str());
        text_response(response, id ? service.remove(*id) : cbc::ApiResult{400, "Invalid message ID"});
    });
    server.Get(std::string(api) + "/message/([^/]+)", [&](const auto& request, auto& response) {
        const auto id = cbc::parse_id(request.matches[1].str());
        if (id)
            json_response(response, service.message(*id, request.get_param_value("refresh") == "1"));
        else
            text_response(response, {400, "Invalid message ID"});
    });
    server.Get(std::string(api) + "/message", [&](const auto&, auto& response) {
        json_response(response, service.messages());
    });
    server.Get(std::string(api) + "/peers", [&](const auto&, auto& response) {
        json_response(response, service.peers());
    });
    server.Get("/health", [](const auto&, auto& response) {
        json_response(response, {{"status", "running"}});
    });
}

std::string vty_reply(cbc::Service& service, const std::string& command)
{
    if (command == "show running-config")
        return service.running_config();
    if (command == "show peers")
        return service.peers().dump(2) + '\n';
    if (command == "show messages cbs" || command == "show messages etws") {
        auto result = json::array();
        const auto type = command.ends_with("etws") ? "etws" : "cbs";
        for (const auto& message : service.messages())
            if (message.at("type") == type)
                result.push_back(message);
        return result.dump(2) + '\n';
    }
    constexpr std::string_view show_id = "show message id ";
    constexpr std::string_view delete_id = "delete message expired id ";
    if (command.starts_with(show_id)) {
        const auto id = cbc::parse_id(std::string_view(command).substr(show_id.size()));
        const auto message = id ? service.message(*id) : json(nullptr);
        return message.is_null() ? "% Unknown message ID\n" : message.dump(2) + '\n';
    }
    if (command.starts_with(delete_id)) {
        const auto id = cbc::parse_id(std::string_view(command).substr(delete_id.size()));
        return id && service.forget(*id) ? "Deleted\n" : "% Unknown expired message ID\n";
    }
    if (command.empty() || command == "enable" || command == "disable")
        return {};
    if (command == "help" || command == "?")
        return "show peers\nshow messages cbs|etws\nshow message id <id>\n"
               "delete message expired id <id>\nshow running-config\nquit\n";
    return "% Unknown command\n";
}

class ConsoleClients {
public:
    explicit ConsoleClients(cbc::Socket listener) : listener_(std::move(listener)) {}

    void poll(cbc::Service& service)
    {
        if (!listener_)
            return;
        std::string host;
        std::uint16_t port{};
        auto socket = listener_.accept(host, port);
        if (socket && clients_.size() < 8) {
            try {
                send(socket, "OsmoCBC for Windows\r\nOsmoCBC> ");
                clients_.push_back({std::move(socket), {}, 0});
            } catch (const std::exception&) {
                // A disconnected console client does not affect the service.
            }
        }
        std::erase_if(clients_, [&](Client& client) {
            try {
                for (const auto byte : client.socket.receive()) {
                    if (client.negotiation) {
                        --client.negotiation;
                        if (client.negotiation == 1 && (byte < 251 || byte > 254))
                            client.negotiation = 0;
                    } else if (byte == 255) {
                        client.negotiation = 2;
                    } else if (byte == '\n') {
                        if (client.line == "quit" || client.line == "exit")
                            return true;
                        auto reply = vty_reply(service, std::exchange(client.line, {}));
                        std::string wire;
                        for (char ch : reply) {
                            if (ch == '\n') wire.push_back('\r');
                            wire.push_back(ch);
                        }
                        send(client.socket, wire + "OsmoCBC> ");
                    } else if (byte == 8 || byte == 127) {
                        if (!client.line.empty()) client.line.pop_back();
                    } else if (byte >= 32 && byte < 127) {
                        if (client.line.size() == 1024)
                            return true;
                        client.line.push_back(static_cast<char>(byte));
                    }
                }
                return false;
            } catch (const std::exception&) {
                return true;
            }
        });
    }

private:
    struct Client {
        cbc::Socket socket;
        std::string line;
        int negotiation;
    };

    static void send(cbc::Socket& socket, std::string_view data)
    {
        socket.send({reinterpret_cast<const std::uint8_t*>(data.data()), data.size()}, {});
    }

    cbc::Socket listener_;
    std::vector<Client> clients_;
};

std::wstring dashboard_url(const cbc::Endpoint& endpoint)
{
    std::wstring address(endpoint.ips.front().begin(), endpoint.ips.front().end());
    if (address == L"0.0.0.0") address = L"127.0.0.1";
    if (address == L"::") address = L"::1";
    const bool local = address == L"127.0.0.1" || address == L"::1";
    if (address.find(L':') != address.npos) address = L"[" + address + L"]";
    return L"http://" + address + L":" + std::to_wstring(endpoint.port) + (local ? L"/alerts" : L"/");
}

void open_dashboard(const std::wstring& url)
{
    if (reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32)
        std::wcerr << L"Could not open the default browser. Open " << url << L" manually.\n";
}

std::filesystem::path executable_config()
{
    std::wstring executable(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (!length || length >= executable.size()) return {};
    executable.resize(length);
    return std::filesystem::path(executable).parent_path() / L"osmo-cbc.cfg";
}

bool standalone_console()
{
    DWORD process{};
    return GetConsoleProcessList(&process, 1) == 1;
}

int run(int argc, wchar_t** argv)
{
    cbc::Winsock winsock;
    const bool desktop_launch = argc == 1 && standalone_console();
    std::filesystem::path path = L"osmo-cbc.cfg";
    bool explicit_path{};
    bool config_only{};
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view arg = argv[i];
        if (arg == L"-h" || arg == L"--help") {
            std::cout << "osmo-cbc [-c FILE] [--check-config] [-V]\n";
            return 0;
        }
        if (arg == L"-V" || arg == L"--version") {
            std::cout << "OsmoCBC for Windows 0.1.0 (OsmoCBC 0.5.3 API baseline)\n";
            return 0;
        }
        if (arg == L"--check-config") {
            config_only = true;
        } else if ((arg == L"-c" || arg == L"--config") && i + 1 < argc) {
            path = argv[++i];
            explicit_path = true;
        } else {
            throw std::invalid_argument("Invalid command line. Use --help.");
        }
    }
    if (!explicit_path && (desktop_launch || !std::filesystem::exists(path))) {
        const auto adjacent = executable_config();
        if (!adjacent.empty()) path = adjacent;
    }
    const auto config = cbc::read_config(path);
    if (config_only) {
        std::cout << cbc::render_config(config);
        return 0;
    }

    const auto url = dashboard_url(config.ecbe);
    std::unique_ptr<void, decltype(&CloseHandle)> desktop_ready(nullptr, CloseHandle);
    if (desktop_launch) {
        const auto& ip = config.ecbe.ips.front();
        const auto event_name = L"Local\\OsmoCBC.Dashboard." + std::wstring(ip.begin(), ip.end()) +
                                L"." + std::to_wstring(config.ecbe.port);
        const auto event = CreateEventW(nullptr, TRUE, FALSE, event_name.c_str());
        const auto event_error = GetLastError();
        if (!event) throw std::runtime_error("Unable to register the OsmoCBC desktop instance");
        desktop_ready.reset(event);
        if (event_error == ERROR_ALREADY_EXISTS) {
            if (WaitForSingleObject(event, 5000) != WAIT_OBJECT_0)
                throw std::runtime_error("The OsmoCBC dashboard is not ready. Try opening the EXE again.");
            open_dashboard(url);
            return 0;
        }
    }

    cbc::Socket vty;
    if (config.vty.port) {
        try {
            vty = cbc::Socket::listen(cbc::Protocol::cbsp, config.vty);
        } catch (const std::exception& error) {
            throw std::runtime_error("Unable to open VTY on TCP " + std::to_string(config.vty.port) + ": " + error.what());
        }
    }
    ConsoleClients clients(std::move(vty));
    httplib::Server http;
    if (!http.bind_to_port(config.ecbe.ips.front(), config.ecbe.port))
        throw std::runtime_error("Unable to open the ECBE dashboard on TCP " + std::to_string(config.ecbe.port));
    cbc::Service service(config);
    cbc::AlertLink alerts;
    setup_http(http, service, alerts);
    alerts.setup(http);
    if (!SetConsoleCtrlHandler(console_handler, TRUE))
        throw std::runtime_error("Unable to register the Windows console handler");
    std::jthread http_thread([&] {
        http.listen_after_bind();
        stopping.store(true);
    });
    http.wait_until_ready();
    std::cout << "OsmoCBC ECBE listening on " << config.ecbe.ips.front() << ':' << config.ecbe.port << std::endl;
    if (http.is_running()) {
        std::wcout << L"Dashboard: " << url << std::endl;
        if (desktop_ready) {
            SetEvent(desktop_ready.get());
            open_dashboard(url);
        }
    }
    while (!stopping.load()) {
        try {
            clients.poll(service);
        } catch (const std::exception& error) {
            std::cerr << "VTY: " << error.what() << '\n';
        }
        std::this_thread::sleep_for(20ms);
    }
    if (desktop_ready) ResetEvent(desktop_ready.get());
    http.stop();
    http_thread.join();
    return 0;
}
}

int wmain(int argc, wchar_t** argv)
{
    try {
        return run(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << "osmo-cbc: " << error.what() << '\n';
        if (argc == 1 && standalone_console()) {
            const auto reason = std::string_view(error.what());
            std::wstring message = L"Не удалось запустить OsmoCBC.\n\n";
            const auto size = static_cast<int>(reason.size());
            const int length = MultiByteToWideChar(CP_UTF8, 0, reason.data(), size, nullptr, 0);
            if (length > 0) {
                const auto offset = message.size();
                message.resize(offset + length);
                MultiByteToWideChar(CP_UTF8, 0, reason.data(), size, message.data() + offset, length);
            }
            MessageBoxW(nullptr, message.c_str(), L"OsmoCBC", MB_OK | MB_ICONERROR);
        }
        return 1;
    }
}

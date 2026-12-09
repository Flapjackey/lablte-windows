// SPDX-License-Identifier: AGPL-3.0-or-later
#include "alert_link.hpp"
#include "dashboard.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "alert_wire.h"

#include <charconv>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace cbc {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using nlohmann::json;
constexpr auto emission_text = "ВЫБРОС · ИГРОВОЕ ОПОВЕЩЕНИЕ\nИгроки, укройтесь до отбоя по правилам сценария.";

class Listener {
public:
    Listener()
    {
        server_.new_task_queue = [] { return new httplib::ThreadPool(4, 16); };
        server_.set_payload_max_length(64);
        server_.set_read_timeout(2, 0);
        server_.set_write_timeout(2, 0);
        server_.set_keep_alive_max_count(1);
        server_.set_socket_options([](auto socket) {
            httplib::set_socket_opt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
        });
        server_.Post("/v1/alert", [this](const auto& request, auto& response) {
            respond(request.body, response, false);
        });
        server_.Post("/v2/alert", [this](const auto& request, auto& response) {
            respond(request.body, response, true);
        });
        if (!server_.bind_to_port("0.0.0.0", alert_wire::port))
            throw std::runtime_error("Unable to open the alert link port");
        worker_ = std::jthread([this] { server_.listen_after_bind(); });
        server_.wait_until_ready();
        if (!server_.is_running()) throw std::runtime_error("Unable to start the alert link listener");
    }

    ~Listener()
    {
        server_.stop();
        worker_.join();
    }

    AlertOverview overview()
    {
        const std::scoped_lock lock(mutex_);
        return {true, Clock::now() - last_poll_ < 7s, polled_, alert_, 0, emission_};
    }

    std::string key() const { return alert_wire::encode_key(key_); }

    bool publish(std::string text, bool emission = false)
    {
        const std::scoped_lock lock(mutex_);
        const bool ended = !alert_.empty();
        alert_ = std::move(text);
        emission_ = emission ? ++last_emission_ : 0;
        polled_ = false;
        return ended;
    }

private:
    void respond(std::string_view packet, httplib::Response& response, bool supports_events)
    {
        response.status = 403;
        response.set_header("Cache-Control", "no-store");
        const alert_wire::Cipher cipher(key_);
        const auto plain = cipher.open(packet, supports_events ? alert_wire::event_request_aad : alert_wire::request_aad);
        if (!plain) return;
        std::int64_t timestamp{};
        const auto end = plain->data() + plain->size();
        const auto parsed = std::from_chars(plain->data(), end, timestamp);
        const auto now = alert_wire::unix_seconds();
        if (parsed.ec != std::errc{} || parsed.ptr != end || timestamp < now - 60 || timestamp > now + 60)
            return;

        const auto checked_at = Clock::now();
        std::string encrypted;
        {
            const std::scoped_lock lock(mutex_);
            std::erase_if(replays_, [&](const auto& entry) { return checked_at - entry.second >= 125s; });
            if (replays_.size() >= 2048 ||
                !replays_.emplace(std::string(packet.substr(0, alert_wire::nonce_size)), checked_at).second)
                return;
            const auto payload = supports_events && emission_ ? "2" + std::to_string(emission_) + '\n' + alert_ : "1" + alert_;
            encrypted = cipher.seal(payload, alert_wire::response_aad(packet));
            polled_ = !alert_.empty();
            last_poll_ = checked_at;
        }
        response.status = 200;
        response.set_content(std::move(encrypted), "application/octet-stream");
    }

    const alert_wire::Key key_ = alert_wire::random_key();
    std::mutex mutex_;
    std::unordered_map<std::string, Clock::time_point> replays_;
    Clock::time_point last_poll_ = Clock::now() - 7s;
    std::string alert_;
    std::uint64_t emission_{}, last_emission_{};
    bool polled_{};
    httplib::Server server_;
    std::jthread worker_;
};

bool local_request(const httplib::Request& request)
{
    if (request.remote_addr != "127.0.0.1" && request.remote_addr != "::1") return false;
    const auto host = request.get_header_value("Host");
    if (request.local_port == 80 && (host == "127.0.0.1" || host == "localhost" || host == "[::1]")) return true;
    const auto suffix = ':' + std::to_string(request.local_port);
    return host == "127.0.0.1" + suffix || host == "localhost" + suffix || host == "[::1]" + suffix;
}

bool admin_request(const httplib::Request& request, httplib::Response& response, bool api = false)
{
    response.set_header("Cache-Control", "no-store");
    response.set_header("X-Content-Type-Options", "nosniff");
    response.set_header("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    if (local_request(request) && (!api || request.get_header_value("X-Alert-Admin") == "1")) return true;
    response.status = 403;
    response.set_content("Откройте пульт на ПК с OsmoCBC.", "text/plain; charset=utf-8");
    return false;
}

bool valid_text(std::string_view text)
{
    return text.size() <= alert_wire::max_text && text.find_first_not_of(" \t\r\n") != text.npos &&
           text.find('\0') == text.npos &&
           MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) > 0;
}
}

struct AlertLink::Impl {
    std::mutex mutex;
    std::unique_ptr<Listener> listener;
    std::size_t completed{};
};

AlertLink::AlertLink() : impl_(std::make_unique<Impl>()) {}
AlertLink::~AlertLink() = default;

std::optional<AlertOverview> AlertLink::overview(const httplib::Request& request) const
{
    if (!local_request(request)) return std::nullopt;
    const std::scoped_lock lock(impl_->mutex);
    auto state = impl_->listener ? impl_->listener->overview() : AlertOverview{};
    state.completed = impl_->completed;
    return state;
}

void AlertLink::setup(httplib::Server& server)
{
    server.Get("/alerts", [](const auto& request, auto& response) {
        if (admin_request(request, response)) response.set_content(render_alerts_dashboard(), "text/html; charset=utf-8");
    });
    server.Get("/alerts/state", [this](const auto& request, auto& response) {
        if (!admin_request(request, response, true)) return;
        const std::scoped_lock lock(impl_->mutex);
        json state{{"listening", false}};
        if (impl_->listener) {
            const auto view = impl_->listener->overview();
            state = {{"listening", true}, {"connected", view.connected}, {"polled", view.polled},
                     {"key", impl_->listener->key()}, {"alert", view.alert}, {"emission", view.emission != 0}};
        }
        response.set_content(state.dump(), "application/json");
    });
    server.Post("/alerts/(start|stop|publish|clear|emission)", [this](const auto& request, auto& response) {
        if (!admin_request(request, response, true)) return;
        const std::scoped_lock lock(impl_->mutex);
        auto& listener = impl_->listener;
        const auto command = request.matches[1].str();
        if (command == "start") {
            try {
                if (!listener) listener = std::make_unique<Listener>();
            } catch (const std::exception&) {
                response.status = 503;
                response.set_content("Не удалось открыть TCP-порт 12346.", "text/plain; charset=utf-8");
                return;
            }
        } else if (command == "stop") {
            if (listener && listener->publish({})) ++impl_->completed;
            listener.reset();
        } else if (!listener) {
            response.status = 409;
            response.set_content("Сначала откройте канал.", "text/plain; charset=utf-8");
            return;
        } else if (command == "clear") {
            if (listener->publish({})) ++impl_->completed;
        } else if (command == "emission") {
            if (listener->publish(emission_text, true)) ++impl_->completed;
        } else if (valid_text(request.body)) {
            if (listener->publish(request.body)) ++impl_->completed;
        } else {
            response.status = 400;
            response.set_content("Введите текст длиной до 3000 байт в UTF-8.", "text/plain; charset=utf-8");
            return;
        }
        response.status = 204;
    });
}
}

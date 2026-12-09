// SPDX-License-Identifier: AGPL-3.0-or-later
#include "service.hpp"
#include "transport.hpp"

#include <algorithm>
#include <chrono>
#include <deque>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <syncstream>
#include <thread>
#include <nlohmann/json.hpp>

namespace cbc {
namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using nlohmann::json;

void log(std::string_view peer, std::string_view message)
{
    std::osyncstream(std::clog) << '[' << peer << "] " << message << '\n';
}

struct Outcome {
    std::string status;
    std::string details;
    bool attempted{};
};

struct Command {
    Operation operation{};
    std::uint16_t id{};
    std::uint16_t serial{};
    Bytes bytes;
    std::promise<Outcome> result;
};

class Peer {
public:
    using EventHandler = std::function<void(const std::string&, const Event&)>;

    Peer(PeerConfig config, bool temporary, EventHandler events)
        : config_(std::move(config)), temporary_(temporary), events_(std::move(events))
    {
        if (config_.mode != Mode::disabled)
            worker_ = std::jthread([this](std::stop_token stop) { run(stop); });
    }

    const PeerConfig& config() const { return config_; }
    bool temporary() const { return temporary_; }

    bool offer(Socket& incoming)
    {
        std::scoped_lock lock(mutex_);
        if (connected_ || incoming_)
            return false;
        incoming_ = std::move(incoming);
        return true;
    }

    bool idle() const
    {
        std::scoped_lock lock(mutex_);
        return !connected_ && !incoming_;
    }

    std::future<Outcome> submit(Operation operation, const Message& message)
    {
        Command command{operation, message.id, message.serial, encode(config_.protocol, operation, message), {}};
        auto result = command.result.get_future();
        std::scoped_lock lock(mutex_);
        if (!ready_)
            command.result.set_value({"offline", {}, false});
        else if (queue_.size() >= 16)
            command.result.set_value({"busy", {}, false});
        else
            queue_.push_back(std::move(command));
        return result;
    }

    json describe() const
    {
        std::scoped_lock lock(mutex_);
        return {{"name", config_.name}, {"protocol", protocol_name(config_.protocol)}, {"mode", mode_name(config_.mode)},
                {"addresses", config_.remote.ips}, {"port", config_.remote.port},
                {"state", ready_ ? "ready" : (connected_ ? "initializing" : "offline")},
                {"temporary", temporary_}, {"last_error", error_}};
    }

private:
    void disconnect(std::string error)
    {
        std::scoped_lock lock(mutex_);
        ready_ = connected_ = false;
        error_ = std::move(error);
        for (auto& command : queue_)
            command.result.set_value({"offline", error_, false});
        queue_.clear();
    }

    void ready()
    {
        std::scoped_lock lock(mutex_);
        ready_ = true;
        error_.clear();
    }

    std::optional<Command> pop()
    {
        std::scoped_lock lock(mutex_);
        if (queue_.empty())
            return {};
        auto command = std::move(queue_.front());
        queue_.pop_front();
        return command;
    }

    void session(Socket& socket, std::stop_token stop)
    {
        const auto protocol = config_.protocol;
        std::optional<Command> current;
        std::string operation_error;
        try {
            std::optional<Clock::time_point> reset_deadline;
            std::optional<Clock::time_point> alive_deadline;
            auto next_alive = Clock::now() + 30s;
            auto reply_deadline = Clock::now();
            if (protocol == Protocol::cbsp) {
                socket.send(cbsp_reset(), stop);
                reset_deadline = Clock::now() + 5s;
            } else {
                ready();
            }

            const auto on_event = [&](const Event& event) {
                if (event.type == EventType::keepalive)
                    socket.send(cbsp_keepalive_ack(), stop);
                if (event.type == EventType::keepalive_ack)
                    alive_deadline.reset();
                if (event.type == EventType::reset_ack && reset_deadline) {
                    if (!event.accepted)
                        throw std::runtime_error("BSC rejected CBSP RESET");
                    reset_deadline.reset();
                    ready();
                }
                if (event.type == EventType::reply && current && event.operation == current->operation &&
                    event.message_id == current->id && event.serial == current->serial) {
                    current->result.set_value(
                        {event.accepted ? "accepted" : (event.partial ? "partial" : "rejected"), event.details, true});
                    current.reset();
                }
                if (event.type == EventType::restart || event.type == EventType::failure ||
                    event.type == EventType::indication)
                    events_(config_.name, event);
            };

            Bytes stream;
            while (!stop.stop_requested()) {
                const auto now = Clock::now();
                if (reset_deadline && now >= *reset_deadline)
                    throw std::runtime_error("CBSP RESET timed out");
                if (alive_deadline && now >= *alive_deadline)
                    throw std::runtime_error("CBSP KEEP ALIVE timed out");
                if (current && now >= reply_deadline)
                    throw std::runtime_error("Peer reply timed out");
                if (!reset_deadline && protocol == Protocol::cbsp && now >= next_alive) {
                    socket.send(cbsp_keepalive(), stop);
                    alive_deadline = now + 10s;
                    next_alive = now + 30s;
                }
                if (!reset_deadline && !current) {
                    current = pop();
                    if (current) {
                        socket.send(current->bytes, stop);
                        reply_deadline = Clock::now() + 5s;
                    }
                }
                const auto data = socket.receive();
                if (data.empty()) {
                    std::this_thread::sleep_for(10ms);
                } else if (protocol == Protocol::sbcap) {
                    on_event(decode(protocol, data));
                } else {
                    stream.insert(stream.end(), data.begin(), data.end());
                    std::size_t offset{};
                    while (stream.size() - offset >= 4) {
                        const auto remaining = std::span<const std::uint8_t>(stream).subspan(offset);
                        const auto frame = cbsp_frame_size(remaining.first(4));
                        if (remaining.size() < frame)
                            break;
                        on_event(decode(protocol, remaining.first(frame)));
                        offset += frame;
                    }
                    stream.erase(stream.begin(), stream.begin() + static_cast<std::ptrdiff_t>(offset));
                }
            }
        } catch (const std::exception& error) {
            operation_error = error.what();
        }
        if (!operation_error.empty() && !stop.stop_requested())
            log(config_.name, operation_error);
        disconnect(operation_error);
        if (current)
            current->result.set_value({"unconfirmed", operation_error, true});
    }

    void run(std::stop_token stop)
    {
        while (!stop.stop_requested()) {
            Socket socket;
            try {
                if (config_.mode == Mode::client) {
                    socket = Socket::connect(config_, stop);
                    std::scoped_lock lock(mutex_);
                    connected_ = true;
                } else {
                    std::scoped_lock lock(mutex_);
                    if (incoming_) {
                        socket = std::move(incoming_);
                        connected_ = true;
                    }
                }
                if (socket)
                    session(socket, stop);
            } catch (const std::exception& error) {
                disconnect(error.what());
            }
            const auto pause = config_.mode == Mode::client ? 100 : 1;
            for (int i = 0; i < pause && !stop.stop_requested(); ++i)
                std::this_thread::sleep_for(20ms);
        }
    }

    PeerConfig config_;
    bool temporary_;
    EventHandler events_;
    mutable std::mutex mutex_;
    bool connected_{};
    bool ready_{};
    std::string error_;
    Socket incoming_;
    std::deque<Command> queue_;
    std::jthread worker_;
};

struct Delivery {
    Outcome outcome;
    bool needs_stop{};
    std::string indication;
};

struct Record {
    Message message;
    std::string state;
    std::map<std::string, Delivery> deliveries;
};

json describe(const Record& record)
{
    const auto& message = record.message;
    json deliveries = json::object();
    for (const auto& [name, delivery] : record.deliveries) {
        deliveries[name] = {{"status", delivery.outcome.status}, {"details", delivery.outcome.details},
                            {"needs_stop", delivery.needs_stop}, {"indication", delivery.indication}};
    }
    return {{"message_id", message.id}, {"serial_nr", message.serial}, {"cbe_name", message.source},
            {"type", std::holds_alternative<Etws>(message.payload) ? "etws" : "cbs"},
            {"state", record.state}, {"peers", std::move(deliveries)}};
}
}

struct Service::Impl {
    explicit Impl(Config settings) : config(std::move(settings))
    {
        const auto configured = [&](Protocol protocol, Mode mode) {
            return std::ranges::any_of(config.peers, [&](const PeerConfig& peer) {
                return peer.protocol == protocol && peer.mode == mode;
            });
        };
        const bool cbsp_server = config.cbsp.port &&
            (config.unknown_peers || configured(Protocol::cbsp, Mode::server));
        const bool sbcap_server = config.sbcap.port &&
            (config.unknown_peers || configured(Protocol::sbcap, Mode::server));
        if (sbcap_server || configured(Protocol::sbcap, Mode::client)) {
            const auto loopback = [](const std::string& ip) { return ip.starts_with("127.") || ip == "::1"; };
            const bool local_peers = std::ranges::all_of(config.peers, [&](const PeerConfig& peer) {
                return peer.protocol != Protocol::sbcap || peer.mode == Mode::disabled ||
                    std::ranges::all_of(peer.remote.ips, loopback);
            });
            sctp = std::make_unique<SctpRuntime>(config.sctp_udp_port,
                local_peers && std::ranges::all_of(config.sbcap.ips, loopback));
        }

        Socket cbsp;
        Socket sbcap;
        if (cbsp_server) cbsp = Socket::listen(Protocol::cbsp, config.cbsp);
        if (sbcap_server) sbcap = Socket::listen(Protocol::sbcap, config.sbcap);
        for (const auto& peer : config.peers)
            peer_list.push_back(make_peer(peer, false));
        if (cbsp) start_listener(Protocol::cbsp, std::move(cbsp));
        if (sbcap) start_listener(Protocol::sbcap, std::move(sbcap));
    }

    ~Impl()
    {
        for (auto& listener : listeners)
            listener.request_stop();
        listeners.clear();
        peer_list.clear();
    }

    std::shared_ptr<Peer> make_peer(PeerConfig peer, bool temporary)
    {
        return std::make_shared<Peer>(std::move(peer), temporary,
            [this](const std::string& name, const Event& event) {
                log(name, event.details);
                if (event.type == EventType::indication) {
                    std::scoped_lock lock(records_mutex);
                    const auto found = active.find(event.message_id);
                    if (found != active.end() && found->second.message.serial == event.serial)
                        found->second.deliveries[name].indication = event.details;
                }
            });
    }

    std::vector<std::shared_ptr<Peer>> peers() const
    {
        std::scoped_lock lock(peers_mutex);
        return peer_list;
    }

    void start_listener(Protocol protocol, Socket listener)
    {
        listeners.emplace_back([this, protocol, listener = std::move(listener)](std::stop_token stop) mutable {
            while (!stop.stop_requested()) {
                try {
                    std::string host;
                    std::uint16_t port{};
                    auto socket = listener.accept(host, port);
                    if (socket)
                        accept_peer(protocol, host, port, socket);
                } catch (const std::exception& error) {
                    log(protocol_name(protocol), error.what());
                    std::this_thread::sleep_for(200ms);
                }
                std::this_thread::sleep_for(10ms);
            }
        });
    }

    void accept_peer(Protocol protocol, const std::string& host, std::uint16_t port, Socket& socket)
    {
        std::scoped_lock lock(peers_mutex);
        std::shared_ptr<Peer> selected;
        std::shared_ptr<Peer> any_port;
        for (const auto& peer : peer_list) {
            const auto& remote = peer->config();
            if (remote.protocol != protocol || remote.mode != Mode::server ||
                std::ranges::find(remote.remote.ips, host) == remote.remote.ips.end())
                continue;
            if (remote.remote.port == port)
                selected = peer;
            else if (!remote.remote.port)
                any_port = peer;
        }
        if (!selected)
            selected = std::move(any_port);
        if (!selected && config.unknown_peers) {
            std::erase_if(peer_list, [](const auto& peer) { return peer->temporary() && peer->idle(); });
            if (peer_list.size() - config.peers.size() < 32) {
                auto name = std::string(protocol_name(protocol)) + "@" + host + ":" + std::to_string(port);
                selected = make_peer({std::move(name), protocol, Mode::server, {{host}, port}, 0}, true);
                peer_list.push_back(selected);
            }
        }
        if (!selected || !selected->offer(socket))
            log(protocol_name(protocol), "Rejected connection from " + host + ":" + std::to_string(port));
    }

    Config config;
    std::unique_ptr<SctpRuntime> sctp;
    mutable std::mutex records_mutex;
    std::map<std::uint16_t, Record> active;
    std::map<std::uint16_t, Record> expired;
    mutable std::mutex peers_mutex;
    std::vector<std::shared_ptr<Peer>> peer_list;
    std::vector<std::jthread> listeners;
};

Service::Service(Config config) : impl_(std::make_unique<Impl>(std::move(config))) {}
Service::~Service() = default;

ApiResult Service::create(Message message)
{
    {
        std::scoped_lock lock(impl_->records_mutex);
        if (!impl_->active.try_emplace(message.id, Record{message, "creating", {}}).second)
            return {409, "Message ID is already active"};
    }
    std::map<std::string, std::future<Outcome>> pending;
    for (const auto& peer : impl_->peers())
        if (peer->config().mode != Mode::disabled)
            pending.emplace(peer->config().name, peer->submit(Operation::write, message));
    std::map<std::string, Outcome> outcomes;
    for (auto& [name, result] : pending)
        outcomes.emplace(name, result.get());
    std::scoped_lock lock(impl_->records_mutex);
    auto& record = impl_->active.at(message.id);
    for (auto& [name, result] : outcomes) {
        auto& delivery = record.deliveries[name];
        delivery.needs_stop = result.attempted && result.status != "rejected";
        delivery.outcome = std::move(result);
    }
    record.state = "active";
    return {201, "Created"};
}

ApiResult Service::remove(std::uint16_t id)
{
    Record previous;
    {
        std::scoped_lock lock(impl_->records_mutex);
        const auto found = impl_->active.find(id);
        if (found == impl_->active.end())
            return {404, "Unknown message ID"};
        if (found->second.state != "active")
            return {409, "Message operation in progress"};
        previous = found->second;
        found->second.state = "deleting";
    }
    std::map<std::string, std::future<Outcome>> pending;
    for (const auto& peer : impl_->peers()) {
        const auto& name = peer->config().name;
        const auto found = previous.deliveries.find(name);
        if (found != previous.deliveries.end() && found->second.needs_stop)
            pending.emplace(name, peer->submit(Operation::stop, previous.message));
    }
    for (auto& [name, delivery] : previous.deliveries) {
        if (!delivery.needs_stop)
            continue;
        const auto result = pending.find(name);
        delivery.outcome = result != pending.end() ? result->second.get() : Outcome{"offline", {}, false};
        if (delivery.outcome.status == "accepted")
            delivery.needs_stop = false;
    }
    std::scoped_lock lock(impl_->records_mutex);
    auto& record = impl_->active.at(id);
    for (auto& [name, delivery] : previous.deliveries) {
        auto& latest = record.deliveries[name];
        latest.outcome = std::move(delivery.outcome);
        latest.needs_stop = delivery.needs_stop;
    }
    if (std::ranges::any_of(record.deliveries, [](const auto& entry) { return entry.second.needs_stop; })) {
        record.state = "active";
        return {503, "Stop is unconfirmed for one or more peers"};
    }
    record.state = "expired";
    impl_->expired.insert_or_assign(id, std::move(record));
    impl_->active.erase(id);
    return {200, "OK"};
}

json Service::peers() const
{
    auto result = json::array();
    for (const auto& peer : impl_->peers())
        result.push_back(peer->describe());
    return result;
}

json Service::messages() const
{
    auto result = json::array();
    std::scoped_lock lock(impl_->records_mutex);
    for (const auto& entry : impl_->active)
        result.push_back(describe(entry.second));
    for (const auto& entry : impl_->expired)
        result.push_back(describe(entry.second));
    return result;
}

json Service::message(std::uint16_t id, bool refresh)
{
    Record record;
    {
        std::scoped_lock lock(impl_->records_mutex);
        const auto active = impl_->active.find(id);
        if (active == impl_->active.end()) {
            const auto expired = impl_->expired.find(id);
            return expired != impl_->expired.end() ? describe(expired->second) : json(nullptr);
        }
        record = active->second;
    }
    auto result = describe(record);
    if (refresh && record.state == "active" && std::holds_alternative<Broadcast>(record.message.payload)) {
        std::map<std::string, std::future<Outcome>> pending;
        for (const auto& peer : impl_->peers()) {
            const auto& config = peer->config();
            const auto found = record.deliveries.find(config.name);
            if (config.protocol == Protocol::cbsp && found != record.deliveries.end() && found->second.needs_stop)
                pending.emplace(config.name, peer->submit(Operation::status, record.message));
        }
        for (auto& [name, reply] : pending) {
            const auto outcome = reply.get();
            result["peers"][name]["status_query"] = {{"status", outcome.status}, {"details", outcome.details}};
        }
    }
    return result;
}

bool Service::forget(std::uint16_t id)
{
    std::scoped_lock lock(impl_->records_mutex);
    return impl_->expired.erase(id) != 0;
}

std::string Service::running_config() const
{
    return render_config(impl_->config);
}
}

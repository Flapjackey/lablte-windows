// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsran/common/network_utils.h"
#include "srsran/common/windows_sctp_udp.h"
#include <chrono>
#include <thread>

namespace srsran {
namespace {

bool winsock_ready()
{
  struct winsock_session {
    winsock_session()
    {
      WSADATA data{};
      error = WSAStartup(MAKEWORD(2, 2), &data);
    }
    ~winsock_session()
    {
      if (error == 0) {
        WSACleanup();
      }
    }
    int error;
  };
  static winsock_session session;
  return session.error == 0;
}

srslog::basic_logger& network_logger()
{
  return srslog::fetch_basic_logger("COMN");
}

} // namespace

namespace net_utils {

socket_handle open_socket(addr_family family, socket_type type, protocol_type protocol)
{
  if (!winsock_ready()) {
    network_logger().error("Could not initialize Winsock");
    return invalid_socket;
  }
  const auto fd = socket(static_cast<int>(family), static_cast<int>(type), static_cast<int>(protocol));
  if (fd == invalid_socket) {
    network_logger().error("Could not open %s socket: Winsock %d", protocol_to_string(protocol), WSAGetLastError());
  }
  return fd;
}

int close_socket(socket_handle fd)
{
  return closesocket(fd);
}

socket_type get_addr_family(socket_handle fd)
{
  int type{};
  int size = sizeof(type);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) != 0) {
    return socket_type::none;
  }
  return static_cast<socket_type>(type);
}

bool bind_addr(socket_handle fd, const sockaddr_in& addr)
{
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
    network_logger().error("Could not bind %s:%d: Winsock %d", get_ip(addr).c_str(), get_port(addr), WSAGetLastError());
    return false;
  }
  return true;
}

bool bind_addr(socket_handle fd, const char* ip, int port, sockaddr_in* bound)
{
  sockaddr_in address{};
  if (!set_sockaddr(&address, ip, port) || !bind_addr(fd, address)) {
    return false;
  }
  if (bound) {
    *bound = address;
  }
  return true;
}

bool connect_to(socket_handle fd, const char* ip, int port, sockaddr_in* connected)
{
  sockaddr_in address{};
  if (!set_sockaddr(&address, ip, port)) {
    return false;
  }
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
    network_logger().error("Could not connect to %s:%d: Winsock %d", ip, port, WSAGetLastError());
    return false;
  }
  if (connected) {
    *connected = address;
  }
  return true;
}

} // namespace net_utils

struct unique_socket::sctp_client {
  ~sctp_client()
  {
    if (socket) {
      usrsctp_close(socket);
    }
  }

  windows_sctp_udp transport;
  struct socket* socket = nullptr;
  sockaddr_in remote{};
  bool subscribe = false;
  int rto_max = 6000;
  int attempts = 3;
  int connect_timeout = 5000;
};

unique_socket::unique_socket() = default;
unique_socket::unique_socket(unique_socket&& other) noexcept :
  addr(other.addr), sockfd(other.sockfd), sctp(std::move(other.sctp))
{
  other.sockfd = invalid_socket;
  other.addr = {};
}

unique_socket& unique_socket::operator=(unique_socket&& other) noexcept
{
  if (this != &other) {
    close();
    addr = other.addr;
    sockfd = other.sockfd;
    sctp = std::move(other.sctp);
    other.sockfd = invalid_socket;
    other.addr = {};
  }
  return *this;
}

unique_socket::~unique_socket()
{
  close();
}

bool unique_socket::is_open() const
{
  return sctp || sockfd != invalid_socket;
}

bool unique_socket::open_socket(net_utils::addr_family family, net_utils::socket_type type,
                                net_utils::protocol_type protocol)
{
  if (is_open() || !winsock_ready()) {
    return false;
  }
  if (protocol == net_utils::protocol_type::SCTP) {
    if (family != net_utils::addr_family::ipv4) {
      return false;
    }
    sctp.reset(new sctp_client);
    return true;
  }
  sockfd = net_utils::open_socket(family, type, protocol);
  return sockfd != invalid_socket;
}

void unique_socket::close()
{
  if (sctp) {
    sctp.reset();
  } else if (sockfd != invalid_socket) {
    net_utils::close_socket(sockfd);
  }
  sockfd = invalid_socket;
  addr = {};
}

bool unique_socket::bind_addr(const char* ip, int port)
{
  if (!sctp) {
    return net_utils::bind_addr(sockfd, ip, port, &addr);
  }
  if (!net_utils::set_sockaddr(&addr, ip, port)) {
    return false;
  }
  const int error = sctp->transport.open(addr);
  if (error != 0) {
    network_logger().error("Could not bind SCTP UDP transport on %s:%d: Winsock %d", ip, port, error);
    return false;
  }
  sockfd = sctp->transport.native_socket();
  return true;
}

bool unique_socket::connect_to(const char* ip, int port, sockaddr_in* connected)
{
  if (!sctp) {
    return net_utils::connect_to(sockfd, ip, port, connected);
  }
  if (sockfd == invalid_socket || !net_utils::set_sockaddr(&sctp->remote, ip, sctp_udp_port)) {
    return false;
  }
  auto* peer = sctp->transport.register_peer(sctp->remote);
  sctp->socket = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, nullptr, nullptr, 0, nullptr);
  if (!peer || !sctp->socket) {
    return false;
  }

  const int receive_metadata = 1;
  sctp_rtoinfo rto{};
  socklen_t rto_size = sizeof(rto);
  if (usrsctp_getsockopt(sctp->socket, IPPROTO_SCTP, SCTP_RTOINFO, &rto, &rto_size) != 0) {
    return false;
  }
  rto.srto_max = sctp->rto_max;
  rto.srto_initial = std::min(rto.srto_initial, rto.srto_max);
  rto.srto_min = std::min(rto.srto_min, rto.srto_initial);
  sctp_initmsg init{};
  init.sinit_num_ostreams = 16;
  init.sinit_max_instreams = 16;
  init.sinit_max_attempts = sctp->attempts;
  init.sinit_max_init_timeo = sctp->connect_timeout;
  if (usrsctp_set_non_blocking(sctp->socket, 1) != 0 ||
      usrsctp_setsockopt(sctp->socket, IPPROTO_SCTP, SCTP_RTOINFO, &rto, sizeof(rto)) != 0 ||
      usrsctp_setsockopt(sctp->socket, IPPROTO_SCTP, SCTP_INITMSG, &init, sizeof(init)) != 0 ||
      usrsctp_setsockopt(sctp->socket, IPPROTO_SCTP, SCTP_RECVRCVINFO, &receive_metadata, sizeof(receive_metadata)) != 0) {
    network_logger().error("Could not configure SCTP client: %s", strerror(errno));
    return false;
  }
  if (sctp->subscribe) {
    for (const int event_id : {SCTP_SHUTDOWN_EVENT, SCTP_PEER_ADDR_CHANGE, SCTP_ASSOC_CHANGE}) {
      sctp_event event{};
      event.se_assoc_id = SCTP_ALL_ASSOC;
      event.se_type = event_id;
      event.se_on = 1;
      if (usrsctp_setsockopt(sctp->socket, IPPROTO_SCTP, SCTP_EVENT, &event, sizeof(event)) != 0) {
        return false;
      }
    }
  }

  sockaddr_conn destination{};
  destination.sconn_family = AF_CONN;
  destination.sconn_port = htons(port);
  destination.sconn_addr = peer;
  if (usrsctp_connect(sctp->socket, reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) != 0 &&
      errno != EINPROGRESS && errno != EWOULDBLOCK) {
    network_logger().error("Could not initiate SCTP association: %s", strerror(errno));
    return false;
  }
  using namespace std::chrono;
  const auto deadline = steady_clock::now() + milliseconds(sctp->connect_timeout);
  do {
    WSAPOLLFD wait{sockfd, POLLRDNORM, 0};
    WSAPoll(&wait, 1, 10);
    if (sctp->transport.poll() != 0) {
      return false;
    }
    sctp_status status{};
    socklen_t size = sizeof(status);
    if (usrsctp_getsockopt(sctp->socket, IPPROTO_SCTP, SCTP_STATUS, &status, &size) == 0 &&
        status.sstat_state == SCTP_ESTABLISHED) {
      if (connected) {
        *connected = sctp->remote;
        connected->sin_port = htons(port);
      }
      return true;
    }
  } while (steady_clock::now() < deadline);
  network_logger().warning("SCTP association with %s:%d via UDP %u timed out", ip, port, sctp_udp_port);
  return false;
}

bool unique_socket::start_listen()
{
  return !sctp && listen(sockfd, SOMAXCONN) == 0;
}

bool unique_socket::reuse_addr()
{
  // SCTP keeps its dedicated encapsulation socket exclusively bound.
  const int enable = 1;
  return sctp || setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&enable), sizeof(enable)) == 0;
}

bool unique_socket::sctp_subscribe_to_events()
{
  if (!sctp) {
    return false;
  }
  sctp->subscribe = true;
  return true;
}

bool unique_socket::sctp_set_rto_opts(int value)
{
  if (!sctp || value <= 0) {
    return false;
  }
  sctp->rto_max = value;
  return true;
}

bool unique_socket::sctp_set_init_msg_opts(int attempts, int timeout)
{
  if (!sctp || attempts <= 0 || attempts > UINT16_MAX || timeout <= 0 || timeout > UINT16_MAX) {
    return false;
  }
  sctp->attempts = attempts;
  sctp->connect_timeout = timeout;
  return true;
}

int unique_socket::send_sctp(const void* data, size_t size, const sockaddr_in&, uint32_t ppid, uint16_t stream)
{
  if (!sctp || !sctp->socket) {
    return -1;
  }
  sctp_sndinfo info{};
  info.snd_ppid = htonl(ppid);
  info.snd_sid = stream;
  return usrsctp_sendv(sctp->socket, data, size, nullptr, 0, &info, sizeof(info), SCTP_SENDV_SNDINFO, 0);
}

bool unique_socket::poll_sctp()
{
  if (!sctp || !sctp->socket) {
    return false;
  }
  if (const int error = sctp->transport.poll()) {
    network_logger().warning("Could not read SCTP UDP encapsulation: Winsock %d", error);
  }
  return (usrsctp_get_events(sctp->socket) & SCTP_EVENT_READ) != 0;
}

int unique_socket::read_sctp(void* data, size_t size, sockaddr_in& from, sctp_sndrcvinfo& info, int& flags)
{
  sctp_rcvinfo received{};
  socklen_t info_size = sizeof(received);
  unsigned info_type = SCTP_RECVV_NOINFO;
  flags = 0;
  const int count =
      usrsctp_recvv(sctp->socket, data, size, nullptr, nullptr, &received, &info_size, &info_type, &flags);
  from = sctp->remote;
  if (count > 0 && info_type == SCTP_RECVV_RCVINFO) {
    info.sinfo_ppid = received.rcv_ppid;
    info.sinfo_stream = received.rcv_sid;
    info.sinfo_assoc_id = received.rcv_assoc_id;
  }
  return count;
}

socket_manager::socket_manager() :
  thread("RXsockets"), socket_manager_itf(network_logger())
{
  running = winsock_ready();
  if (running && !start(thread_prio)) {
    running = false;
  }
}

socket_manager::~socket_manager()
{
  stop();
}

void socket_manager::stop()
{
  bool was_running;
  {
    std::lock_guard<std::mutex> lock(socket_mutex);
    was_running = running.exchange(false);
  }
  changed.notify_all();
  if (was_running) {
    wait_thread_finish();
  }
  std::lock_guard<std::mutex> lock(socket_mutex);
  active_sockets.clear();
}

bool socket_manager::add_handler(socket_handle fd, recv_callback_t handler, bool needs_poll)
{
  std::lock_guard<std::mutex> lock(socket_mutex);
  if (fd == invalid_socket || !running || active_sockets.count(fd) != 0) {
    return false;
  }
  u_long nonblocking = 1;
  if (ioctlsocket(fd, FIONBIO, &nonblocking) != 0) {
    logger.error("Could not set socket to nonblocking mode: Winsock %d", WSAGetLastError());
    return false;
  }
  active_sockets.emplace(fd, registration{std::move(handler), needs_poll, ++next_generation});
  changed.notify_one();
  return true;
}

bool socket_manager::add_socket_handler(socket_handle fd, recv_callback_t handler)
{
  return add_handler(fd, std::move(handler), false);
}

bool socket_manager::add_sctp_socket_handler(socket_handle fd, recv_callback_t handler)
{
  return add_handler(fd, std::move(handler), true);
}

bool socket_manager::remove_socket(socket_handle fd)
{
  std::lock_guard<std::mutex> lock(socket_mutex);
  return active_sockets.erase(fd) != 0;
}

bool socket_manager::remove_socket_nonblocking(socket_handle fd, bool)
{
  return remove_socket(fd);
}

void socket_manager::run_thread()
{
  std::vector<WSAPOLLFD> descriptors;
  std::vector<uint64_t> generations;
  while (running) {
    {
      std::unique_lock<std::mutex> lock(socket_mutex);
      changed.wait(lock, [this]() { return !running || !active_sockets.empty(); });
      if (!running) {
        break;
      }
      descriptors.clear();
      generations.clear();
      for (const auto& entry : active_sockets) {
        descriptors.push_back({entry.first, POLLRDNORM, 0});
        generations.push_back(entry.second.generation);
      }
    }

    // The timeout also advances SCTP retransmissions on idle links.
    const int ready = WSAPoll(descriptors.data(), descriptors.size(), 10);
    if (ready == SOCKET_ERROR) {
      logger.warning("WSAPoll failed: %d", WSAGetLastError());
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
      continue;
    }

    std::lock_guard<std::mutex> lock(socket_mutex);
    if (!running) {
      break;
    }
    for (size_t i = 0; i != descriptors.size(); ++i) {
      const auto& fd = descriptors[i];
      auto current = active_sockets.find(fd.fd);
      if (current == active_sockets.end() || current->second.generation != generations[i]) {
        continue;
      }
      if ((fd.revents & POLLNVAL) != 0 ||
          ((fd.revents != 0 || current->second.needs_poll) && !current->second.on_receive(fd.fd))) {
        active_sockets.erase(current);
      }
    }
  }
}

} // namespace srsran

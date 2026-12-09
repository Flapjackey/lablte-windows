// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/mme.h"
#include "srsran/config.h"
#include <inttypes.h> // for printing uint64_t
#include <cstdio>
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#endif

namespace srsepc {

mme*            mme::m_instance    = NULL;
pthread_mutex_t mme_instance_mutex = PTHREAD_MUTEX_INITIALIZER;

mme::mme() : thread("MME"), m_running(false)
{
  return;
}

mme::~mme()
{
  return;
}

mme* mme::get_instance(void)
{
  pthread_mutex_lock(&mme_instance_mutex);
  if (NULL == m_instance) {
    m_instance = new mme();
  }
  pthread_mutex_unlock(&mme_instance_mutex);
  return (m_instance);
}

void mme::cleanup(void)
{
  pthread_mutex_lock(&mme_instance_mutex);
  if (NULL != m_instance) {
    delete m_instance;
    m_instance = NULL;
  }
  pthread_mutex_unlock(&mme_instance_mutex);
}

int mme::init(mme_args_t* args)
{
  registered_ues_file = args->registered_ues_file;
  if (!sms_.start(args->sms_config)) {
    sms_.stop();
    return SRSRAN_ERROR;
  }

  /*Init S1AP*/
  m_s1ap = s1ap::get_instance();
  if (m_s1ap->init(args->s1ap_args)) {
    m_s1ap_logger.error("Error initializing MME S1AP");
    m_s1ap->stop();
    m_s1ap->cleanup();
    m_s1ap = nullptr;
    sms_.stop();
    return SRSRAN_ERROR;
  }

  /*Init GTP-C*/
  m_mme_gtpc = mme_gtpc::get_instance();
#ifdef _WIN32
  if (!m_mme_gtpc->init(args->s11_socket)) {
#else
  if (!m_mme_gtpc->init()) {
#endif
    srsran::console("Error initializing GTP-C\n");
    stop();
    return SRSRAN_ERROR;
  }

  /*Log successful initialization*/
  m_s1ap_logger.info("MME Initialized. MCC: 0x%x, MNC: 0x%x", args->s1ap_args.mcc, args->s1ap_args.mnc);
  srsran::console("MME Initialized. MCC: 0x%x, MNC: 0x%x\n", args->s1ap_args.mcc, args->s1ap_args.mnc);
  return 0;
}

void mme::stop()
{
  if (m_running.exchange(false)) {
    wait_thread_finish();
  }
  sms_.stop();
  if (m_s1ap) {
    timers.clear();
    m_s1ap->stop();
    m_s1ap->cleanup();
    m_s1ap = nullptr;
  }
}

bool mme::start(int prio)
{
  if (m_running.exchange(true)) {
    return false;
  }
  if (!srsran::thread::start(prio)) {
    m_running = false;
    return false;
  }
  return true;
}

void mme::run_thread()
{
  srsran::unique_byte_buffer_t pdu = srsran::make_byte_buffer("mme::run_thread");
  if (pdu == nullptr) {
    m_s1ap_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return;
  }
  uint32_t                     sz  = SRSRAN_MAX_BUFFER_SIZE_BYTES - SRSRAN_BUFFER_HEADER_OFFSET;

  const auto s11 = m_mme_gtpc->get_s11();
  const auto sms_fd = sms_.socket_fd();
#ifndef _WIN32
  const int s1mme = m_s1ap->get_s1_mme();
#endif

  auto next_snapshot = std::chrono::steady_clock::now();
  std::string last_snapshot;

  while (m_running) {
    pdu->clear();
    fd_set m_set;

    FD_ZERO(&m_set);
    FD_SET(s11, &m_set);
    if (sms_fd != sms_service::invalid_socket) {
      FD_SET(sms_fd, &m_set);
    }

    // Bound the socket wait so stop() can join the worker before closing S1.
    auto wait = std::chrono::duration_cast<std::chrono::microseconds>(
        timers.wait_for(nas_timer_queue::clock::now(), std::chrono::milliseconds(50)));
#ifdef _WIN32
    FD_SET(m_s1ap->get_s1_udp_socket(), &m_set);
    if (m_s1ap->s1_data_ready()) {
      wait = std::chrono::microseconds::zero();
    }
#else
    FD_SET(s1mme, &m_set);
#endif
    timeval timeout{static_cast<long>(wait.count() / 1000000), static_cast<long>(wait.count() % 1000000)};
#ifdef _WIN32
    const int n = select(0, &m_set, nullptr, nullptr, &timeout);
    if (n == SOCKET_ERROR) {
      m_s1ap_logger.error("Error waiting for S1-MME or S11: %d", WSAGetLastError());
    }
    if (const int error = m_s1ap->poll_s1_transport()) {
      m_s1ap_logger.warning("Error reading S1-MME encapsulated packets: %d", error);
    }
    const bool s1_ready = m_s1ap->s1_data_ready();
#else
    const int n = select(std::max(std::max(s1mme, s11), sms_fd) + 1, &m_set, nullptr, nullptr, &timeout);
    if (n < 0 && errno != EINTR) {
      m_s1ap_logger.error("Error waiting for S1-MME or S11: %s", strerror(errno));
    }
    const bool s1_ready = n > 0 && FD_ISSET(s1mme, &m_set);
#endif
    if (!m_running) {
      break;
    }

    if (s1_ready) {
      sctp_sndrcvinfo sri{};
      int msg_flags = 0;
#ifdef _WIN32
      const int rd_sz = m_s1ap->receive_s1(pdu->msg, sz, sri, msg_flags);
#else
      const int rd_sz = sctp_recvmsg(s1mme, pdu->msg, sz, nullptr, nullptr, &sri, &msg_flags);
#endif
      if (rd_sz < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        m_s1ap_logger.error("Error reading from SCTP socket: %s", strerror(errno));
      } else if (rd_sz > 0 && (msg_flags & MSG_NOTIFICATION)) {
        sctp_shutdown_event shutdown{};
        if (static_cast<size_t>(rd_sz) >= sizeof(shutdown)) {
          std::memcpy(&shutdown, pdu->msg, sizeof(shutdown));
          if (shutdown.sse_type == SCTP_SHUTDOWN_EVENT) {
            m_s1ap_logger.info("SCTP Association Shutdown. Association: %d", shutdown.sse_assoc_id);
            m_s1ap->delete_enb_ctx(shutdown.sse_assoc_id);
          }
        }
      } else if (rd_sz > 0 && (msg_flags & MSG_EOR) && sri.sinfo_ppid == htonl(18)) {
        pdu->N_bytes = rd_sz;
        m_s1ap_logger.info("Received S1AP msg. Size: %d", pdu->N_bytes);
        m_s1ap->handle_s1ap_rx_pdu(pdu.get(), &sri);
      }
    }
    if (n > 0 && FD_ISSET(s11, &m_set)) {
      const int rd_sz = recv(s11, reinterpret_cast<char*>(pdu->msg), sz, 0);
      if (rd_sz > 0) {
        pdu->N_bytes = rd_sz;
        m_mme_gtpc->handle_s11_pdu(pdu.get());
      }
    }

    if (sms_fd != sms_service::invalid_socket) {
      if (n > 0 && FD_ISSET(sms_fd, &m_set)) {
        sms_.read_command();
      }
      sms_.poll(*m_s1ap);
    }

    nas_timer_queue::key expired;
    while (timers.take_expired(nas_timer_queue::clock::now(), expired)) {
      m_s1ap->expire_nas_timer(expired.first, expired.second);
    }

    const auto now = std::chrono::steady_clock::now();
    if (!registered_ues_file.empty() && now >= next_snapshot) {
      next_snapshot = now + std::chrono::seconds(1);
      auto csv = m_s1ap->registered_ues_csv();
      if (csv != last_snapshot) {
        const auto temporary = registered_ues_file + ".tmp";
        std::ofstream out(temporary, std::ios::binary);
        out << csv;
        out.close();
#ifdef _WIN32
        const bool published = out && MoveFileExA(temporary.c_str(), registered_ues_file.c_str(),
                                                  MOVEFILE_REPLACE_EXISTING);
#else
        const bool published = out && std::rename(temporary.c_str(), registered_ues_file.c_str()) == 0;
#endif
        if (published) {
          last_snapshot = std::move(csv);
        } else {
          m_s1ap_logger.warning("Could not publish the registered UE snapshot");
        }
      }
    }
  }
  return;
}

/*
 * Timer Handling
 */
bool mme::add_nas_timer(std::chrono::seconds duration, nas_timer_type type, uint64_t imsi)
{
  if (!timers.start({type, imsi}, duration, nas_timer_queue::clock::now())) {
    m_s1ap_logger.warning("Could not start NAS timer type %d for IMSI %" PRIu64, type, imsi);
    return false;
  }
  return true;
}

bool mme::is_nas_timer_running(nas_timer_type type, uint64_t imsi)
{
  return timers.active({type, imsi});
}

bool mme::remove_nas_timer(nas_timer_type type, uint64_t imsi)
{
  if (!timers.remove({type, imsi})) {
    m_s1ap_logger.warning("Could not find timer to remove. IMSI %" PRIu64 ", Type %d", imsi, type);
    return false;
  }

  return true;
}

} // namespace srsepc

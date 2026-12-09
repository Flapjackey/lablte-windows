// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

/******************************************************************************
 * File:        mme.h
 * Description: Top-level MME class. Creates and links all
 *              interfaces and helpers.
 *****************************************************************************/

#ifndef SRSEPC_MME_H
#define SRSEPC_MME_H

#include "nas_timer_queue.h"
#include "s1ap.h"
#include "sms_service.h"
#include "srsran/common/buffer_pool.h"
#include "srsran/common/standard_streams.h"
#include "srsran/common/threads.h"
#include <cstddef>

namespace srsepc {

struct mme_args_t {
  s1ap_args_t s1ap_args;
  sms_args   sms_config;
  std::string registered_ues_file;
#ifdef _WIN32
  SOCKET s11_socket = INVALID_SOCKET;
#endif
  // diameter_args_t diameter_args;
  // gtpc_args_t gtpc_args;
};

class mme : public srsran::thread, public mme_interface_nas
{
public:
  static mme* get_instance(void);
  static void cleanup(void);

  int  init(mme_args_t* args);
  bool start(int prio = -1);
  void stop();
  void run_thread();
  sms_service& sms() { return sms_; }

  // Timer Methods
  bool add_nas_timer(std::chrono::seconds duration, enum nas_timer_type type, uint64_t imsi) override;
  virtual bool is_nas_timer_running(enum nas_timer_type type, uint64_t imsi);
  virtual bool remove_nas_timer(enum nas_timer_type type, uint64_t imsi);

private:
  mme();
  virtual ~mme();
  static mme* m_instance;
  s1ap*       m_s1ap = nullptr;
  mme_gtpc*   m_mme_gtpc;

  std::atomic<bool> m_running;
  nas_timer_queue   timers;
  sms_service       sms_;
  std::string       registered_ues_file;

  // Logs
  srslog::basic_logger& m_s1ap_logger = srslog::fetch_basic_logger("S1AP");
};

} // namespace srsepc
#endif // SRSEPC_MME_H

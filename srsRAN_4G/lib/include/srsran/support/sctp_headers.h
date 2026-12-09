// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_SCTP_HEADERS_H
#define SRSRAN_SCTP_HEADERS_H

#include "srsran/support/socket_headers.h"
#include <stdint.h>

#ifdef _WIN32
#define SCTP_STDINT_INCLUDE <stdint.h>
#include <usrsctp.h>
#undef SCTP_STDINT_INCLUDE
#undef ssize_t

// Kernel-style metadata populated from usrsctp's sctp_rcvinfo.
struct sctp_sndrcvinfo {
  uint16_t sinfo_stream;
  uint32_t sinfo_ppid;
  sctp_assoc_t sinfo_assoc_id;
};
#else
#include <netinet/sctp.h>
#endif

#endif

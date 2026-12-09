// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_WIN32_COMPAT_H
#define SRSRAN_WIN32_COMPAT_H

#include <string.h>

static inline void bzero(void* destination, size_t count)
{
  memset(destination, 0, count);
}

#endif

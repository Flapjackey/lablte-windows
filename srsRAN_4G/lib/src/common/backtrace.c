// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsran/common/backtrace.h"
#include <stdlib.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <execinfo.h>
#endif

void srsran_backtrace_print(FILE* f)
{
  void* array[128] = {};
  if (f) {
#ifdef _WIN32
    const unsigned size = CaptureStackBackTrace(1, 128, array, NULL);
    for (unsigned i = 0; i < size; i++) {
      fprintf(f, "\t%p\n", array[i]);
    }
#else
    // Get all stack traces
    const int size = backtrace(array, 128);

    char** symbols = backtrace_symbols(array, size);

    for (int i = 1; i < size; i++) {
      fprintf(f, "\t%s\n", symbols[i]);
    }
    free(symbols);
#endif
  }
}

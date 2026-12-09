# SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
# SPDX-License-Identifier: AGPL-3.0-or-later

file(GLOB SOURCES "*.c")
if(WIN32)
  list(FILTER SOURCES EXCLUDE REGEX "/net(sink|source)\\.c$")
endif()
add_library(srsran_io OBJECT ${SOURCES})

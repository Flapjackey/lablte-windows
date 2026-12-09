# SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
# SPDX-License-Identifier: AGPL-3.0-or-later

if(WIN32)
  set(SOURCES sys_metrics_processor_win32.cc)
else()
  set(SOURCES sys_metrics_processor.cc)
endif()

find_package(Threads REQUIRED)

add_library(system STATIC ${SOURCES})
target_link_libraries(system "${CMAKE_THREAD_LIBS_INIT}")
if(WIN32)
  target_link_libraries(system psapi)
endif()

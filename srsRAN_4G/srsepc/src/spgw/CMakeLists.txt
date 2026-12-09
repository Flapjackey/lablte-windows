# SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
# SPDX-License-Identifier: AGPL-3.0-or-later

file(GLOB SOURCES "*.cc")
if(NOT WIN32)
  list(FILTER SOURCES EXCLUDE REGEX "/windows_(s11|sgi)\\.cc$")
endif()
add_library(srsepc_sgw STATIC ${SOURCES})
target_include_directories(srsepc_sgw PRIVATE "${PROJECT_SOURCE_DIR}")
if(WIN32)
  find_path(WINTUN_INCLUDE_DIR NAMES wintun.h HINTS "${PROJECT_SOURCE_DIR}/build/windows-deps/wintun/wintun/include")
  if(NOT WINTUN_INCLUDE_DIR)
    message(FATAL_ERROR "The Windows SPGW build requires the Wintun SDK")
  endif()
  target_include_directories(srsepc_sgw PUBLIC "${WINTUN_INCLUDE_DIR}")
  target_link_libraries(srsepc_sgw PUBLIC ws2_32 iphlpapi)
endif()

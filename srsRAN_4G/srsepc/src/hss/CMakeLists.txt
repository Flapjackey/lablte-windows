# SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
# SPDX-License-Identifier: AGPL-3.0-or-later

file(GLOB SOURCES "*.cc")
add_library(srsepc_hss STATIC ${SOURCES})
if(ENABLE_EPC_COMPONENT_TESTS)
  target_include_directories(srsepc_hss PRIVATE "${PROJECT_SOURCE_DIR}")
  target_link_libraries(srsepc_hss PUBLIC srsepc_components)
endif()

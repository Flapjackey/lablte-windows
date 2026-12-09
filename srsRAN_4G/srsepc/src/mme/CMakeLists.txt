# SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
# SPDX-License-Identifier: AGPL-3.0-or-later

file(GLOB SOURCES CONFIGURE_DEPENDS "*.cc")
add_library(srsepc_mme STATIC ${SOURCES})

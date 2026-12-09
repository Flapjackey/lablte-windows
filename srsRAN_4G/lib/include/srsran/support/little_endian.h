// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_LITTLE_ENDIAN_H
#define SRSRAN_LITTLE_ENDIAN_H

#ifdef _WIN32
#include <stdint.h>
inline uint16_t htole16(uint16_t value) { return value; }
inline uint32_t htole32(uint32_t value) { return value; }
inline uint64_t htole64(uint64_t value) { return value; }
inline uint16_t le16toh(uint16_t value) { return value; }
inline uint64_t le64toh(uint64_t value) { return value; }
#else
#include <endian.h>
#endif

#endif

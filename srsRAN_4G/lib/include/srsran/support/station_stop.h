#pragma once

#include <stdexcept>
#include <string>

#ifdef _WIN32
#include "srsran/support/socket_headers.h"
#include <windows.h>
#endif

namespace srsran {

class station_stop
{
public:
  explicit station_stop(const std::string& name)
  {
    if (name.empty()) {
      return;
    }
#ifdef _WIN32
    event = OpenEventA(SYNCHRONIZE, FALSE, name.c_str());
    if (event != nullptr) {
      return;
    }
#endif
    throw std::runtime_error("Cannot open the station stop event");
  }

  station_stop(const station_stop&) = delete;
  station_stop& operator=(const station_stop&) = delete;

  ~station_stop()
  {
#ifdef _WIN32
    if (event != nullptr) {
      CloseHandle(event);
    }
#endif
  }

  bool requested() const
  {
#ifdef _WIN32
    return event != nullptr && WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
#else
    return false;
#endif
  }

private:
#ifdef _WIN32
  HANDLE event = nullptr;
#endif
};

} // namespace srsran

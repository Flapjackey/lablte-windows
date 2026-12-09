// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSEPC_NAS_TIMER_QUEUE_H
#define SRSEPC_NAS_TIMER_QUEUE_H

#include "srsran/interfaces/epc_interfaces.h"
#include <algorithm>
#include <chrono>
#include <map>
#include <utility>

namespace srsepc {

class nas_timer_queue
{
public:
  using clock = std::chrono::steady_clock;
  using key   = std::pair<nas_timer_type, uint64_t>;

  bool start(key timer, clock::duration duration, clock::time_point now)
  {
    return duration > clock::duration::zero() && deadlines.emplace(timer, now + duration).second;
  }

  bool active(key timer) const { return deadlines.count(timer) != 0; }
  bool remove(key timer) { return deadlines.erase(timer) != 0; }
  void clear() { deadlines.clear(); }

  clock::duration wait_for(clock::time_point now, clock::duration max_wait) const
  {
    auto first = next_timer();
    if (first == deadlines.end()) {
      return max_wait;
    }
    return std::max(clock::duration::zero(), std::min(max_wait, first->second - now));
  }

  bool take_expired(clock::time_point now, key& expired)
  {
    const auto first = next_timer();
    if (first == deadlines.end() || first->second > now) {
      return false;
    }
    expired = first->first;
    deadlines.erase(first);
    return true;
  }

private:
  std::map<key, clock::time_point>::const_iterator next_timer() const
  {
    return std::min_element(deadlines.begin(), deadlines.end(), [](const auto& a, const auto& b) {
      return a.second < b.second;
    });
  }

  std::map<key, clock::time_point> deadlines;
};

} // namespace srsepc

#endif

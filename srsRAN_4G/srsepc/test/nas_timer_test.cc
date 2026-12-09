// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsepc/hdr/mme/nas_timer_queue.h"
#include <cstdio>

int main()
{
  using namespace std::chrono;
  using srsepc::nas_timer_queue;
  const nas_timer_queue::key first{srsepc::T_3413, 1};
  const nas_timer_queue::key second{srsepc::T_3413, 2};
  const auto                now = nas_timer_queue::clock::time_point{};
  nas_timer_queue           queue;
  nas_timer_queue::key      expired{};

  if (!queue.start(first, seconds(2), now) || !queue.start(second, seconds(1), now) ||
      queue.start(first, seconds(1), now) || queue.start({srsepc::T_3413, 3}, seconds(0), now) ||
      queue.take_expired(now, expired) || queue.wait_for(now, seconds(3)) != seconds(1)) {
    std::fputs("FAIL: start T3413 and calculate the first deadline\n", stderr);
    return 1;
  }
  std::puts("PASS: start T3413, reject duplicate/zero timers and select the earliest deadline");

  if (!queue.take_expired(now + seconds(1), expired) || expired != second || queue.active(second) ||
      queue.take_expired(now + seconds(1), expired) || !queue.remove(first) || queue.active(first) ||
      queue.take_expired(now + seconds(2), expired) || queue.wait_for(now + seconds(2), milliseconds(50)) != milliseconds(50)) {
    std::fputs("FAIL: expire a timer once and cancel a pending timer\n", stderr);
    return 1;
  }
  std::puts("PASS: expire a timer once and cancel a pending timer");
}

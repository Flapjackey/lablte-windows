// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsran/system/sys_metrics_processor.h"
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>

namespace srsran {
namespace {

uint64_t time_ticks(const FILETIME& time)
{
  return (uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
}

uint32_t count_process_threads()
{
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snapshot == INVALID_HANDLE_VALUE) {
    return 0;
  }
  const DWORD pid = GetCurrentProcessId();
  uint32_t count = 0;
  THREADENTRY32 entry{};
  entry.dwSize = sizeof(entry);
  if (Thread32First(snapshot, &entry)) {
    do {
      count += entry.th32OwnerProcessID == pid;
    } while (Thread32Next(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return count;
}

} // namespace

sys_metrics_processor::sys_metrics_processor(srslog::basic_logger& logger_) : logger(logger_)
{
  FILETIME created{}, exited{}, kernel{}, user{}, idle{};
  if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
    last_process_time = time_ticks(kernel) + time_ticks(user);
  }
  if (GetSystemTimes(&idle, &kernel, &user)) {
    last_system_time = time_ticks(kernel) + time_ticks(user);
    last_idle_time = time_ticks(idle);
  }
}

sys_metrics_t sys_metrics_processor::get_metrics()
{
  sys_metrics_t metrics{};
  const auto now = std::chrono::steady_clock::now();
  const double elapsed_seconds = std::chrono::duration<double>(now - last_query_time).count();
  last_query_time = now;
  FILETIME created{}, exited{}, kernel{}, user{}, idle{};
  const DWORD cores = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
  if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user) && elapsed_seconds > 0 && cores != 0) {
    const uint64_t process = time_ticks(kernel) + time_ticks(user);
    if (last_process_time != 0 && process >= last_process_time) {
      metrics.process_cpu_usage = 100.0 * (process - last_process_time) / (elapsed_seconds * 1.0e7 * cores);
    }
    last_process_time = process;
  }
  if (GetSystemTimes(&idle, &kernel, &user)) {
    const uint64_t system = time_ticks(kernel) + time_ticks(user);
    const uint64_t idle_ticks = time_ticks(idle);
    // GetSystemTimes supplies one aggregate CPU sample.
    metrics.cpu_count = 1;
    if (system > last_system_time && idle_ticks >= last_idle_time) {
      const uint64_t elapsed = system - last_system_time;
      const uint64_t idle_elapsed = std::min(elapsed, idle_ticks - last_idle_time);
      metrics.cpu_load[0] = 100.0 * (elapsed - idle_elapsed) / elapsed;
    }
    last_system_time = system;
    last_idle_time = idle_ticks;
  }

  PROCESS_MEMORY_COUNTERS_EX process_memory{};
  process_memory.cb = sizeof(process_memory);
  if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&process_memory),
                           sizeof(process_memory))) {
    metrics.process_realmem_kB = process_memory.WorkingSetSize / 1024;
    metrics.process_virtualmem_kB = process_memory.PrivateUsage / 1024;
  }
  MEMORYSTATUSEX memory{};
  memory.dwLength = sizeof(memory);
  if (GlobalMemoryStatusEx(&memory) && memory.ullTotalPhys != 0) {
    metrics.system_mem = memory.dwMemoryLoad;
    metrics.process_realmem = 100.0 * (metrics.process_realmem_kB * 1024.0) / memory.ullTotalPhys;
  }
  metrics.thread_count = count_process_threads();
  return metrics;
}

} // namespace srsran

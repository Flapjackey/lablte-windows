#pragma once
#include "pws_reference.h"
#include <filesystem>
#include <atomic>
#include <string>
#include <windows.h>
namespace lablte {
inline constexpr DWORD pws_cancelled = 125;

struct PwsSelftestResult {
    std::filesystem::path log;
    DWORD exit_code;
};
PwsSelftestResult run_pws_selftest(const std::filesystem::path& install,
                                  const std::filesystem::path& data,
                                  const std::string& input, const offline_pws::Reference& reference, bool include_phy,
                                  const std::atomic_bool& cancel);
}

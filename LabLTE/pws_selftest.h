#pragma once
#include <filesystem>
#include <atomic>
#include <string>
#include <windows.h>
namespace lablte {
struct PwsSelftestResult {
    std::filesystem::path log;
    DWORD exit_code;
};
PwsSelftestResult run_pws_selftest(const std::filesystem::path& install,
                                  const std::filesystem::path& data,
                                  const std::string& input, const std::atomic_bool& cancel);
}

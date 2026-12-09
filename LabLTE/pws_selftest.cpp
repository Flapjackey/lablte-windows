#include "pws_selftest.h"
#include <stdexcept>
#include <fstream>
#include <memory>
#include <string>

namespace lablte {
namespace {
struct TestInput {
    std::filesystem::path path;

    ~TestInput()
    {
        std::error_code error;
        std::filesystem::remove(path, error);
    }
};
}

PwsSelftestResult run_pws_selftest(const std::filesystem::path& install,
                                  const std::filesystem::path& data,
                                  const std::string& input, const std::atomic_bool& cancel)
{
    const auto exe = std::filesystem::absolute(install / L"engine" / L"lablte_pws_selftest.exe");
    if (!std::filesystem::is_regular_file(exe))
        throw std::runtime_error("Missing engine/lablte_pws_selftest.exe; rebuild the package.");
    const auto dir = std::filesystem::absolute(data / L"pws-tests" /
        (std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64())));
    if (!std::filesystem::create_directories(dir))
        throw std::runtime_error("Cannot create a fresh PWS test directory.");
    const auto log = dir / L"pws-selftest.log";
    const TestInput fixture{dir / L"pws-input.txt"};
    {
        std::ofstream out(fixture.path, std::ios::binary);
        out.write(input.data(), static_cast<std::streamsize>(input.size()));
        out.close();
        if (!out) throw std::runtime_error("Cannot write PWS input.");
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::wstring cmd = L"\"" + exe.wstring() + L"\"";
    // Explicit executable path; no shell, command-line input, or RF process.
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, dir.c_str(), &startup, &process))
        throw std::runtime_error("PWS self-test could not start: Win32 " + std::to_string(GetLastError()));
    CloseHandle(process.hThread);
    const std::unique_ptr<void, decltype(&CloseHandle)> process_handle(process.hProcess, CloseHandle);
    DWORD wait = WAIT_TIMEOUT;
    DWORD code = 1;
    const auto deadline = GetTickCount64() + 15000;
    while (wait == WAIT_TIMEOUT && !cancel.load() && GetTickCount64() < deadline)
        wait = WaitForSingleObject(process.hProcess, 50);
    if (wait == WAIT_TIMEOUT) wait = WaitForSingleObject(process.hProcess, 0);
    if (wait != WAIT_OBJECT_0) {
        const DWORD reason = cancel.load() ? 125 : 124;
        if (!TerminateProcess(process.hProcess, reason) && WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) {
            throw std::runtime_error("Could not terminate PWS test.");
        }
        if (WaitForSingleObject(process.hProcess, 2000) != WAIT_OBJECT_0) {
            throw std::runtime_error("PWS test did not stop.");
        }
        std::ofstream out(log, std::ios::app);
        out << (reason == 125 ? "\n[RESULT] CANCELLED by operator\n" : "\n[RESULT] FAIL: timeout or wait error\n");
        out.flush();
        if (!out) throw std::runtime_error("Cannot write PWS result log.");
        return {log, reason};
    }
    const BOOL got_code = GetExitCodeProcess(process.hProcess, &code);
    if (!got_code || !std::filesystem::is_regular_file(log))
        throw std::runtime_error("PWS self-test returned no result log.");
    return {log, code};
}
}

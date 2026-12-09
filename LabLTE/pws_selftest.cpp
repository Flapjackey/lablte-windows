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
constexpr DWORD pws_timed_out = 124;

DWORD run_test(const std::filesystem::path& exe, const std::filesystem::path& dir, const wchar_t* arguments,
               const std::atomic_bool& cancel)
{
    if (cancel.load()) return pws_cancelled;
    if (!std::filesystem::is_regular_file(exe))
        throw std::runtime_error("Missing offline diagnostic executable: " + exe.filename().string());
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::wstring cmd = L"\"" + exe.wstring() + L"\"" + arguments;
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, dir.c_str(), &startup, &process))
        throw std::runtime_error("PWS self-test could not start: Win32 " + std::to_string(GetLastError()));
    CloseHandle(process.hThread);
    const std::unique_ptr<void, decltype(&CloseHandle)> process_handle(process.hProcess, CloseHandle);
    DWORD wait = WAIT_TIMEOUT;
    const auto deadline = GetTickCount64() + 15000;
    while (wait == WAIT_TIMEOUT && !cancel.load() && GetTickCount64() < deadline)
        wait = WaitForSingleObject(process.hProcess, 50);
    if (wait == WAIT_TIMEOUT) wait = WaitForSingleObject(process.hProcess, 0);
    if (wait != WAIT_OBJECT_0) {
        const DWORD reason = cancel.load() ? pws_cancelled : pws_timed_out;
        if (!TerminateProcess(process.hProcess, reason) && WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0)
            throw std::runtime_error("Could not terminate PWS test.");
        if (WaitForSingleObject(process.hProcess, 2000) != WAIT_OBJECT_0)
            throw std::runtime_error("PWS test did not stop.");
    }
    DWORD code{};
    if (!GetExitCodeProcess(process.hProcess, &code)) throw std::runtime_error("PWS test returned no exit code.");
    return code;
}
}

PwsSelftestResult run_pws_selftest(const std::filesystem::path& install,
                                  const std::filesystem::path& data,
                                  const std::string& input, const offline_pws::Reference& reference, bool include_phy,
                                  const std::atomic_bool& cancel)
{
    const auto engine = std::filesystem::absolute(install / L"engine");
    const auto dir = std::filesystem::absolute(data / L"pws-tests" /
        (std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64())));
    if (!std::filesystem::create_directories(dir)) throw std::runtime_error("Cannot create a fresh PWS test directory.");
    const auto log = dir / L"pws-selftest.log";
    const TestInput fixture{dir / L"pws-input.txt"};
    {
        std::ofstream out(fixture.path, std::ios::binary);
        out.write(input.data(), static_cast<std::streamsize>(input.size()));
        out.close();
        if (!out) throw std::runtime_error("Cannot write PWS input.");
    }
    auto code = run_test(engine / L"lablte_pws_selftest.exe", dir, L"", cancel);
    if (code != pws_cancelled && code != pws_timed_out && !std::filesystem::is_regular_file(log))
        throw std::runtime_error("PWS self-test returned no result log.");
    if (include_phy && code == 0)
        code = run_test(engine / L"lablte_phy_text_test.exe", dir, L" --log", cancel);

    std::ofstream out(log, std::ios::app);
    if (include_phy) {
        std::ifstream phy(dir / L"phy-text.log");
        bool phy_passed = false;
        for (std::string line; std::getline(phy, line);) {
            phy_passed |= line == "[PHY-TEXT] CRC AND PAYLOAD PASS";
            out << line << '\n';
        }
        if (code == 0 && !phy_passed) code = 1;
        out << "[SUITE] " << (code == 0 ? "PASS" : code == pws_cancelled ? "CANCELLED" : "FAIL") << '\n';
    }
    if (code == pws_cancelled || code == pws_timed_out)
        out << (code == pws_cancelled ? "\n[RESULT] CANCELLED by operator\n" : "\n[RESULT] FAIL: timeout or wait error\n");
    out << "[REFERENCE] country=" << reference.country << " system=" << reference.system << '\n';
    out.close();
    if (!out) throw std::runtime_error("Cannot write PWS result log.");
    return {log, code};
}
}

#include "alert_link.h"

#include <winhttp.h>
#include <charconv>
#include <memory>
#include <utility>

namespace lablte {
namespace {
using HttpHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

std::optional<AlertResult> poll_version(HINTERNET connection, const alert_wire::Key& key, bool supports_events)
{
    const AlertResult unreachable{AlertState::unreachable, {}};
    const AlertResult invalid{AlertState::invalid_response, {}};
    const auto path = supports_events ? L"/v2/alert" : L"/v1/alert";
    const auto request = HttpHandle(WinHttpOpenRequest(connection, L"POST", path, nullptr,
                                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                       WINHTTP_FLAG_REFRESH), WinHttpCloseHandle);
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    if (!request || !WinHttpSetOption(request.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)))
        return unreachable;

    const alert_wire::Cipher cipher(key);
    const auto aad = supports_events ? alert_wire::event_request_aad : alert_wire::request_aad;
    auto packet = cipher.seal(std::to_string(alert_wire::unix_seconds()), aad);
    const auto size = static_cast<DWORD>(packet.size());
    constexpr auto header = L"Content-Type: application/octet-stream\r\nCache-Control: no-store\r\n";
    if (!WinHttpSendRequest(request.get(), header, static_cast<DWORD>(-1), packet.data(), size, size, 0) ||
        !WinHttpReceiveResponse(request.get(), nullptr)) return unreachable;

    DWORD status{}, status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX)) return invalid;
    if (status == 404 && supports_events) return std::nullopt;
    if (status == 403) return AlertResult{AlertState::rejected, {}};
    if (status != 200) return invalid;

    std::string frame;
    const auto deadline = GetTickCount64() + 2500;
    for (;;) {
        char buffer[1024];
        DWORD received{};
        if (GetTickCount64() >= deadline || !WinHttpReadData(request.get(), buffer, sizeof(buffer), &received))
            return unreachable;
        if (!received) break;
        if (frame.size() + received > alert_wire::overhead + alert_wire::max_text + 1) return invalid;
        frame.append(buffer, received);
    }
    const auto plaintext = cipher.open(frame, alert_wire::response_aad(packet));
    if (!plaintext || plaintext->find('\0') != plaintext->npos) return invalid;
    std::uint64_t emission{};
    auto payload = std::string_view(*plaintext).substr(1);
    if (plaintext->front() == '2' && supports_events) {
        const auto separator = payload.find('\n');
        if (separator == payload.npos) return invalid;
        const auto end = payload.data() + separator;
        const auto number = std::from_chars(payload.data(), end, emission);
        if (number.ec != std::errc{} || number.ptr != end || !emission) return invalid;
        payload.remove_prefix(separator + 1);
        if (payload.empty()) return invalid;
    } else if (plaintext->front() != '1') {
        return invalid;
    }
    if (payload.empty()) return AlertResult{AlertState::connected, {}};
    const auto utf8_size = static_cast<int>(payload.size());
    const auto* utf8 = payload.data();
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, utf8_size, nullptr, 0);
    if (!length) return invalid;
    std::wstring decoded(length, L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, utf8_size, decoded.data(), length) != length) return invalid;
    std::wstring display;
    for (std::size_t i = 0; i < decoded.size(); ++i) {
        if (decoded[i] == L'\n' && (i == 0 || decoded[i - 1] != L'\r')) display += L'\r';
        display += decoded[i];
    }
    return AlertResult{AlertState::connected, std::move(display), emission};
}
}

AlertResult poll_alert(const AlertEndpoint& endpoint)
{
    const AlertResult unreachable{AlertState::unreachable, {}};
    const auto session = HttpHandle(WinHttpOpen(L"LabLTE Alerts/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0), WinHttpCloseHandle);
    if (!session || !WinHttpSetTimeouts(session.get(), 2000, 2000, 2000, 2000)) return unreachable;
    const auto connection = HttpHandle(WinHttpConnect(session.get(), endpoint.host.c_str(), alert_wire::port, 0), WinHttpCloseHandle);
    if (!connection) return unreachable;
    if (auto result = poll_version(connection.get(), endpoint.key, true)) return std::move(*result);
    return poll_version(connection.get(), endpoint.key, false).value_or(unreachable);
}
}

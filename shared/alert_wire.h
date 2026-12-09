// SPDX-License-Identifier: AGPL-3.0-or-later
// LabLTE and OsmoCBC authenticated alert message format.
#pragma once

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace alert_wire {
inline constexpr unsigned short port = 12346;
inline constexpr unsigned nonce_size = 12;
inline constexpr unsigned tag_size = 16;
inline constexpr unsigned overhead = nonce_size + tag_size;
inline constexpr unsigned max_text = 3000;
inline constexpr unsigned max_frame_text = max_text + 64;
inline constexpr std::string_view request_aad = "LabLTE alert poll v1";
inline constexpr std::string_view event_request_aad = "LabLTE alert poll v2";
inline constexpr std::string_view diagnostics_request_aad = "LabLTE alert poll v3";

inline std::string_view take_field(std::string_view& text)
{
    const auto end = text.find('\n');
    if (end == text.npos) return {};
    const auto field = text.substr(0, end);
    text.remove_prefix(end + 1);
    return field;
}

template <typename Number>
bool parse_number(std::string_view text, Number& number)
{
    if (text.empty()) return false;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, number);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

struct Key {
    std::array<unsigned char, 32> bytes{};
    ~Key() { SecureZeroMemory(bytes.data(), bytes.size()); }
};

inline void check(NTSTATUS status)
{
    if (status < 0) throw std::runtime_error("Windows cryptography error");
}

inline Key random_key()
{
    Key key;
    check(BCryptGenRandom(nullptr, key.bytes.data(), static_cast<ULONG>(key.bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    return key;
}

inline std::string encode_key(const Key& key)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const auto byte : key.bytes) {
        result += digits[byte >> 4];
        result += digits[byte & 15];
    }
    return result;
}

inline std::optional<Key> decode_key(std::string_view hex)
{
    Key key;
    if (hex.size() != key.bytes.size() * 2) return {};
    const auto digit = [](char ch) {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < key.bytes.size(); ++i) {
        const auto high = digit(hex[i * 2]);
        const auto low = digit(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return {};
        key.bytes[i] = static_cast<unsigned char>(high * 16 + low);
    }
    return key;
}

inline std::int64_t unix_seconds()
{
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

inline std::string response_aad(std::string_view request)
{
    auto label = std::string("LabLTE alert response v1");
    label += request.substr(0, nonce_size);
    return label;
}

class Cipher {
public:
    explicit Cipher(const Key& secret)
    {
        struct Algorithm {
            BCRYPT_ALG_HANDLE handle{};
            Algorithm()
            {
                check(BCryptOpenAlgorithmProvider(&handle, BCRYPT_AES_ALGORITHM, nullptr, 0));
                constexpr wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
                const auto status = BCryptSetProperty(handle, BCRYPT_CHAINING_MODE, bytes(mode), sizeof(mode), 0);
                if (status < 0) BCryptCloseAlgorithmProvider(handle, 0);
                check(status);
            }
            ~Algorithm() { BCryptCloseAlgorithmProvider(handle, 0); }
        };
        static const Algorithm algorithm;
        check(BCryptGenerateSymmetricKey(algorithm.handle, &key_, nullptr, 0, bytes(secret.bytes.data()),
                                        static_cast<ULONG>(secret.bytes.size()), 0));
    }
    ~Cipher() { BCryptDestroyKey(key_); }
    Cipher(const Cipher&) = delete;
    Cipher& operator=(const Cipher&) = delete;

    std::string seal(std::string_view text, std::string_view aad) const
    {
        std::string frame(overhead + text.size(), '\0');
        check(BCryptGenRandom(nullptr, bytes(frame.data()), nonce_size, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
        auto auth = parameters(frame, aad);
        ULONG written{};
        check(BCryptEncrypt(key_, bytes(text.data()), static_cast<ULONG>(text.size()), &auth,
                            nullptr, 0, bytes(frame.data() + overhead), static_cast<ULONG>(text.size()), &written, 0));
        if (written != text.size()) throw std::runtime_error("Unexpected ciphertext length");
        return frame;
    }

    std::optional<std::string> open(std::string_view frame, std::string_view aad) const
    {
        if (frame.size() <= overhead || frame.size() > overhead + max_frame_text) return {};
        std::string text(frame.size() - overhead, '\0');
        auto auth = parameters(frame, aad);
        ULONG written{};
        const auto size = static_cast<ULONG>(text.size());
        if (BCryptDecrypt(key_, bytes(frame.data() + overhead), size, &auth,
                          nullptr, 0, bytes(text.data()), size, &written, 0) < 0 || written != size) return {};
        return text;
    }

private:
    static PUCHAR bytes(const void* data) { return static_cast<PUCHAR>(const_cast<void*>(data)); }

    static BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO parameters(std::string_view frame, std::string_view aad)
    {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        auth.pbNonce = bytes(frame.data());
        auth.cbNonce = nonce_size;
        auth.pbTag = bytes(frame.data() + nonce_size);
        auth.cbTag = tag_size;
        auth.pbAuthData = bytes(aad.data());
        auth.cbAuthData = static_cast<ULONG>(aad.size());
        return auth;
    }

    BCRYPT_KEY_HANDLE key_{};
};
}

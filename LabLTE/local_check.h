#pragma once

#include <winsock2.h>

#include <functional>
#include <string>

namespace lablte {
class LocalCheck {
public:
    LocalCheck() = default;
    ~LocalCheck();
    LocalCheck(const LocalCheck&) = delete;
    LocalCheck& operator=(const LocalCheck&) = delete;

    int start(const char* address, unsigned short port);
    void stop();
    std::string tick(const std::function<bool(const std::string&)>& registered);

private:
    void close_client();

    SOCKET listener_ = INVALID_SOCKET;
    SOCKET client_ = INVALID_SOCKET;
    bool winsock_ = false;
    ULONGLONG deadline_ = 0;
    std::string peer_;
    std::string request_;
    size_t sent_ = 0;
};
}

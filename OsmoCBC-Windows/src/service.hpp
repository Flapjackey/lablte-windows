// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "config.hpp"
#include <memory>

namespace cbc {
struct ApiResult {
    int status;
    std::string message;
};

class Service {
public:
    explicit Service(Config config);
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;

    ApiResult create(Message message);
    ApiResult remove(std::uint16_t id);
    nlohmann::json peers() const;
    nlohmann::json messages() const;
    nlohmann::json message(std::uint16_t id, bool refresh = false);
    bool forget(std::uint16_t id);
    std::string running_config() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}

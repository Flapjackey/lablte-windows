// SPDX-License-Identifier: AGPL-3.0-or-later
// In-memory test model only. No LTE scheduler, networking or device I/O.
#pragma once
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>
#include <utility>
#include <algorithm>

namespace pws_model {
using Bytes = std::vector<std::uint8_t>;
struct Frame { unsigned index; bool last; Bytes bytes; };
class Receiver {
    std::vector<Bytes> parts_;
    std::vector<bool> present_;
public:
    explicit Receiver(unsigned count) {
        if (count == 0 || count > 64) throw std::invalid_argument("segment count");
        parts_.resize(count); present_.resize(count, false);
    }
    void accept(const Frame& f) {
        if (f.index >= parts_.size() || f.bytes.empty() || f.last != (f.index + 1 == parts_.size()))
            throw std::invalid_argument("invalid segment");
        if (present_[f.index] && parts_[f.index] != f.bytes) throw std::invalid_argument("conflicting duplicate");
        parts_[f.index] = f.bytes; present_[f.index] = true;
    }
    bool complete() const { return std::all_of(present_.begin(), present_.end(), [](bool v){return v;}); }
    Bytes join() const {
        if (!complete()) throw std::logic_error("missing segments");
        Bytes result;
        for (const auto& p : parts_) result.insert(result.end(), p.begin(), p.end());
        return result;
    }
};
// Abstract test clock; deliberately not an LTE timing implementation.
class Queue {
    std::vector<Frame> frames_;
    unsigned next_ = 0, deadline_ = 0;
    bool active_ = false;
public:
    void start(std::vector<Frame> frames, unsigned now, unsigned ttl) {
        if (frames.empty() || ttl == 0 || now > 0xffffffffu - ttl) throw std::invalid_argument("invalid test");
        frames_ = std::move(frames); next_ = 0; deadline_ = now + ttl; active_ = true;
    }
    void cancel() { active_ = false; frames_.clear(); next_ = 0; }
    bool pop(unsigned now, Frame& out) {
        if (!active_) return false;
        if (now >= deadline_) { cancel(); return false; }
        if (next_ >= frames_.size()) return false;
        out = frames_[next_++]; return true;
    }
};
}

#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace proxycap {

// All ip/port fields are stored in NETWORK byte order so they compare directly
// with what comes out of IP/TCP headers at the NETWORK layer.
struct Endpoint {
    uint32_t ip = 0;
    uint16_t port = 0;

    bool operator==(const Endpoint& o) const noexcept {
        return ip == o.ip && port == o.port;
    }
};

struct EndpointHash {
    size_t operator()(const Endpoint& e) const noexcept {
        return std::hash<uint64_t>{}((static_cast<uint64_t>(e.ip) << 16) | e.port);
    }
};

struct ConnEntry {
    Endpoint origRemote;
    uint32_t nicIfIdx = 0; // egress NIC for outbound packets of this flow; filled in on first NETWORK capture
    std::chrono::steady_clock::time_point lastSeen;
};

class ConnTrack {
public:
    void record(const Endpoint& local, const Endpoint& origRemote);
    bool lookup(const Endpoint& local, ConnEntry& outEntry);
    void rememberNic(const Endpoint& local, uint32_t ifIdx);
    void erase(const Endpoint& local);
    void gc(std::chrono::seconds maxAge);
    size_t size();

private:
    std::mutex mu_;
    std::unordered_map<Endpoint, ConnEntry, EndpointHash> table_;
};

}

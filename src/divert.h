#pragma once

#include "conntrack.h"
#include "pidset.h"

#include <atomic>
#include <cstdint>
#include <thread>

#include <windows.h>

namespace proxycap {

struct DivertConfig {
    PidSet*   pids = nullptr;        // tracked process IDs (target + children)
    uint32_t  socks5IpNet = 0;       // excluded from interception (self-loop guard)
    uint16_t  tcpProxyPort = 0;      // local TCP listener (TCP rewrite target)
    uint16_t  dnsProxyPort = 0;      // local UDP DNS listener (UDP/53 rewrite target); 0 disables UDP/53
    ConnTrack* tcpTrack = nullptr;
    ConnTrack* udpTrack = nullptr;   // UDP conntrack; required when dnsProxyPort != 0
};

class DivertEngine {
public:
    bool start(const DivertConfig& cfg);
    void stop();

private:
    void socketLoop();
    void networkLoop();

    DivertConfig cfg_{};
    HANDLE socketH_  = INVALID_HANDLE_VALUE;
    HANDLE networkH_ = INVALID_HANDLE_VALUE;
    std::thread socketThread_;
    std::thread networkThread_;
    std::atomic<bool> running_{false};
};

}

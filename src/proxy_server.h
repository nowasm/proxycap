#pragma once

#include "conntrack.h"
#include "socks5.h"

#include <atomic>
#include <thread>

#include <winsock2.h>

namespace proxycap {

// Listens on 127.0.0.1:<ephemeral>. WinDivert redirects target-app TCP traffic
// to this port; we then look up the original remote in ConnTrack and bridge
// the connection through the configured SOCKS5 server.
class ProxyServer {
public:
    bool start(ConnTrack* tracker, const Socks5Config& cfg);
    void stop();

    uint16_t port() const { return port_; }

private:
    void acceptLoop();
    static void bridge(SOCKET from, SOCKET to);

    SOCKET listen_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::thread thread_;
    std::atomic<bool> running_{false};
    ConnTrack* tracker_ = nullptr;
    Socks5Config cfg_;
};

}

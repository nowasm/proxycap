#pragma once

#include "socks5.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>

namespace proxycap {

// Local UDP listener on 127.0.0.1:<ephemeral> that receives redirected DNS
// queries from tracked apps. For each query it opens a TCP connection to the
// configured upstream DNS server via the SOCKS5 proxy and uses DNS-over-TCP
// (RFC 1035 §4.2.2: 2-byte length prefix), then sends the response back via
// UDP to the original requester.
class DnsProxy {
public:
    // upstream: "host:port" of a recursive DNS server reachable via the SOCKS5
    // proxy. Default is 8.8.8.8:53.
    bool start(const Socks5Config& socks, const std::string& upstream);
    void stop();

    uint16_t port() const { return port_; }

private:
    void loop();
    void handleQuery(SOCKET listenSock,
                     const sockaddr_in& from,
                     const std::vector<uint8_t>& query);

    SOCKET listen_ = INVALID_SOCKET;
    uint16_t port_ = 0;
    std::thread thread_;
    std::atomic<bool> running_{false};
    Socks5Config socks_;
    std::string upstreamHost_;
    uint16_t upstreamPort_ = 53;
};

}

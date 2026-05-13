#pragma once

#include <cstdint>
#include <string>

#include <winsock2.h>

namespace proxycap {

struct Socks5Config {
    std::string host;        // SOCKS5 server hostname or IPv4 literal
    uint16_t    port = 0;    // 0 = unset (so layered config can override correctly)
    std::string user;        // empty = no-auth only
    std::string pass;
};

// Open TCP to the SOCKS5 server, perform greeting + optional user/pass auth,
// then send a CONNECT request for the IPv4 target (both args in network byte order).
// Returns a connected socket ready for application data, or INVALID_SOCKET on failure.
SOCKET socks5Connect(const Socks5Config& cfg, uint32_t dstIpNetOrder, uint16_t dstPortNetOrder);

}

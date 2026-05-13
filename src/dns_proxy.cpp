#include "dns_proxy.h"
#include "log.h"

#include <ws2tcpip.h>

#include <cstdlib>
#include <cstring>

namespace proxycap {

static bool splitHostPort(const std::string& s, std::string& host, uint16_t& port) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos) {
        host = s;
        port = 53;
        return !host.empty();
    }
    host = s.substr(0, pos);
    int p = std::atoi(s.substr(pos + 1).c_str());
    if (p <= 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
    return true;
}

bool DnsProxy::start(const Socks5Config& socks, const std::string& upstream) {
    socks_ = socks;
    if (!splitHostPort(upstream, upstreamHost_, upstreamPort_)) {
        LOG_ERR("dns: invalid upstream '%s'", upstream.c_str());
        return false;
    }

    listen_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (listen_ == INVALID_SOCKET) {
        LOG_ERR("dns: socket failed: %d", WSAGetLastError());
        return false;
    }

    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = 0;
    if (::bind(listen_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        LOG_ERR("dns: bind failed: %d", WSAGetLastError());
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
        return false;
    }
    int alen = sizeof(a);
    if (::getsockname(listen_, reinterpret_cast<sockaddr*>(&a), &alen) != 0) {
        LOG_ERR("dns: getsockname failed: %d", WSAGetLastError());
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
        return false;
    }
    port_ = ntohs(a.sin_port);

    running_ = true;
    thread_ = std::thread([this] { loop(); });
    LOG_INF("dns: listening on UDP *:%u, upstream %s:%u (via SOCKS5)",
            port_, upstreamHost_.c_str(), upstreamPort_);
    return true;
}

void DnsProxy::stop() {
    running_ = false;
    if (listen_ != INVALID_SOCKET) {
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
    }
    if (thread_.joinable()) thread_.join();
}

void DnsProxy::loop() {
    while (running_) {
        std::vector<uint8_t> buf(2048);
        sockaddr_in from{};
        int flen = sizeof(from);
        int n = ::recvfrom(listen_, reinterpret_cast<char*>(buf.data()),
                           static_cast<int>(buf.size()), 0,
                           reinterpret_cast<sockaddr*>(&from), &flen);
        if (n <= 0) {
            if (running_) LOG_DBG("dns: recvfrom returned %d (err=%d)", n, WSAGetLastError());
            break;
        }
        buf.resize(static_cast<size_t>(n));

        // Handle each query on a detached thread: DNS-over-TCP-via-SOCKS5 can
        // take hundreds of ms and we must not block the listener.
        sockaddr_in fromCopy = from;
        std::vector<uint8_t> query = std::move(buf);
        SOCKET listenSock = listen_;
        std::thread([this, listenSock, fromCopy, q = std::move(query)]() mutable {
            handleQuery(listenSock, fromCopy, q);
        }).detach();
    }
}

void DnsProxy::handleQuery(SOCKET listenSock,
                           const sockaddr_in& from,
                           const std::vector<uint8_t>& query) {
    if (query.size() < 12) return; // DNS header is 12 bytes

    SOCKET upstream = socks5Connect(socks_,
                                    [&]() {
                                        // Resolve upstream host to IPv4.
                                        addrinfo hints{};
                                        hints.ai_family = AF_INET;
                                        hints.ai_socktype = SOCK_STREAM;
                                        addrinfo* res = nullptr;
                                        char ps[16];
                                        std::snprintf(ps, sizeof(ps), "%u", upstreamPort_);
                                        if (getaddrinfo(upstreamHost_.c_str(), ps, &hints, &res) != 0 || !res) {
                                            return uint32_t{0};
                                        }
                                        uint32_t ip = reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr.s_addr;
                                        freeaddrinfo(res);
                                        return ip;
                                    }(),
                                    htons(upstreamPort_));
    if (upstream == INVALID_SOCKET) {
        LOG_WRN("dns: SOCKS5 connect to upstream failed");
        return;
    }

    // DNS-over-TCP: 2-byte big-endian length + DNS message.
    const uint16_t qlen = static_cast<uint16_t>(query.size());
    uint8_t header[2] = { static_cast<uint8_t>(qlen >> 8), static_cast<uint8_t>(qlen & 0xff) };
    if (::send(upstream, reinterpret_cast<const char*>(header), 2, 0) != 2 ||
        ::send(upstream, reinterpret_cast<const char*>(query.data()),
               static_cast<int>(query.size()), 0) != static_cast<int>(query.size())) {
        LOG_WRN("dns: send to upstream failed: %d", WSAGetLastError());
        ::closesocket(upstream);
        return;
    }

    // Read response length.
    uint8_t lenBuf[2];
    int got = 0;
    while (got < 2) {
        int n = ::recv(upstream, reinterpret_cast<char*>(lenBuf) + got, 2 - got, 0);
        if (n <= 0) { ::closesocket(upstream); return; }
        got += n;
    }
    const uint16_t rlen = (static_cast<uint16_t>(lenBuf[0]) << 8) | lenBuf[1];
    if (rlen == 0 || rlen > 65535) { ::closesocket(upstream); return; }
    std::vector<uint8_t> resp(rlen);
    got = 0;
    while (got < rlen) {
        int n = ::recv(upstream, reinterpret_cast<char*>(resp.data()) + got,
                       static_cast<int>(rlen - got), 0);
        if (n <= 0) { ::closesocket(upstream); return; }
        got += n;
    }
    ::closesocket(upstream);

    // Send response back to the original requester via UDP.
    if (::sendto(listenSock, reinterpret_cast<const char*>(resp.data()),
                 static_cast<int>(resp.size()), 0,
                 reinterpret_cast<const sockaddr*>(&from), sizeof(from)) < 0) {
        LOG_WRN("dns: sendto requester failed: %d", WSAGetLastError());
    }
}

}

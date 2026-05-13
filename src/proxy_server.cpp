#include "proxy_server.h"
#include "log.h"

#include <ws2tcpip.h>

namespace proxycap {

bool ProxyServer::start(ConnTrack* tracker, const Socks5Config& cfg) {
    tracker_ = tracker;
    cfg_ = cfg;

    listen_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_ == INVALID_SOCKET) {
        LOG_ERR("proxy: socket() failed: %d", WSAGetLastError());
        return false;
    }

    BOOL yes = TRUE;
    ::setsockopt(listen_, SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char*>(&yes), sizeof(yes));

    sockaddr_in a{};
    a.sin_family = AF_INET;
    // Bind to all interfaces so packets rewritten to the host's NIC IP also
    // hit us. Listener accepts only flows whose peer is in conntrack, so
    // outside connections from the LAN to this ephemeral port are dropped.
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = 0; // let the OS pick a free port
    if (::bind(listen_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        LOG_ERR("proxy: bind failed: %d", WSAGetLastError());
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
        return false;
    }

    int alen = sizeof(a);
    if (::getsockname(listen_, reinterpret_cast<sockaddr*>(&a), &alen) != 0) {
        LOG_ERR("proxy: getsockname failed: %d", WSAGetLastError());
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
        return false;
    }
    port_ = ntohs(a.sin_port);

    if (::listen(listen_, SOMAXCONN) != 0) {
        LOG_ERR("proxy: listen failed: %d", WSAGetLastError());
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
        return false;
    }

    running_ = true;
    thread_ = std::thread([this] { acceptLoop(); });
    LOG_INF("proxy: listening on 127.0.0.1:%u", port_);
    return true;
}

void ProxyServer::stop() {
    running_ = false;
    if (listen_ != INVALID_SOCKET) {
        ::closesocket(listen_);
        listen_ = INVALID_SOCKET;
    }
    if (thread_.joinable()) thread_.join();
}

void ProxyServer::acceptLoop() {
    while (running_) {
        sockaddr_in peer{};
        int plen = sizeof(peer);
        SOCKET c = ::accept(listen_, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (c == INVALID_SOCKET) {
            if (running_) LOG_WRN("proxy: accept failed: %d", WSAGetLastError());
            break;
        }

        Endpoint key{peer.sin_addr.s_addr, peer.sin_port};
        ConnEntry entry{};
        if (!tracker_->lookup(key, entry)) {
            LOG_WRN("proxy: no conntrack entry for %u.%u.%u.%u:%u — dropping",
                    (key.ip)       & 0xff,
                    (key.ip >>  8) & 0xff,
                    (key.ip >> 16) & 0xff,
                    (key.ip >> 24) & 0xff,
                    ntohs(key.port));
            ::closesocket(c);
            continue;
        }

        Endpoint orig = entry.origRemote;
        LOG_INF("bridge %u.%u.%u.%u:%u -> SOCKS5 -> %u.%u.%u.%u:%u",
                (key.ip)       & 0xff,
                (key.ip >>  8) & 0xff,
                (key.ip >> 16) & 0xff,
                (key.ip >> 24) & 0xff,
                ntohs(key.port),
                (orig.ip)       & 0xff,
                (orig.ip >>  8) & 0xff,
                (orig.ip >> 16) & 0xff,
                (orig.ip >> 24) & 0xff,
                ntohs(orig.port));

        std::thread([this, c, orig]() {
            SOCKET upstream = socks5Connect(cfg_, orig.ip, orig.port);
            if (upstream == INVALID_SOCKET) {
                ::closesocket(c);
                return;
            }
            // Two half-duplex pumps. One in the current thread, one in a helper.
            std::thread up([c, upstream]() { bridge(c, upstream); });
            bridge(upstream, c);
            up.join();
            ::closesocket(c);
            ::closesocket(upstream);
        }).detach();
    }
}

void ProxyServer::bridge(SOCKET from, SOCKET to) {
    char buf[16 * 1024];
    while (true) {
        int n = ::recv(from, buf, sizeof(buf), 0);
        if (n <= 0) break;
        const char* p = buf;
        int left = n;
        while (left > 0) {
            int sent = ::send(to, p, left, 0);
            if (sent <= 0) {
                ::shutdown(to, SD_SEND);
                return;
            }
            p += sent;
            left -= sent;
        }
    }
    ::shutdown(to, SD_SEND);
}

}

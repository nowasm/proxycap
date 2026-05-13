#include "socks5.h"
#include "log.h"

#include <ws2tcpip.h>
#include <cstdio>
#include <cstring>
#include <vector>

namespace proxycap {

static bool sendAll(SOCKET s, const void* data, int len) {
    const char* p = static_cast<const char*>(data);
    while (len > 0) {
        int n = ::send(s, p, len, 0);
        if (n <= 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

static bool recvAll(SOCKET s, void* data, int len) {
    char* p = static_cast<char*>(data);
    while (len > 0) {
        int n = ::recv(s, p, len, 0);
        if (n <= 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

static SOCKET dialTcp(const std::string& host, uint16_t port) {
    addrinfo hints{};
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portStr[16];
    std::snprintf(portStr, sizeof(portStr), "%u", static_cast<unsigned>(port));

    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portStr, &hints, &res) != 0 || !res) {
        return INVALID_SOCKET;
    }
    SOCKET s = ::socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        return INVALID_SOCKET;
    }
    if (::connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0) {
        ::closesocket(s);
        freeaddrinfo(res);
        return INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return s;
}

SOCKET socks5Connect(const Socks5Config& cfg, uint32_t dstIpNetOrder, uint16_t dstPortNetOrder) {
    SOCKET s = dialTcp(cfg.host, cfg.port);
    if (s == INVALID_SOCKET) {
        LOG_ERR("socks5: failed to dial %s:%u (%d)",
                cfg.host.c_str(), cfg.port, WSAGetLastError());
        return INVALID_SOCKET;
    }

    const bool useAuth = !cfg.user.empty();

    // Greeting: VER, NMETHODS, METHODS[]
    uint8_t greet[4];
    greet[0] = 0x05;
    if (useAuth) {
        greet[1] = 0x02;
        greet[2] = 0x00; // NO AUTH
        greet[3] = 0x02; // USER/PASS
    } else {
        greet[1] = 0x01;
        greet[2] = 0x00;
    }
    const int greetLen = useAuth ? 4 : 3;
    if (!sendAll(s, greet, greetLen)) { ::closesocket(s); return INVALID_SOCKET; }

    uint8_t methodResp[2];
    if (!recvAll(s, methodResp, 2) || methodResp[0] != 0x05) {
        LOG_ERR("socks5: bad greeting response");
        ::closesocket(s);
        return INVALID_SOCKET;
    }

    if (methodResp[1] == 0x02) {
        if (!useAuth) {
            LOG_ERR("socks5: server selected user/pass but no credentials configured");
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        if (cfg.user.size() > 255 || cfg.pass.size() > 255) {
            LOG_ERR("socks5: credentials too long");
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        std::vector<uint8_t> auth;
        auth.reserve(3 + cfg.user.size() + cfg.pass.size());
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(cfg.user.size()));
        auth.insert(auth.end(), cfg.user.begin(), cfg.user.end());
        auth.push_back(static_cast<uint8_t>(cfg.pass.size()));
        auth.insert(auth.end(), cfg.pass.begin(), cfg.pass.end());
        if (!sendAll(s, auth.data(), static_cast<int>(auth.size()))) {
            ::closesocket(s);
            return INVALID_SOCKET;
        }
        uint8_t authResp[2];
        if (!recvAll(s, authResp, 2) || authResp[1] != 0x00) {
            LOG_ERR("socks5: authentication rejected");
            ::closesocket(s);
            return INVALID_SOCKET;
        }
    } else if (methodResp[1] != 0x00) {
        LOG_ERR("socks5: server demanded unsupported method 0x%02x", methodResp[1]);
        ::closesocket(s);
        return INVALID_SOCKET;
    }

    // CONNECT: VER=5, CMD=1, RSV=0, ATYP=1 (IPv4), DST.ADDR (4), DST.PORT (2)
    uint8_t req[10];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;
    std::memcpy(req + 4, &dstIpNetOrder, 4);
    std::memcpy(req + 8, &dstPortNetOrder, 2);
    if (!sendAll(s, req, sizeof(req))) {
        ::closesocket(s);
        return INVALID_SOCKET;
    }

    uint8_t rep[4];
    if (!recvAll(s, rep, 4)) {
        ::closesocket(s);
        return INVALID_SOCKET;
    }
    if (rep[0] != 0x05 || rep[1] != 0x00) {
        LOG_WRN("socks5: CONNECT refused, rep=0x%02x", rep[1]);
        ::closesocket(s);
        return INVALID_SOCKET;
    }

    // Drain the BND.ADDR + BND.PORT we don't need.
    int skip = 0;
    switch (rep[3]) {
        case 0x01: skip = 4; break;
        case 0x04: skip = 16; break;
        case 0x03: {
            uint8_t domLen = 0;
            if (!recvAll(s, &domLen, 1)) { ::closesocket(s); return INVALID_SOCKET; }
            skip = domLen;
            break;
        }
        default:
            LOG_WRN("socks5: unexpected ATYP 0x%02x in reply", rep[3]);
            ::closesocket(s);
            return INVALID_SOCKET;
    }
    std::vector<uint8_t> trash(static_cast<size_t>(skip) + 2);
    if (!recvAll(s, trash.data(), static_cast<int>(trash.size()))) {
        ::closesocket(s);
        return INVALID_SOCKET;
    }

    return s;
}

}

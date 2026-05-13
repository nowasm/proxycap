#include "divert.h"
#include "log.h"

#include <windivert.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <cstdio>
#include <vector>

namespace proxycap {

static constexpr uint32_t LOOPBACK_NET = 0x0100007Fu; // 127.0.0.1 in network byte order

static bool isLoopbackV4(uint32_t ipNet) {
    return (ipNet & 0xFFu) == 0x7Fu;
}

// Resolve PID for a UDP local endpoint by scanning the kernel's UDP table.
// Inputs in network byte order. Returns 0 if not found.
static DWORD findUdpOwnerPid(uint32_t srcIpNet, uint16_t srcPortNet) {
    DWORD size = 0;
    GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (size == 0) return 0;
    std::vector<uint8_t> buf(size);
    if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) {
        return 0;
    }
    auto* table = reinterpret_cast<PMIB_UDPTABLE_OWNER_PID>(buf.data());
    DWORD wildcardPid = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        const uint16_t rowPort = static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu);
        if (rowPort != srcPortNet) continue;
        if (row.dwLocalAddr == srcIpNet) return row.dwOwningPid;
        if (row.dwLocalAddr == 0) wildcardPid = row.dwOwningPid; // bound to 0.0.0.0
    }
    return wildcardPid;
}

bool DivertEngine::start(const DivertConfig& cfg) {
    cfg_ = cfg;

    // SOCKET layer: capture ALL CONNECT events; we filter by PidSet in handler.
    // Widening the filter is needed because child processes spawned at runtime
    // can't be enumerated in the filter string.
    //
    // Priority 10000: high enough to win against third-party traffic shapers
    // (UU加速器 and similar WinDivert-based tools — empirically priority 1000
    // was NOT enough on 2026-05-13). Low enough to stay out of the way of
    // system security software that may sit near WINDIVERT_PRIORITY_HIGHEST.
    socketH_ = WinDivertOpen("event == CONNECT", WINDIVERT_LAYER_SOCKET, 10000,
                             WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (socketH_ == INVALID_HANDLE_VALUE) {
        LOG_ERR("WinDivertOpen(SOCKET) failed: %lu", GetLastError());
        return false;
    }

    char networkFilter[256];
    if (cfg_.dnsProxyPort != 0) {
        // Catch outbound UDP/53 (queries from tracked apps) AND outbound UDP
        // from our DNS proxy port (the responses we send back) so we can
        // rewrite their source back to the apparent DNS server.
        std::snprintf(networkFilter, sizeof(networkFilter),
                      "outbound and ip and (tcp or (udp and (udp.DstPort == 53 or udp.SrcPort == %u)))",
                      cfg_.dnsProxyPort);
    } else {
        std::snprintf(networkFilter, sizeof(networkFilter), "outbound and ip and tcp");
    }
    // See priority rationale on the SOCKET handle above. The NETWORK handle is
    // the one that *actually* matters for redirection — if a competitor like
    // UU加速器 outranks us here, our app's outbound packets get consumed by
    // it before we ever see them and the proxy silently no-ops.
    networkH_ = WinDivertOpen(networkFilter, WINDIVERT_LAYER_NETWORK, 10000, 0);
    if (networkH_ == INVALID_HANDLE_VALUE) {
        LOG_ERR("WinDivertOpen(NETWORK) failed: %lu", GetLastError());
        WinDivertClose(socketH_);
        socketH_ = INVALID_HANDLE_VALUE;
        return false;
    }

    running_ = true;
    socketThread_  = std::thread([this] { socketLoop();  });
    networkThread_ = std::thread([this] { networkLoop(); });
    return true;
}

void DivertEngine::stop() {
    running_ = false;
    if (socketH_  != INVALID_HANDLE_VALUE) WinDivertShutdown(socketH_,  WINDIVERT_SHUTDOWN_BOTH);
    if (networkH_ != INVALID_HANDLE_VALUE) WinDivertShutdown(networkH_, WINDIVERT_SHUTDOWN_BOTH);
    if (socketThread_.joinable())  socketThread_.join();
    if (networkThread_.joinable()) networkThread_.join();
    if (socketH_  != INVALID_HANDLE_VALUE) { WinDivertClose(socketH_);  socketH_  = INVALID_HANDLE_VALUE; }
    if (networkH_ != INVALID_HANDLE_VALUE) { WinDivertClose(networkH_); networkH_ = INVALID_HANDLE_VALUE; }
}

void DivertEngine::socketLoop() {
    WINDIVERT_ADDRESS addr;
    while (running_) {
        if (!WinDivertRecv(socketH_, nullptr, 0, nullptr, &addr)) {
            if (running_) LOG_DBG("socket recv exited: %lu", GetLastError());
            break;
        }
        if (addr.Event != WINDIVERT_EVENT_SOCKET_CONNECT) continue;
        if (addr.IPv6) continue;
        if (!cfg_.pids->contains(addr.Socket.ProcessId)) continue;

        Endpoint local{
            htonl(addr.Socket.LocalAddr[0]),
            htons(addr.Socket.LocalPort)
        };
        Endpoint remote{
            htonl(addr.Socket.RemoteAddr[0]),
            htons(addr.Socket.RemotePort)
        };

        if (isLoopbackV4(remote.ip)) continue;
        if (remote.ip == cfg_.socks5IpNet) continue;

        cfg_.tcpTrack->record(local, remote);
        LOG_DBG("track tcp pid=%lu %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
                addr.Socket.ProcessId,
                (local.ip)       & 0xff,
                (local.ip >>  8) & 0xff,
                (local.ip >> 16) & 0xff,
                (local.ip >> 24) & 0xff,
                ntohs(local.port),
                (remote.ip)       & 0xff,
                (remote.ip >>  8) & 0xff,
                (remote.ip >> 16) & 0xff,
                (remote.ip >> 24) & 0xff,
                ntohs(remote.port));
    }
}

void DivertEngine::networkLoop() {
    constexpr UINT BUF_LEN = WINDIVERT_MTU_MAX;
    std::vector<uint8_t> packetBuf(BUF_LEN);
    uint8_t* packet = packetBuf.data();
    WINDIVERT_ADDRESS addr;
    UINT packetLen = 0;

    const uint16_t tcpProxyPortNet = htons(cfg_.tcpProxyPort);
    const uint16_t dnsProxyPortNet = htons(cfg_.dnsProxyPort);

    while (running_) {
        if (!WinDivertRecv(networkH_, packet, BUF_LEN, &packetLen, &addr)) {
            if (running_) LOG_DBG("network recv exited: %lu", GetLastError());
            break;
        }

        PWINDIVERT_IPHDR  ipHdr  = nullptr;
        PWINDIVERT_TCPHDR tcpHdr = nullptr;
        PWINDIVERT_UDPHDR udpHdr = nullptr;
        WinDivertHelperParsePacket(packet, packetLen,
                                   &ipHdr, nullptr,
                                   nullptr, nullptr, nullptr,
                                   &tcpHdr, &udpHdr,
                                   nullptr, nullptr, nullptr, nullptr);
        if (!ipHdr) {
            WinDivertSend(networkH_, packet, packetLen, nullptr, &addr);
            continue;
        }

        // ===== TCP path =====
        if (tcpHdr) {
            const Endpoint src{ipHdr->SrcAddr, tcpHdr->SrcPort};
            const Endpoint dst{ipHdr->DstAddr, tcpHdr->DstPort};

            ConnEntry entry{};
            const bool srcTracked = cfg_.tcpTrack->lookup(src, entry);
            if (srcTracked
                && dst.ip == entry.origRemote.ip
                && dst.port == entry.origRemote.port) {

                if (entry.nicIfIdx == 0) {
                    cfg_.tcpTrack->rememberNic(src, addr.Network.IfIdx);
                }
                ipHdr->DstAddr  = src.ip;
                tcpHdr->DstPort = tcpProxyPortNet;
                WinDivertHelperCalcChecksums(packet, packetLen, &addr, 0);
                if (!WinDivertSend(networkH_, packet, packetLen, nullptr, &addr)) {
                    LOG_WRN("TCP-A send failed: %lu", GetLastError());
                }
                continue;
            }
            if (tcpHdr->SrcPort == tcpProxyPortNet) {
                ConnEntry dstEntry{};
                if (cfg_.tcpTrack->lookup(dst, dstEntry)) {
                    ipHdr->SrcAddr  = dstEntry.origRemote.ip;
                    tcpHdr->SrcPort = dstEntry.origRemote.port;
                    addr.Outbound = 0;
                    if (dstEntry.nicIfIdx != 0) {
                        addr.Network.IfIdx = dstEntry.nicIfIdx;
                        addr.Network.SubIfIdx = 0;
                    }
                    WinDivertHelperCalcChecksums(packet, packetLen, &addr, 0);
                    if (!WinDivertSend(networkH_, packet, packetLen, nullptr, &addr)) {
                        LOG_WRN("TCP-B send failed: %lu", GetLastError());
                    }
                    continue;
                }
            }
        }

        // ===== UDP/53 path (DNS) =====
        if (udpHdr && cfg_.dnsProxyPort != 0 && cfg_.udpTrack) {
            const Endpoint src{ipHdr->SrcAddr, udpHdr->SrcPort};
            const Endpoint dst{ipHdr->DstAddr, udpHdr->DstPort};

            // (B) return path: from our DNS proxy back to the app.
            if (udpHdr->SrcPort == dnsProxyPortNet) {
                ConnEntry dstEntry{};
                if (cfg_.udpTrack->lookup(dst, dstEntry)) {
                    LOG_DBG("udp return dst=%u.%u.%u.%u:%u -> rewrite src to %u.%u.%u.%u:%u",
                        (dst.ip)&0xff,(dst.ip>>8)&0xff,(dst.ip>>16)&0xff,(dst.ip>>24)&0xff, ntohs(dst.port),
                        (dstEntry.origRemote.ip)&0xff,(dstEntry.origRemote.ip>>8)&0xff,
                        (dstEntry.origRemote.ip>>16)&0xff,(dstEntry.origRemote.ip>>24)&0xff,
                        ntohs(dstEntry.origRemote.port));
                    ipHdr->SrcAddr  = dstEntry.origRemote.ip;
                    udpHdr->SrcPort = dstEntry.origRemote.port;
                    addr.Outbound = 0;
                    if (dstEntry.nicIfIdx != 0) {
                        addr.Network.IfIdx = dstEntry.nicIfIdx;
                        addr.Network.SubIfIdx = 0;
                    }
                    WinDivertHelperCalcChecksums(packet, packetLen, &addr, 0);
                    if (!WinDivertSend(networkH_, packet, packetLen, nullptr, &addr)) {
                        LOG_WRN("UDP-B send failed: %lu", GetLastError());
                    }
                    continue;
                }
            }

            // (A) outbound DNS query from a tracked process.
            if (udpHdr->DstPort == htons(53)) {
                // Cheap check first: existing conntrack entry?
                ConnEntry entry{};
                bool tracked = cfg_.udpTrack->lookup(src, entry);
                if (!tracked) {
                    // First sighting of this UDP local endpoint: confirm PID via
                    // kernel UDP table. This is rare (once per resolver port).
                    DWORD pid = findUdpOwnerPid(src.ip, src.port);
                    if (pid != 0 && cfg_.pids->contains(pid)) {
                        cfg_.udpTrack->record(src, dst);
                        entry.origRemote = dst;
                        entry.nicIfIdx = 0;
                        tracked = true;
                        LOG_DBG("track udp pid=%lu %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
                                pid,
                                (src.ip)       & 0xff,
                                (src.ip >>  8) & 0xff,
                                (src.ip >> 16) & 0xff,
                                (src.ip >> 24) & 0xff,
                                ntohs(src.port),
                                (dst.ip)       & 0xff,
                                (dst.ip >>  8) & 0xff,
                                (dst.ip >> 16) & 0xff,
                                (dst.ip >> 24) & 0xff,
                                ntohs(dst.port));
                    }
                }
                if (tracked
                    && dst.ip == entry.origRemote.ip
                    && dst.port == entry.origRemote.port) {

                    if (entry.nicIfIdx == 0) {
                        cfg_.udpTrack->rememberNic(src, addr.Network.IfIdx);
                    }
                    ipHdr->DstAddr  = src.ip;
                    udpHdr->DstPort = dnsProxyPortNet;
                    WinDivertHelperCalcChecksums(packet, packetLen, &addr, 0);
                    if (!WinDivertSend(networkH_, packet, packetLen, nullptr, &addr)) {
                        LOG_WRN("UDP-A send failed: %lu", GetLastError());
                    }
                    continue;
                }
            }
        }

        // Pass-through
        if (!WinDivertSend(networkH_, packet, packetLen, nullptr, &addr)) {
            LOG_DBG("passthrough send failed: %lu", GetLastError());
        }
    }
}

}

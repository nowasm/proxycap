#include "config.h"
#include "conntrack.h"
#include "divert.h"
#include "dns_proxy.h"
#include "launcher.h"
#include "log.h"
#include "pidset.h"
#include "proxy_server.h"
#include "socks5.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <string>

namespace proxycap {

struct CliArgs {
    Socks5Config socks;
    std::string  dnsUpstream;
    bool         dnsEnabled = true;     // --no-dns disables UDP/53 hijack
    std::wstring launchCmd;
    std::wstring logPath;
    std::string  profileName;           // --profile NAME
    std::wstring configPath;            // --config PATH
    bool ok = false;
};

static void printUsage() {
    std::fprintf(stderr,
        "proxycap - per-process SOCKS5 redirector (WinDivert)\n"
        "\n"
        "Usage:\n"
        "  proxycap.exe [--profile <name>] [--config <ini>]\n"
        "               [--proxy <host:port>] [--auth <user:pass>]\n"
        "               [--dns-upstream <host:port>] [--no-dns]\n"
        "               [--log <file>] [-v]\n"
        "               --launch <program> [args...]\n"
        "\n"
        "Profiles are loaded from the INI file (CLI flags override). Search order:\n"
        "  1. --config <path>\n"
        "  2. %%APPDATA%%\\proxycap\\config.ini\n"
        "  3. <exe dir>\\config.ini\n"
        "\n"
        "Example config.ini:\n"
        "  [default]\n"
        "  proxy = 1.2.3.4:1080\n"
        "  auth = alice:secret\n"
        "  dns_upstream = 8.8.8.8:53\n"
        "\n"
        "Run as Administrator. WinDivert.dll + WinDivert64.sys must be next to the exe.\n");
}

static std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        s.data(), n, nullptr, nullptr);
    return s;
}

static CliArgs parseArgs(int argc, wchar_t** argv) {
    CliArgs r;
    int i = 1;
    while (i < argc) {
        std::wstring k = argv[i];
        if (k == L"--proxy" && i + 1 < argc) {
            std::wstring v = argv[++i];
            auto pos = v.find(L':');
            if (pos == std::wstring::npos) return r;
            r.socks.host = wideToUtf8(v.substr(0, pos));
            r.socks.port = static_cast<uint16_t>(_wtoi(v.substr(pos + 1).c_str()));
        } else if (k == L"--auth" && i + 1 < argc) {
            std::wstring v = argv[++i];
            auto pos = v.find(L':');
            if (pos == std::wstring::npos) return r;
            r.socks.user = wideToUtf8(v.substr(0, pos));
            r.socks.pass = wideToUtf8(v.substr(pos + 1));
        } else if (k == L"--profile" && i + 1 < argc) {
            r.profileName = wideToUtf8(argv[++i]);
        } else if (k == L"--config" && i + 1 < argc) {
            r.configPath = argv[++i];
        } else if (k == L"--dns-upstream" && i + 1 < argc) {
            r.dnsUpstream = wideToUtf8(argv[++i]);
        } else if (k == L"--no-dns") {
            r.dnsEnabled = false;
        } else if (k == L"--log" && i + 1 < argc) {
            r.logPath = argv[++i];
        } else if (k == L"--launch" && i + 1 < argc) {
            std::wstring cmd;
            for (int j = i + 1; j < argc; ++j) {
                if (j > i + 1) cmd += L' ';
                std::wstring a = argv[j];
                if (a.find(L' ') != std::wstring::npos) {
                    cmd += L'"';
                    cmd += a;
                    cmd += L'"';
                } else {
                    cmd += a;
                }
            }
            r.launchCmd = cmd;
            i = argc;
        } else if (k == L"-v" || k == L"--verbose") {
            g_logLevel = LogLevel::Debug;
        } else if (k == L"-h" || k == L"--help") {
            return r;
        } else {
            LOG_ERR("unknown argument: %ls", k.c_str());
            return r;
        }
        ++i;
    }
    if (r.launchCmd.empty()) return r;
    r.ok = true;
    return r;
}

static bool isAdmin() {
    BOOL admin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &admin);
        FreeSid(adminGroup);
    }
    return admin == TRUE;
}

static bool resolveSocksHost(const std::string& host, uint32_t& outIpNet) {
    addrinfo hints{};
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return false;
    outIpNet = reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr.s_addr;
    freeaddrinfo(res);
    return true;
}

}

int wmain(int argc, wchar_t** argv) {
    using namespace proxycap;

    CliArgs args = parseArgs(argc, argv);
    if (!args.ok) {
        printUsage();
        return 1;
    }

    if (!args.logPath.empty()) {
        FILE* f = nullptr;
        if (_wfreopen_s(&f, args.logPath.c_str(), L"w", stderr) != 0) {
            std::fprintf(stderr, "Failed to open log file\n");
        }
    }

    // Layered config: profile (if requested) -> CLI overrides.
    if (!args.profileName.empty() || !args.configPath.empty()) {
        Profile prof;
        std::string err;
        std::string name = args.profileName.empty() ? "default" : args.profileName;
        if (loadProfile(args.configPath, name, prof, err)) {
            if (args.socks.host.empty()) args.socks.host = prof.socks.host;
            if (args.socks.port == 0)    args.socks.port = prof.socks.port;
            if (args.socks.user.empty()) args.socks.user = prof.socks.user;
            if (args.socks.pass.empty()) args.socks.pass = prof.socks.pass;
            if (args.dnsUpstream.empty()) args.dnsUpstream = prof.dnsUpstream;
        } else {
            LOG_WRN("config: %s", err.c_str());
        }
    }
    if (args.dnsUpstream.empty()) args.dnsUpstream = "8.8.8.8:53";

    if (args.socks.host.empty() || args.socks.port == 0) {
        LOG_ERR("SOCKS5 proxy not configured (use --proxy or --profile)");
        printUsage();
        return 1;
    }

    if (!isAdmin()) {
        LOG_ERR("Administrator privileges required (WinDivert loads a kernel driver).");
        return 1;
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        LOG_ERR("WSAStartup failed");
        return 1;
    }

    uint32_t socksIpNet = 0;
    if (!resolveSocksHost(args.socks.host, socksIpNet)) {
        LOG_ERR("Failed to resolve SOCKS5 host '%s'", args.socks.host.c_str());
        WSACleanup();
        return 1;
    }

    LaunchResult lr;
    if (!launchSuspended(args.launchCmd, lr)) {
        WSACleanup();
        return 1;
    }
    LOG_INF("launched target pid=%lu (suspended)", lr.pid);

    PidSet pids;
    JobWatcher jw;
    if (!jw.start(lr, &pids)) {
        LOG_ERR("job watcher failed to start");
        TerminateProcess(lr.process, 1);
        closeLaunch(lr);
        WSACleanup();
        return 1;
    }

    ConnTrack tcpTrack;
    ConnTrack udpTrack;

    ProxyServer proxy;
    if (!proxy.start(&tcpTrack, args.socks)) {
        LOG_ERR("local TCP proxy server failed to start");
        jw.stop();
        TerminateProcess(lr.process, 1);
        closeLaunch(lr);
        WSACleanup();
        return 1;
    }

    DnsProxy dns;
    uint16_t dnsPort = 0;
    if (args.dnsEnabled) {
        if (!dns.start(args.socks, args.dnsUpstream)) {
            LOG_WRN("DNS proxy failed to start, UDP/53 will leak");
        } else {
            dnsPort = dns.port();
        }
    }

    DivertConfig dcfg{};
    dcfg.pids = &pids;
    dcfg.socks5IpNet = socksIpNet;
    dcfg.tcpProxyPort = proxy.port();
    dcfg.dnsProxyPort = dnsPort;
    dcfg.tcpTrack = &tcpTrack;
    dcfg.udpTrack = &udpTrack;

    DivertEngine engine;
    if (!engine.start(dcfg)) {
        LOG_ERR("WinDivert engine failed to start");
        if (dnsPort) dns.stop();
        proxy.stop();
        jw.stop();
        TerminateProcess(lr.process, 1);
        closeLaunch(lr);
        WSACleanup();
        return 1;
    }

    LOG_INF("redirecting pid %lu (+children) via SOCKS5 %s:%u%s",
            lr.pid, args.socks.host.c_str(), args.socks.port,
            dnsPort ? " (DNS over SOCKS5)" : "");

    resumeProcess(lr);
    // The launched process may be a tiny launcher (Chrome does this) that
    // forks the real worker and exits right away. Wait until the job is fully
    // empty, not just until the original PID exits, otherwise closing the job
    // afterwards kills the still-running browser.
    DWORD exitCode = waitForExit(lr);
    LOG_INF("launcher pid %lu exited with code %lu; waiting for child processes...", lr.pid, exitCode);
    jw.waitForJobDrain();
    LOG_INF("all processes in job have exited");

    engine.stop();
    if (dnsPort) dns.stop();
    proxy.stop();
    jw.stop();
    closeLaunch(lr);
    WSACleanup();
    return static_cast<int>(exitCode);
}

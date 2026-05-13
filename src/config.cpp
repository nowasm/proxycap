#include "config.h"

#include <windows.h>
#include <shlobj.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>

namespace proxycap {

static std::wstring exeDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n == MAX_PATH) return {};
    std::wstring p(buf, n);
    auto slash = p.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    return p.substr(0, slash);
}

static std::wstring appdataPath() {
    wchar_t* p = nullptr;
    if (SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &p) != S_OK || !p) {
        if (p) CoTaskMemFree(p);
        return {};
    }
    std::wstring out = p;
    CoTaskMemFree(p);
    return out + L"\\proxycap\\config.ini";
}

static std::wstring resolveConfigPath(const std::wstring& explicitPath) {
    namespace fs = std::filesystem;
    if (!explicitPath.empty()) return explicitPath;
    auto ad = appdataPath();
    if (!ad.empty() && fs::exists(ad)) return ad;
    auto ed = exeDir();
    if (!ed.empty()) {
        auto p = ed + L"\\config.ini";
        if (fs::exists(p)) return p;
    }
    return {};
}

static std::string readKey(const std::wstring& iniPath,
                           const std::string& section,
                           const std::string& key) {
    std::wstring wSec(section.begin(), section.end());
    std::wstring wKey(key.begin(), key.end());
    wchar_t buf[1024];
    DWORD n = GetPrivateProfileStringW(wSec.c_str(), wKey.c_str(), L"",
                                       buf, _countof(buf), iniPath.c_str());
    if (n == 0) return {};
    std::wstring w(buf, n);
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)sz, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), out.data(), sz, nullptr, nullptr);
    return out;
}

static bool splitHostPort(const std::string& s, std::string& host, uint16_t& port) {
    auto pos = s.rfind(':');
    if (pos == std::string::npos) return false;
    host = s.substr(0, pos);
    int p = std::atoi(s.substr(pos + 1).c_str());
    if (p <= 0 || p > 65535) return false;
    port = static_cast<uint16_t>(p);
    return true;
}

bool loadProfile(const std::wstring& explicitPath,
                 const std::string& profileName,
                 Profile& out,
                 std::string& errOut) {
    auto path = resolveConfigPath(explicitPath);
    if (path.empty()) {
        errOut = "no config file found (looked in --config, %APPDATA%\\proxycap\\config.ini, <exe dir>\\config.ini)";
        return false;
    }

    std::string proxy = readKey(path, profileName, "proxy");
    if (proxy.empty()) {
        errOut = "profile '" + profileName + "' not found or has no 'proxy' key";
        return false;
    }
    if (!splitHostPort(proxy, out.socks.host, out.socks.port)) {
        errOut = "invalid proxy host:port in profile '" + profileName + "'";
        return false;
    }

    std::string auth = readKey(path, profileName, "auth");
    if (!auth.empty()) {
        auto pos = auth.find(':');
        if (pos == std::string::npos) {
            errOut = "invalid auth (expect user:pass) in profile '" + profileName + "'";
            return false;
        }
        out.socks.user = auth.substr(0, pos);
        out.socks.pass = auth.substr(pos + 1);
    }

    std::string dns = readKey(path, profileName, "dns_upstream");
    out.dnsUpstream = dns.empty() ? "8.8.8.8:53" : dns;

    return true;
}

}

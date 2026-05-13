#pragma once

#include "socks5.h"

#include <string>

namespace proxycap {

struct Profile {
    Socks5Config socks;
    std::string dnsUpstream;   // host:port, defaults to 8.8.8.8:53
};

// Resolves the config file path:
//   1) explicit `--config <path>` (callers pass it in)
//   2) %APPDATA%\proxycap\config.ini
//   3) <exe dir>\config.ini
// Returns true and populates `out` if the named profile is found. CLI flags
// override these values in main.cpp after loadProfile returns.
bool loadProfile(const std::wstring& explicitPath,
                 const std::string& profileName,
                 Profile& out,
                 std::string& errOut);

}

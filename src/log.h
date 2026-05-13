#pragma once

#include <cstdio>
#include <mutex>

namespace proxycap {

enum class LogLevel { Debug, Info, Warn, Error };

inline LogLevel g_logLevel = LogLevel::Info;
inline std::mutex g_logMutex;

template <typename... Args>
inline void logf(LogLevel level, const char* fmt, Args... args) {
    if (static_cast<int>(level) < static_cast<int>(g_logLevel)) return;
    const char* tag = "?";
    switch (level) {
        case LogLevel::Debug: tag = "DBG"; break;
        case LogLevel::Info:  tag = "INF"; break;
        case LogLevel::Warn:  tag = "WRN"; break;
        case LogLevel::Error: tag = "ERR"; break;
    }
    std::lock_guard<std::mutex> lk(g_logMutex);
    std::fprintf(stderr, "[%s] ", tag);
    std::fprintf(stderr, fmt, args...);
    std::fprintf(stderr, "\n");
    std::fflush(stderr);
}

#define LOG_DBG(...) ::proxycap::logf(::proxycap::LogLevel::Debug, __VA_ARGS__)
#define LOG_INF(...) ::proxycap::logf(::proxycap::LogLevel::Info,  __VA_ARGS__)
#define LOG_WRN(...) ::proxycap::logf(::proxycap::LogLevel::Warn,  __VA_ARGS__)
#define LOG_ERR(...) ::proxycap::logf(::proxycap::LogLevel::Error, __VA_ARGS__)

}

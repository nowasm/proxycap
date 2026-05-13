#pragma once

#include <cstdint>
#include <mutex>
#include <unordered_set>

#include <windows.h>

namespace proxycap {

class PidSet {
public:
    void add(DWORD pid) {
        std::lock_guard<std::mutex> lk(mu_);
        set_.insert(pid);
    }
    void remove(DWORD pid) {
        std::lock_guard<std::mutex> lk(mu_);
        set_.erase(pid);
    }
    bool contains(DWORD pid) {
        std::lock_guard<std::mutex> lk(mu_);
        return set_.count(pid) != 0;
    }
    size_t size() {
        std::lock_guard<std::mutex> lk(mu_);
        return set_.size();
    }

private:
    std::mutex mu_;
    std::unordered_set<DWORD> set_;
};

}

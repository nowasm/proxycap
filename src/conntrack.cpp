#include "conntrack.h"

namespace proxycap {

void ConnTrack::record(const Endpoint& local, const Endpoint& origRemote) {
    std::lock_guard<std::mutex> lk(mu_);
    auto& e = table_[local];
    e.origRemote = origRemote;
    e.lastSeen = std::chrono::steady_clock::now();
    // Don't reset nicIfIdx: SOCKET event may fire multiple times for retries;
    // a previously-learned NIC index stays valid.
}

bool ConnTrack::lookup(const Endpoint& local, ConnEntry& outEntry) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = table_.find(local);
    if (it == table_.end()) return false;
    it->second.lastSeen = std::chrono::steady_clock::now();
    outEntry = it->second;
    return true;
}

void ConnTrack::rememberNic(const Endpoint& local, uint32_t ifIdx) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = table_.find(local);
    if (it != table_.end()) {
        it->second.nicIfIdx = ifIdx;
    }
}

void ConnTrack::erase(const Endpoint& local) {
    std::lock_guard<std::mutex> lk(mu_);
    table_.erase(local);
}

void ConnTrack::gc(std::chrono::seconds maxAge) {
    const auto cutoff = std::chrono::steady_clock::now() - maxAge;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = table_.begin(); it != table_.end();) {
        if (it->second.lastSeen < cutoff) it = table_.erase(it);
        else ++it;
    }
}

size_t ConnTrack::size() {
    std::lock_guard<std::mutex> lk(mu_);
    return table_.size();
}

}

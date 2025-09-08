// dns_cache.cpp
#include "dns_cache.h"
#include <iostream>

using Clock = std::chrono::steady_clock;

LRUCache::LRUCache(size_t capacity) : capacity_(capacity) {}

bool LRUCache::get(const std::string &key, std::string &out_ip) {
    auto it = map_.find(key);
    if (it == map_.end()) return false;

    auto &cv = it->second->second;
    if (Clock::now() >= cv.expiry) {
        remove_node(it->second);
        map_.erase(it);
        return false;
    }

    list_.splice(list_.begin(), list_, it->second);
    out_ip = cv.ip;
    return true;
}

void LRUCache::put(const std::string &key, const std::string &ip, uint32_t ttl_seconds) {
    auto expiry = Clock::now() + std::chrono::seconds(ttl_seconds);

    auto it = map_.find(key);
    if (it != map_.end()) {
        it->second->second.ip = ip;
        it->second->second.expiry = expiry;
        list_.splice(list_.begin(), list_, it->second);
        return;
    }

    if (list_.size() >= capacity_) {
        auto last = list_.back();
        map_.erase(last.first);
        list_.pop_back();
    }

    list_.emplace_front(key, CacheValue{ip, expiry});
    map_[key] = list_.begin();
}

void LRUCache::remove_node(std::list<std::pair<std::string, CacheValue>>::iterator it) {
    list_.erase(it);
}

void LRUCache::debug_print() {
    std::cout << "[Cache] ";
    for (auto &p : list_) {
        std::cout << p.first << " -> " << p.second.ip << " ; ";
    }
    std::cout << "\n";
}

// dns_cache.h
#pragma once
#include <string>
#include <unordered_map>
#include <list>
#include <chrono>

struct CacheValue {
    std::string ip;
    std::chrono::time_point<std::chrono::steady_clock> expiry;
};

class LRUCache {
public:
    explicit LRUCache(size_t capacity);
    bool get(const std::string &key, std::string &out_ip);
    void put(const std::string &key, const std::string &ip, uint32_t ttl_seconds);
    void debug_print();

private:
    std::list<std::pair<std::string, CacheValue>> list_;
    std::unordered_map<std::string,
        std::list<std::pair<std::string, CacheValue>>::iterator> map_;
    size_t capacity_;

    void remove_node(std::list<std::pair<std::string, CacheValue>>::iterator it);
};

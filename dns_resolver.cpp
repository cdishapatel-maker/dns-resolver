// dns_resolver.cpp
#include <iostream>
#include <vector>
#include <string>
#include <cstdlib>
#include <ctime>
#include <cstring>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "Ws2_32.lib")
  typedef int socklen_t;
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <unistd.h>
  #define INVALID_SOCKET -1
  #define SOCKET int
#endif

#include "dns_cache.h"
#include "dns_protocol.h"

bool send_dns_query_and_recv(const std::string &server_ip, uint16_t server_port,
                             const std::vector<uint8_t> &query,
                             std::vector<uint8_t> &response,
                             int timeout_ms = 2000,
                             int retries = 2) {
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return false;

    struct sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port = htons(server_port);
    inet_pton(AF_INET, server_ip.c_str(), &srv.sin_addr);

    for (int attempt = 0; attempt <= retries; ++attempt) {
        sendto(sock, reinterpret_cast<const char*>(query.data()), (int)query.size(), 0,
               (struct sockaddr*)&srv, sizeof(srv));

        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(sock, &readfds);
        timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        int rv = select(sock + 1, &readfds, nullptr, nullptr, &tv);
        if (rv > 0 && FD_ISSET(sock, &readfds)) {
            uint8_t buf[4096];
            socklen_t fromlen = sizeof(srv);
            int recvd = recvfrom(sock, (char*)buf, sizeof(buf), 0,
                                 (struct sockaddr*)&srv, &fromlen);
            if (recvd > 0) {
                response.assign(buf, buf + recvd);
#ifdef _WIN32
                closesocket(sock);
#else
                close(sock);
#endif
                return true;
            }
        }
    }
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    return false;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        std::cout << "Usage: " << argv[0] << " <domain> [resolver_ip] [cache_size]\n";
        return 1;
    }

    std::string domain = argv[1];
    std::string resolver = (argc >= 3) ? argv[2] : "8.8.8.8";
    size_t cache_size = (argc >= 4) ? std::atoi(argv[3]) : 100;

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);
#endif

    srand((unsigned)time(nullptr));
    LRUCache cache(cache_size);

    std::string cached_ip;
    if (cache.get(domain, cached_ip)) {
        std::cout << domain << " -> " << cached_ip << " (cached)\n";
        return 0;
    }

    uint16_t txid = rand();
    auto query = build_query_packet(txid, domain);

    std::vector<uint8_t> response;
    if (!send_dns_query_and_recv(resolver, 53, query, response)) {
        std::cerr << "No response from resolver " << resolver << "\n";
        return 2;
    }

    auto answers = parse_response(response, txid);
    if (answers.empty()) {
        std::cerr << "No A record found for " << domain << "\n";
        return 3;
    }

    std::string ip = answers[0].first;
    uint32_t ttl = answers[0].second ? answers[0].second : 60;
    cache.put(domain, ip, ttl);

    std::cout << domain << " -> " << ip << " (TTL=" << ttl << "s)\n";
    return 0;
}

// dns_protocol.cpp
#include "dns_protocol.h"
#include <cstring>
#include <arpa/inet.h>
#include <cstdio>

#pragma pack(push, 1)
struct DNSHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};
#pragma pack(pop)

// Encode domain: www.google.com -> 3www6google3com0
static void encode_domain_name(const std::string &domain, std::vector<uint8_t> &out) {
    size_t start = 0, end;
    while (true) {
        end = domain.find('.', start);
        std::string label;
        if (end == std::string::npos) label = domain.substr(start);
        else label = domain.substr(start, end - start);

        out.push_back((uint8_t)label.size());
        out.insert(out.end(), label.begin(), label.end());
        if (end == std::string::npos) break;
        start = end + 1;
    }
    out.push_back(0);
}

std::vector<uint8_t> build_query_packet(uint16_t id, const std::string &domain) {
    std::vector<uint8_t> packet;
    DNSHeader hdr;
    hdr.id = htons(id);
    hdr.flags = htons(0x0100);
    hdr.qdcount = htons(1);
    hdr.ancount = 0;
    hdr.nscount = 0;
    hdr.arcount = 0;

    packet.resize(sizeof(DNSHeader));
    memcpy(packet.data(), &hdr, sizeof(DNSHeader));

    encode_domain_name(domain, packet);

    packet.push_back(0); packet.push_back(1); // QTYPE=A
    packet.push_back(0); packet.push_back(1); // QCLASS=IN
    return packet;
}

// Parse domain names (with compression)
static std::string parse_name(const std::vector<uint8_t>& msg, size_t &idx) {
    std::string name;
    size_t jump_to = 0;
    bool jumped = false;

    while (true) {
        if (idx >= msg.size()) return "";
        uint8_t len = msg[idx];

        if ((len & 0xC0) == 0xC0) { // pointer
            if (idx + 1 >= msg.size()) return "";
            uint16_t ptr = ((len & 0x3F) << 8) | msg[idx+1];
            if (!jumped) {
                jump_to = idx + 2;
                jumped = true;
            }
            idx = ptr;
            continue;
        }
        idx++;
        if (len == 0) break;
        if (idx + len > msg.size()) return "";
        if (!name.empty()) name += ".";
        name.append(reinterpret_cast<const char*>(&msg[idx]), len);
        idx += len;
    }
    if (jumped) idx = jump_to;
    return name;
}

std::vector<std::pair<std::string, uint32_t>> parse_response(const std::vector<uint8_t> &resp, uint16_t txid) {
    std::vector<std::pair<std::string, uint32_t>> answers;
    if (resp.size() < sizeof(DNSHeader)) return answers;

    DNSHeader hdr;
    memcpy(&hdr, resp.data(), sizeof(DNSHeader));
    if (ntohs(hdr.id) != txid) return answers;

    uint16_t qdcount = ntohs(hdr.qdcount);
    uint16_t ancount = ntohs(hdr.ancount);
    size_t idx = sizeof(DNSHeader);

    for (int i = 0; i < qdcount; i++) {
        std::string qname = parse_name(resp, idx);
        idx += 4;
    }

    for (int i = 0; i < ancount; i++) {
        std::string name = parse_name(resp, idx);
        uint16_t type = (resp[idx] << 8) | resp[idx+1];
        uint16_t cls  = (resp[idx+2] << 8) | resp[idx+3];
        uint32_t ttl  = (resp[idx+4] << 24) | (resp[idx+5] << 16) |
                        (resp[idx+6] << 8) | resp[idx+7];
        uint16_t rdlen = (resp[idx+8] << 8) | resp[idx+9];
        idx += 10;

        if (type == 1 && cls == 1 && rdlen == 4) {
            char buf[INET_ADDRSTRLEN];
            sprintf(buf, "%u.%u.%u.%u", resp[idx], resp[idx+1], resp[idx+2], resp[idx+3]);
            answers.emplace_back(std::string(buf), ttl);
        }
        idx += rdlen;
    }
    return answers;
}

// dns_protocol.h
#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <utility>

std::vector<uint8_t> build_query_packet(uint16_t id, const std::string &domain);
std::vector<std::pair<std::string, uint32_t>> parse_response(const std::vector<uint8_t> &resp, uint16_t txid);

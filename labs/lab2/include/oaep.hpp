#pragma once

#include <cstddef>
#include <cstdint>

// OAEP на SHA3-512, вариант 10 (статические буферы)
// k=256, hLen=64, max |M| = 126

namespace kmzi {

constexpr std::size_t OAEP_K = 256;
constexpr std::size_t OAEP_HLEN = 64;
constexpr std::size_t OAEP_MAX_M = OAEP_K - 2 * OAEP_HLEN - 2;

bool oaep_encode(const std::uint8_t* msg, std::size_t msg_len,
                 std::uint8_t em_out[OAEP_K],
                 const std::uint8_t* label = nullptr, std::size_t label_len = 0);

bool oaep_decode(const std::uint8_t em_in[OAEP_K],
                 std::uint8_t* msg_out, std::size_t* out_len,
                 std::size_t msg_cap,
                 const std::uint8_t* label = nullptr, std::size_t label_len = 0);

}  // namespace kmzi

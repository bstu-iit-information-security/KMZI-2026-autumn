#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

class Oaep {
public:
    static constexpr int kHashLen = 32;
    static constexpr int kModulusBytes = 384;
    static constexpr int kMaxMessage = kModulusBytes - 2 * kHashLen - 2;
    static constexpr int kDbLen = kModulusBytes - kHashLen - 1;
    static_assert(kMaxMessage == 318, "OAEP max msg");
    static_assert(1 + kHashLen + kDbLen == kModulusBytes, "EM layout");

    static bool encode(const uint8_t* msg, std::size_t len,
                       const uint8_t* label, std::size_t label_len,
                       std::array<uint8_t, kModulusBytes>& em);
    static bool encode_with_seed(const uint8_t* msg, std::size_t len,
                                 const uint8_t* label, std::size_t label_len,
                                 const uint8_t seed[kHashLen],
                                 std::array<uint8_t, kModulusBytes>& em);
    static bool decode(const std::array<uint8_t, kModulusBytes>& em,
                       const uint8_t* label, std::size_t label_len,
                       std::array<uint8_t, kMaxMessage>& msg,
                       std::size_t& msg_len);
};

#pragma once

#include <cstdint>
#include <cstddef>

namespace kmzi::ct {

// 0xFF если a==b, иначе 0x00 (без if)
inline std::uint8_t eq_mask(std::uint8_t a, std::uint8_t b) {
    const std::uint8_t x = static_cast<std::uint8_t>(a ^ b);
    std::uint8_t n = static_cast<std::uint8_t>(x | static_cast<std::uint8_t>(-x));
    n = static_cast<std::uint8_t>(n >> 7);
    return static_cast<std::uint8_t>(n - 1);
}

inline std::uint8_t select(std::uint8_t mask, std::uint8_t a, std::uint8_t b) {
    return static_cast<std::uint8_t>((mask & a) | (~mask & b));
}

// сравнение буферов без раннего выхода
inline bool memeq(const std::uint8_t* a, const std::uint8_t* b, std::size_t n) {
    std::uint8_t acc = 0;
    for (std::size_t i = 0; i < n; ++i) {
        acc = static_cast<std::uint8_t>(acc | (a[i] ^ b[i]));
    }
    return acc == 0;
}

}  // namespace kmzi::ct

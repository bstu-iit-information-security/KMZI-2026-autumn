#pragma once

#include <array>
#include <cstdint>
#include <cstddef>

// Калькулятор GF(2^8) / GF(2^128) для ЛР1 (вариант 10, p(x)=0x11B)

namespace kmzi {

class GaloisField8 {
public:
    explicit GaloisField8(std::uint16_t modulus = 0x11B);

    std::uint8_t add(std::uint8_t a, std::uint8_t b) const;
    std::uint8_t multiply(std::uint8_t a, std::uint8_t b) const;
    std::uint8_t inverse(std::uint8_t a) const;          // 0 -> 0
    std::uint8_t xtime(std::uint8_t a) const;            // * x, constant-time
    std::uint8_t pow(std::uint8_t a, std::uint8_t e) const;

    void generate_aes_like_sbox(std::array<std::uint8_t, 256>& sbox) const;

    std::uint16_t modulus() const { return modulus_; }
    std::uint8_t reduction_byte() const { return static_cast<std::uint8_t>(modulus_ & 0xFF); }

private:
    std::uint16_t modulus_;
};

using Block128 = std::array<std::uint8_t, 16>;

class GaloisField128 {
public:
    static Block128 multiply(const Block128& x, const Block128& y);
    static Block128 add(const Block128& x, const Block128& y);
};

}  // namespace kmzi

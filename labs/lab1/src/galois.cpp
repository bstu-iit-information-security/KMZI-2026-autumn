#include "galois.hpp"

#include <stdexcept>

namespace kmzi {

GaloisField8::GaloisField8(std::uint16_t modulus) : modulus_(modulus) {
    if (modulus < 0x100 || modulus > 0x1FF) {
        throw std::invalid_argument("p(x) must be degree-8 irreducible (0x1xx)");
    }
}

std::uint8_t GaloisField8::add(std::uint8_t a, std::uint8_t b) const {
    return static_cast<std::uint8_t>(a ^ b);
}

std::uint8_t GaloisField8::xtime(std::uint8_t a) const {
    const std::uint8_t hi = static_cast<std::uint8_t>(a >> 7);
    const std::uint8_t mask = static_cast<std::uint8_t>(-static_cast<std::int8_t>(hi));
    const std::uint8_t shifted = static_cast<std::uint8_t>(a << 1);
    return static_cast<std::uint8_t>(shifted ^ (mask & reduction_byte()));
}

std::uint8_t GaloisField8::multiply(std::uint8_t a, std::uint8_t b) const {
    std::uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        const std::uint8_t bit = static_cast<std::uint8_t>(b & 1);
        const std::uint8_t mask = static_cast<std::uint8_t>(-static_cast<std::int8_t>(bit));
        p = static_cast<std::uint8_t>(p ^ (a & mask));
        a = xtime(a);
        b = static_cast<std::uint8_t>(b >> 1);
    }
    return p;
}

std::uint8_t GaloisField8::pow(std::uint8_t a, std::uint8_t e) const {
    std::uint8_t r = 1;
    std::uint8_t base = a;
    std::uint8_t exp = e;
    for (int i = 0; i < 8; ++i) {
        const std::uint8_t bit = static_cast<std::uint8_t>(exp & 1);
        const std::uint8_t mask = static_cast<std::uint8_t>(-static_cast<std::int8_t>(bit));
        const std::uint8_t prod = multiply(r, base);
        r = static_cast<std::uint8_t>((mask & prod) | (~mask & r));
        base = multiply(base, base);
        exp = static_cast<std::uint8_t>(exp >> 1);
    }
    return r;
}

std::uint8_t GaloisField8::inverse(std::uint8_t a) const {
    if (a == 0) {
        return 0;
    }
    const std::uint8_t a2 = multiply(a, a);
    const std::uint8_t a4 = multiply(a2, a2);
    const std::uint8_t a8 = multiply(a4, a4);
    const std::uint8_t a16 = multiply(a8, a8);
    const std::uint8_t a32 = multiply(a16, a16);
    const std::uint8_t a64 = multiply(a32, a32);
    const std::uint8_t a128 = multiply(a64, a64);
    std::uint8_t r = a128;
    r = multiply(r, a64);
    r = multiply(r, a32);
    r = multiply(r, a16);
    r = multiply(r, a8);
    r = multiply(r, a4);
    r = multiply(r, a2);
    return r;
}

void GaloisField8::generate_aes_like_sbox(std::array<std::uint8_t, 256>& sbox) const {
    // AES-подобная S-box на текущем p(x)
    constexpr std::uint8_t c = 0x63;
    for (int i = 0; i < 256; ++i) {
        const std::uint8_t inv = inverse(static_cast<std::uint8_t>(i));
        std::uint8_t x = inv;
        std::uint8_t s = 0;
        for (int b = 0; b < 8; ++b) {
            const std::uint8_t bit =
                static_cast<std::uint8_t>(((x >> b) ^ (x >> ((b + 4) % 8)) ^ (x >> ((b + 5) % 8)) ^
                                          (x >> ((b + 6) % 8)) ^ (x >> ((b + 7) % 8)) ^ (c >> b)) &
                                         1);
            s = static_cast<std::uint8_t>(s | (bit << b));
        }
        sbox[static_cast<std::size_t>(i)] = s;
    }
}

Block128 GaloisField128::add(const Block128& x, const Block128& y) {
    Block128 r{};
    for (std::size_t i = 0; i < 16; ++i) {
        r[i] = static_cast<std::uint8_t>(x[i] ^ y[i]);
    }
    return r;
}

Block128 GaloisField128::multiply(const Block128& x, const Block128& y) {
    Block128 z{};
    Block128 v = x;
    for (int i = 0; i < 128; ++i) {
        const int byte_i = i / 8;
        const int bit_i = 7 - (i % 8);
        const std::uint8_t ybit = static_cast<std::uint8_t>((y[static_cast<std::size_t>(byte_i)] >> bit_i) & 1);
        const std::uint8_t ymask = static_cast<std::uint8_t>(-static_cast<std::int8_t>(ybit));
        for (std::size_t j = 0; j < 16; ++j) {
            z[j] = static_cast<std::uint8_t>(z[j] ^ (v[j] & ymask));
        }
        const std::uint8_t lsb = static_cast<std::uint8_t>(v[15] & 1);
        const std::uint8_t red = static_cast<std::uint8_t>(-static_cast<std::int8_t>(lsb));
        for (int j = 15; j > 0; --j) {
            v[static_cast<std::size_t>(j)] = static_cast<std::uint8_t>((v[static_cast<std::size_t>(j)] >> 1) |
                                                                      ((v[static_cast<std::size_t>(j - 1)] & 1) << 7));
        }
        v[0] = static_cast<std::uint8_t>(v[0] >> 1);
        v[0] = static_cast<std::uint8_t>(v[0] ^ (0xE1 & red));
    }
    return z;
}

}  // namespace kmzi

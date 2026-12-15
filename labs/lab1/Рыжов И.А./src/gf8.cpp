#include "gf8.hpp"

#include <stdexcept>

namespace {

uint8_t rotl8(uint8_t value, int shift) {
    return static_cast<uint8_t>((value << shift) | (value >> (8 - shift)));
}

bool is_irreducible_degree8(uint16_t poly) {
    if ((poly >> 8) != 1u || (poly & 1u) == 0) {
        return false;
    }

    // У приводимого многочлена степени 8 есть делитель степени не выше 4.
    for (int degree = 1; degree <= 4; ++degree) {
        const unsigned leading = 1u << degree;
        for (unsigned divisor = leading | 1u; divisor < (leading << 1); divisor += 2) {
            unsigned remainder = poly;
            for (int shift = 8 - degree; shift >= 0; --shift) {
                if ((remainder & (leading << shift)) != 0) {
                    remainder ^= divisor << shift;
                }
            }
            if (remainder == 0) {
                return false;
            }
        }
    }
    return true;
}

}  // namespace

Gf8::Gf8(uint16_t poly) : poly_(poly) {
    if (!is_irreducible_degree8(poly)) {
        throw std::invalid_argument("GF(2^8) requires an irreducible polynomial of degree 8");
    }
    for (int value = 0; value < 256; ++value) {
        sbox_[value] = affine(static_cast<uint8_t>(value));
    }
}

uint8_t Gf8::multiply(uint8_t a, uint8_t b) const {
    uint8_t result = 0;
    for (int i = 0; i < 8; ++i) {
        const uint8_t take = static_cast<uint8_t>(0u - (b & 1u));
        result = static_cast<uint8_t>(result ^ (a & take));
        const uint8_t high = static_cast<uint8_t>(0u - (a >> 7));
        a = static_cast<uint8_t>((a << 1) ^ (high & static_cast<uint8_t>(poly_)));
        b = static_cast<uint8_t>(b >> 1);
    }
    return result;
}

uint8_t Gf8::xtime(uint8_t a) const {
    const uint8_t high = static_cast<uint8_t>(0u - (a >> 7));
    return static_cast<uint8_t>((a << 1) ^ (high & static_cast<uint8_t>(poly_)));
}

uint8_t Gf8::inverse(uint8_t a) const {
    // 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128.
    const uint8_t x2 = multiply(a, a);              // a^2
    const uint8_t x4 = multiply(x2, x2);            // a^4
    const uint8_t x8 = multiply(x4, x4);            // a^8
    const uint8_t x16 = multiply(x8, x8);           // a^16
    const uint8_t x32 = multiply(x16, x16);         // a^32
    const uint8_t x64 = multiply(x32, x32);         // a^64
    const uint8_t x128 = multiply(x64, x64);        // a^128

    uint8_t result = x2;
    result = multiply(result, x4);
    result = multiply(result, x8);
    result = multiply(result, x16);
    result = multiply(result, x32);
    result = multiply(result, x64);
    result = multiply(result, x128);
    return result;  // 0^254 = 0, поэтому 0^(-1) = 0 без деления на ноль.
}

uint8_t Gf8::affine(uint8_t value) const {
    const uint8_t b = inverse(value);
    const uint8_t rotated =
        static_cast<uint8_t>(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4));
    return static_cast<uint8_t>(rotated ^ 0x63u);
}

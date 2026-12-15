#pragma once

#include <cstdint>

// Модуль 1. Универсальный калькулятор поля GF(2^8).
// Вариант 9: p(x) = x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1 = 0x1F5.
class Gf8 {
public:
    static constexpr uint16_t kPoly = 0x1F5;

    explicit Gf8(uint16_t poly = kPoly);

    uint16_t polynomial() const { return poly_; }
    const uint8_t* sbox() const { return sbox_; }
    uint8_t sbox_byte(uint8_t index) const { return sbox_[index]; }

    static uint8_t add(uint8_t a, uint8_t b) { return static_cast<uint8_t>(a ^ b); }

    // Умножение shift-and-XOR без ветвлений, зависящих от данных.
    uint8_t multiply(uint8_t a, uint8_t b) const;

    // Умножение на x (0x02) без условного оператора.
    uint8_t xtime(uint8_t a) const;

    // a^(2^8-2) = a^254, фиксированная цепочка квадратов.
    uint8_t inverse(uint8_t a) const;

    // S(b) = A * b^(-1) + 0x63; a^(-1) строится калькулятором.
    uint8_t affine(uint8_t value) const;

private:
    uint16_t poly_;
    uint8_t sbox_[256];
};

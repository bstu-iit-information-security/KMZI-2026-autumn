#pragma once

#include <cstdint>

#include "gf8.hpp"

// Модуль 2. Блочный шифр AES-128. S-box, MixColumns и Key Schedule
// вызывают методы калькулятора Gf8 (модуль 1).
class Aes128 {
public:
    static constexpr int kBlock = 16;
    static constexpr int kRounds = 10;
    static constexpr int kRoundKeyBytes = kBlock * (kRounds + 1);

    explicit Aes128(const uint8_t key[kBlock], uint16_t poly = Gf8::kPoly);

    const Gf8& field() const { return field_; }

    void encrypt_block(const uint8_t in[kBlock], uint8_t out[kBlock]) const;

private:
    Gf8 field_;
    uint8_t round_keys_[kRoundKeyBytes];

    void key_expansion(const uint8_t key[kBlock]);
    static void sub_bytes(uint8_t state[kBlock], const uint8_t sbox[256]);
    static void shift_rows(uint8_t state[kBlock]);
    void mix_columns(uint8_t state[kBlock]) const;
    static void add_round_key(uint8_t state[kBlock], const uint8_t* round_key);
};

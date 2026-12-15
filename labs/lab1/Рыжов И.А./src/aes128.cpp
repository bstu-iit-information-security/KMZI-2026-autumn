#include "aes128.hpp"

#include <cstring>

namespace {

void rot_word(uint8_t word[4]) {
    const uint8_t first = word[0];
    word[0] = word[1];
    word[1] = word[2];
    word[2] = word[3];
    word[3] = first;
}

}  // namespace

Aes128::Aes128(const uint8_t key[kBlock], uint16_t poly) : field_(poly), round_keys_{} {
    key_expansion(key);
}

void Aes128::key_expansion(const uint8_t key[kBlock]) {
    std::memcpy(round_keys_, key, kBlock);

    uint8_t rcon = 0x01;
    const uint8_t* sbox = field_.sbox();

    for (int word = 4; word < 4 * (kRounds + 1); ++word) {
        uint8_t temp[4];
        std::memcpy(temp, round_keys_ + 4 * (word - 1), 4);

        if (word % 4 == 0) {
            rot_word(temp);
            for (int i = 0; i < 4; ++i) {
                temp[i] = sbox[temp[i]];
            }
            temp[0] = static_cast<uint8_t>(temp[0] ^ rcon);
            // Rcon[j] = x^(j-1) в GF(2^8) с многочленом варианта.
            rcon = field_.xtime(rcon);
        }

        for (int i = 0; i < 4; ++i) {
            round_keys_[4 * word + i] =
                static_cast<uint8_t>(round_keys_[4 * (word - 4) + i] ^ temp[i]);
        }
    }
}

void Aes128::sub_bytes(uint8_t state[kBlock], const uint8_t sbox[256]) {
    for (int i = 0; i < kBlock; ++i) {
        state[i] = sbox[state[i]];
    }
}

void Aes128::shift_rows(uint8_t state[kBlock]) {
    // Состояние хранится по столбцам: state[4*c + r].
    uint8_t out[kBlock];
    for (int row = 0; row < 4; ++row) {
        for (int column = 0; column < 4; ++column) {
            out[4 * column + row] = state[4 * ((column + row) % 4) + row];
        }
    }
    std::memcpy(state, out, kBlock);
}

void Aes128::mix_columns(uint8_t state[kBlock]) const {
    for (int column = 0; column < 4; ++column) {
        uint8_t* s = state + 4 * column;
        const uint8_t a0 = s[0];
        const uint8_t a1 = s[1];
        const uint8_t a2 = s[2];
        const uint8_t a3 = s[3];

        s[0] = static_cast<uint8_t>(field_.multiply(a0, 0x02) ^ field_.multiply(a1, 0x03) ^ a2 ^ a3);
        s[1] = static_cast<uint8_t>(a0 ^ field_.multiply(a1, 0x02) ^ field_.multiply(a2, 0x03) ^ a3);
        s[2] = static_cast<uint8_t>(a0 ^ a1 ^ field_.multiply(a2, 0x02) ^ field_.multiply(a3, 0x03));
        s[3] = static_cast<uint8_t>(field_.multiply(a0, 0x03) ^ a1 ^ a2 ^ field_.multiply(a3, 0x02));
    }
}

void Aes128::add_round_key(uint8_t state[kBlock], const uint8_t* round_key) {
    for (int i = 0; i < kBlock; ++i) {
        state[i] = static_cast<uint8_t>(state[i] ^ round_key[i]);
    }
}

void Aes128::encrypt_block(const uint8_t in[kBlock], uint8_t out[kBlock]) const {
    uint8_t state[kBlock];
    std::memcpy(state, in, kBlock);
    add_round_key(state, round_keys_);

    for (int round = 1; round < kRounds; ++round) {
        sub_bytes(state, field_.sbox());
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys_ + kBlock * round);
    }

    sub_bytes(state, field_.sbox());
    shift_rows(state);
    add_round_key(state, round_keys_ + kBlock * kRounds);

    std::memcpy(out, state, kBlock);
}

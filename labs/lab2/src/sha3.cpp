#include "sha3.hpp"

#include <cstring>

namespace kmzi {
namespace {

constexpr std::size_t RATE = 72;

static const std::uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

inline std::uint64_t rotl64(std::uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

void keccak_f1600(std::uint64_t st[25]) {
    static const int rotc[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15,
        21, 8, 18, 2, 61, 56, 14};
    static const int pilane[25] = {
        0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18,
        3, 13, 14, 24, 9, 19, 4};

    for (int round = 0; round < 24; ++round) {
        std::uint64_t C[5];
        for (int x = 0; x < 5; ++x) {
            C[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for (int x = 0; x < 5; ++x) {
            const std::uint64_t D = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
            for (int y = 0; y < 5; ++y) {
                st[x + 5 * y] ^= D;
            }
        }

        std::uint64_t B[25];
        for (int i = 0; i < 25; ++i) {
            B[pilane[i]] = rotl64(st[i], rotc[i]);
        }
        for (int y = 0; y < 5; ++y) {
            for (int x = 0; x < 5; ++x) {
                st[x + 5 * y] =
                    B[x + 5 * y] ^
                    ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y]);
            }
        }
        st[0] ^= RC[round];
    }
}

void xor_block(std::uint64_t st[25], const std::uint8_t block[RATE]) {
    for (std::size_t i = 0; i < RATE / 8; ++i) {
        std::uint64_t lane = 0;
        for (int b = 0; b < 8; ++b) {
            lane |= static_cast<std::uint64_t>(block[i * 8 + b]) << (8 * b);
        }
        st[i] ^= lane;
    }
}

}  // namespace

void sha3_512(const std::uint8_t* data, std::size_t len, std::uint8_t out[SHA3_512_DIGEST]) {
    std::uint64_t st[25];
    std::memset(st, 0, sizeof(st));

    std::uint8_t block[RATE];
    std::size_t fill = 0;

    for (std::size_t i = 0; i < len; ++i) {
        block[fill++] = data[i];
        if (fill == RATE) {
            xor_block(st, block);
            keccak_f1600(st);
            fill = 0;
        }
    }

    block[fill++] = 0x06;
    while (fill < RATE) {
        block[fill++] = 0x00;
    }
    block[RATE - 1] = static_cast<std::uint8_t>(block[RATE - 1] | 0x80);
    xor_block(st, block);
    keccak_f1600(st);

    for (std::size_t i = 0; i < SHA3_512_DIGEST; ++i) {
        out[i] = static_cast<std::uint8_t>((st[i / 8] >> (8 * (i % 8))) & 0xFF);
    }
}

}  // namespace kmzi

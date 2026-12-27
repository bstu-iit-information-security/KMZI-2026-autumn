#include "sha384.hpp"

#include <cstring>

namespace lab {
namespace {

using Word = std::uint64_t;
using State = std::array<Word, 8>;

// FIPS 180-4, § 4.2.3. Константы раундов SHA-384 и SHA-512 совпадают.
constexpr std::array<Word, 80> k = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
};

constexpr Word rotr(Word x, unsigned shift) noexcept {
    return (x >> shift) | (x << (64 - shift));
}

void store_be(std::uint8_t* out, Word x) noexcept {
    for (unsigned j = 0; j < 8; ++j)
        out[j] = static_cast<std::uint8_t>(x >> (56 - 8 * j));
}

void compress(State& state, const std::uint8_t* block) noexcept {
    std::array<Word, 80> w{};
    for (std::size_t i = 0; i < 16; ++i)
        for (std::size_t j = 0; j < 8; ++j)
            w[i] = (w[i] << 8) | block[i * 8 + j];

    for (std::size_t i = 16; i < w.size(); ++i) {
        const Word x = w[i - 15], y = w[i - 2];
        const Word s0 = rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
        const Word s1 = rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    auto [a, b, c, d, e, f, g, h] = state;
    for (std::size_t i = 0; i < w.size(); ++i) {
        const Word choose = (e & f) ^ (~e & g);
        const Word majority = (a & b) ^ (a & c) ^ (b & c);
        const Word sum1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const Word sum0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const Word t1 = h + sum1 + choose + k[i] + w[i];
        const Word t2 = sum0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    const State delta{a, b, c, d, e, f, g, h};
    for (std::size_t i = 0; i < state.size(); ++i)
        state[i] += delta[i];
}

} // namespace

std::array<std::uint8_t, 48> sha384(const std::uint8_t* data, std::size_t length) noexcept {
    // Собственный начальный вектор SHA-384 из FIPS 180-4, § 5.3.4.
    State state{
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
    };
    static_assert(sizeof(std::size_t) <= sizeof(Word));
    const Word bytes = length;
    while (length >= 128) {
        compress(state, data);
        data += 128;
        length -= 128;
    }

    // За байтом 0x80 нужны ещё 16 байт для исходной длины в битах.
    std::array<std::uint8_t, 128> tail{};
    if (length != 0)
        std::memcpy(tail.data(), data, length);
    tail[length] = 0x80;
    if (length >= 112) {
        compress(state, tail.data());
        tail.fill(0);
    }
    store_be(tail.data() + 112, bytes >> 61);
    store_be(tail.data() + 120, bytes << 3);
    compress(state, tail.data());

    std::array<std::uint8_t, 48> digest{};
    for (std::size_t i = 0; i < 6; ++i)
        store_be(digest.data() + 8 * i, state[i]);
    return digest;
}

} // namespace lab

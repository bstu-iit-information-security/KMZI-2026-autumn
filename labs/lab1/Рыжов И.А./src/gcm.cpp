#include "gcm.hpp"

#include <cstring>

namespace {

uint64_t load_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
}

void store_be64(uint8_t* p, uint64_t v) {
    p[0] = static_cast<uint8_t>(v >> 56);
    p[1] = static_cast<uint8_t>(v >> 48);
    p[2] = static_cast<uint8_t>(v >> 40);
    p[3] = static_cast<uint8_t>(v >> 32);
    p[4] = static_cast<uint8_t>(v >> 24);
    p[5] = static_cast<uint8_t>(v >> 16);
    p[6] = static_cast<uint8_t>(v >> 8);
    p[7] = static_cast<uint8_t>(v);
}

// SWAR-разворот бит в 64-битном слове (маски постоянны, ветвлений нет).
uint64_t reverse_bits64(uint64_t x) {
    x = ((x >> 1) & 0x5555555555555555ULL) | ((x & 0x5555555555555555ULL) << 1);
    x = ((x >> 2) & 0x3333333333333333ULL) | ((x & 0x3333333333333333ULL) << 2);
    x = ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((x & 0x0F0F0F0F0F0F0F0FULL) << 4);
    x = ((x >> 8) & 0x00FF00FF00FF00FFULL) | ((x & 0x00FF00FF00FF00FFULL) << 8);
    x = ((x >> 16) & 0x0000FFFF0000FFFFULL) | ((x & 0x0000FFFF0000FFFFULL) << 16);
    x = (x >> 32) | (x << 32);
    return x;
}

uint64_t clmul32_swar(uint32_t a, uint32_t b) {
    constexpr uint64_t lanes = 0x1111111111111111ULL;
    uint64_t result = 0;
    // Собираем группы битов по остатку номера бита от деления на 4.
    // В каждой группе восемь битов, поэтому сумма в 4-битной ячейке не больше 8.
    for (int i = 0; i < 4; ++i) {
        const uint64_t a_group = (a >> i) & lanes;
        for (int j = 0; j < 4; ++j) {
            const uint64_t b_group = (b >> j) & lanes;
            const uint64_t product = (a_group * b_group) & lanes;
            result ^= product << (i + j);
        }
    }
    return result;
}

void clmul64(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi) {
    const uint32_t a_lo = static_cast<uint32_t>(a);
    const uint32_t a_hi = static_cast<uint32_t>(a >> 32);
    const uint32_t b_lo = static_cast<uint32_t>(b);
    const uint32_t b_hi = static_cast<uint32_t>(b >> 32);
    const uint64_t low = clmul32_swar(a_lo, b_lo);
    const uint64_t high = clmul32_swar(a_hi, b_hi);
    const uint64_t cross = clmul32_swar(a_lo ^ a_hi, b_lo ^ b_hi) ^ low ^ high;
    lo = low ^ (cross << 32);
    hi = high ^ (cross >> 32);
}

}  // namespace

Gcm::Gcm(const Aes128& aes) : aes_(aes), h_{} {
    const uint8_t zero[kBlock] = {};
    aes_.encrypt_block(zero, h_);
}

void Gcm::inc32(uint8_t block[kBlock]) {
    const uint32_t next = ((static_cast<uint32_t>(block[12]) << 24) |
                           (static_cast<uint32_t>(block[13]) << 16) |
                           (static_cast<uint32_t>(block[14]) << 8) |
                           static_cast<uint32_t>(block[15])) + 1u;
    block[12] = static_cast<uint8_t>(next >> 24);
    block[13] = static_cast<uint8_t>(next >> 16);
    block[14] = static_cast<uint8_t>(next >> 8);
    block[15] = static_cast<uint8_t>(next);
}

void Gcm::gf128_mul_swar(uint8_t out[kBlock], const uint8_t x[kBlock], const uint8_t y[kBlock]) {
    // GHASH нумерует коэффициенты от старшего бита первого байта.
    // Переводим в обычный порядок коэффициентов (младший бит = x^0).
    const uint64_t a_lo = reverse_bits64(load_be64(x));
    const uint64_t a_hi = reverse_bits64(load_be64(x + 8));
    const uint64_t b_lo = reverse_bits64(load_be64(y));
    const uint64_t b_hi = reverse_bits64(load_be64(y + 8));

    uint64_t p00_lo = 0;
    uint64_t p00_hi = 0;
    uint64_t p11_lo = 0;
    uint64_t p11_hi = 0;
    uint64_t pm_lo = 0;
    uint64_t pm_hi = 0;

    clmul64(a_lo, b_lo, p00_lo, p00_hi);
    clmul64(a_hi, b_hi, p11_lo, p11_hi);
    clmul64(a_lo ^ a_hi, b_lo ^ b_hi, pm_lo, pm_hi);

    // Карацуба: A0*B1 + A1*B0 = (A0+A1)(B0+B1) + A0B0 + A1B1.
    const uint64_t p01_lo = pm_lo ^ p00_lo ^ p11_lo;
    const uint64_t p01_hi = pm_hi ^ p00_hi ^ p11_hi;

    const uint64_t high_lo = p01_hi ^ p11_lo;
    const uint64_t high_hi = p11_hi;

    // x^128 заменяется на 1 + x + x^2 + x^7.
    const uint64_t overflow = (high_hi >> 63) ^ (high_hi >> 62) ^ (high_hi >> 57);
    const uint64_t low = p00_lo ^ high_lo ^ (high_lo << 1) ^ (high_lo << 2) ^
                         (high_lo << 7) ^ overflow ^ (overflow << 1) ^
                         (overflow << 2) ^ (overflow << 7);
    const uint64_t high = p00_hi ^ p01_lo ^ high_hi ^ (high_hi << 1) ^
                          (high_hi << 2) ^ (high_hi << 7) ^
                          (high_lo >> 63) ^ (high_lo >> 62) ^ (high_lo >> 57);

    store_be64(out, reverse_bits64(low));
    store_be64(out + 8, reverse_bits64(high));
}

void Gcm::gf128_mul_ref(uint8_t out[kBlock], const uint8_t x[kBlock], const uint8_t y[kBlock]) {
    uint8_t z[kBlock] = {};
    uint8_t v[kBlock];
    std::memcpy(v, y, kBlock);

    for (int bit_index = 0; bit_index < 128; ++bit_index) {
        const uint8_t bit =
            static_cast<uint8_t>((x[bit_index >> 3] >> (7 - (bit_index & 7))) & 1u);
        const uint8_t mask = static_cast<uint8_t>(0u - bit);
        for (int i = 0; i < kBlock; ++i) {
            z[i] = static_cast<uint8_t>(z[i] ^ (v[i] & mask));
        }

        const uint8_t lsb = static_cast<uint8_t>(v[15] & 1u);
        for (int i = 15; i > 0; --i) {
            v[i] = static_cast<uint8_t>((v[i] >> 1) | (v[i - 1] << 7));
        }
        v[0] = static_cast<uint8_t>(v[0] >> 1);
        v[0] = static_cast<uint8_t>(v[0] ^ (0xE1u & static_cast<uint8_t>(0u - lsb)));
    }

    std::memcpy(out, z, kBlock);
}

bool Gcm::tags_equal(const uint8_t a[kTag], const uint8_t b[kTag]) {
    uint8_t difference = 0;
    for (int i = 0; i < kTag; ++i) {
        difference = static_cast<uint8_t>(difference | (a[i] ^ b[i]));
    }
    return difference == 0;
}

void Gcm::absorb(uint8_t y[kBlock], const uint8_t* data, std::size_t len,
                 const uint8_t h[kBlock]) {
    std::size_t offset = 0;
    while (offset < len) {
        uint8_t block[kBlock] = {};
        const std::size_t take = (len - offset < kBlock) ? (len - offset) : kBlock;
        std::memcpy(block, data + offset, take);

        for (int i = 0; i < kBlock; ++i) {
            y[i] = static_cast<uint8_t>(y[i] ^ block[i]);
        }

        uint8_t product[kBlock];
        gf128_mul_swar(product, y, h);
        std::memcpy(y, product, kBlock);
        offset += take;
    }
}

void Gcm::ghash(const uint8_t* aad, std::size_t aad_len,
                const uint8_t* data, std::size_t data_len,
                uint8_t out[kBlock]) const {
    uint8_t y[kBlock] = {};
    absorb(y, aad, aad_len, h_);
    absorb(y, data, data_len, h_);

    uint8_t lengths[kBlock] = {};
    const uint64_t aad_bits = static_cast<uint64_t>(aad_len) * 8u;
    const uint64_t data_bits = static_cast<uint64_t>(data_len) * 8u;
    for (int i = 0; i < 8; ++i) {
        lengths[i] = static_cast<uint8_t>(aad_bits >> (56 - 8 * i));
        lengths[8 + i] = static_cast<uint8_t>(data_bits >> (56 - 8 * i));
    }
    for (int i = 0; i < kBlock; ++i) {
        y[i] = static_cast<uint8_t>(y[i] ^ lengths[i]);
    }

    gf128_mul_swar(out, y, h_);
}

void Gcm::ctr(const uint8_t iv[kIv], const uint8_t* in, std::size_t len, uint8_t* out) const {
    uint8_t counter[kBlock] = {};
    std::memcpy(counter, iv, kIv);
    counter[15] = 1;  // J0 = IV || 0^31 || 1
    inc32(counter);   // первый блок гаммы: inc32(J0)

    std::size_t offset = 0;
    while (offset < len) {
        uint8_t keystream[kBlock];
        aes_.encrypt_block(counter, keystream);

        const std::size_t take = (len - offset < kBlock) ? (len - offset) : kBlock;
        for (std::size_t i = 0; i < take; ++i) {
            out[offset + i] = static_cast<uint8_t>(in[offset + i] ^ keystream[i]);
        }

        inc32(counter);
        offset += take;
    }
}

void Gcm::encrypt(const uint8_t iv[kIv],
                  const uint8_t* aad, std::size_t aad_len,
                  const uint8_t* plain, std::size_t plain_len,
                  uint8_t* cipher,
                  uint8_t tag[kTag]) const {
    if (plain_len > 0) {
        ctr(iv, plain, plain_len, cipher);
    }

    uint8_t hash[kBlock];
    ghash(aad, aad_len, cipher, plain_len, hash);

    uint8_t j0[kBlock] = {};
    std::memcpy(j0, iv, kIv);
    j0[15] = 1;
    uint8_t mask[kBlock];
    aes_.encrypt_block(j0, mask);

    for (int i = 0; i < kTag; ++i) {
        tag[i] = static_cast<uint8_t>(hash[i] ^ mask[i]);
    }
}

bool Gcm::decrypt(const uint8_t iv[kIv],
                  const uint8_t* aad, std::size_t aad_len,
                  const uint8_t* cipher, std::size_t cipher_len,
                  const uint8_t tag[kTag],
                  uint8_t* plain) const {
    uint8_t hash[kBlock];
    ghash(aad, aad_len, cipher, cipher_len, hash);

    uint8_t j0[kBlock] = {};
    std::memcpy(j0, iv, kIv);
    j0[15] = 1;
    uint8_t mask[kBlock];
    aes_.encrypt_block(j0, mask);

    uint8_t expected[kTag];
    for (int i = 0; i < kTag; ++i) {
        expected[i] = static_cast<uint8_t>(hash[i] ^ mask[i]);
    }

    if (!tags_equal(expected, tag)) {
        for (std::size_t i = 0; i < cipher_len; ++i) {
            plain[i] = 0;
        }
        return false;
    }

    if (cipher_len > 0) {
        ctr(iv, cipher, cipher_len, plain);
    }
    return true;
}

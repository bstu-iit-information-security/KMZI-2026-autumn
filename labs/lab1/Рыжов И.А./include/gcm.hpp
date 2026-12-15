#pragma once

#include <cstddef>
#include <cstdint>

#include "aes128.hpp"

// Модуль 3. AEAD-режим GCM и Constant-time примитивы.
// Вариант 9: умножение в GF(2^128) методом SWAR (брусчатка).
class Gcm {
public:
    static constexpr int kBlock = 16;
    static constexpr int kTag = 16;
    static constexpr int kIv = 12;

    explicit Gcm(const Aes128& aes);

    void encrypt(const uint8_t iv[kIv],
                 const uint8_t* aad, std::size_t aad_len,
                 const uint8_t* plain, std::size_t plain_len,
                 uint8_t* cipher,
                 uint8_t tag[kTag]) const;

    bool decrypt(const uint8_t iv[kIv],
                 const uint8_t* aad, std::size_t aad_len,
                 const uint8_t* cipher, std::size_t cipher_len,
                 const uint8_t tag[kTag],
                 uint8_t* plain) const;

    // SWAR: 128-битное умножение через 64-битные слова и Карацубу.
    static void gf128_mul_swar(uint8_t out[kBlock], const uint8_t x[kBlock], const uint8_t y[kBlock]);

    // Эталонный побитовый алгоритм (только для тестов).
    static void gf128_mul_ref(uint8_t out[kBlock], const uint8_t x[kBlock], const uint8_t y[kBlock]);

    // Сравнение тегов XOR-аккумулятором без early exit.
    static bool tags_equal(const uint8_t a[kTag], const uint8_t b[kTag]);

private:
    const Aes128& aes_;
    uint8_t h_[kBlock];

    void ghash(const uint8_t* aad, std::size_t aad_len,
               const uint8_t* data, std::size_t data_len,
               uint8_t out[kBlock]) const;

    void ctr(const uint8_t iv[kIv], const uint8_t* in, std::size_t len, uint8_t* out) const;

    static void inc32(uint8_t block[kBlock]);
    static void absorb(uint8_t y[kBlock], const uint8_t* data, std::size_t len, const uint8_t h[kBlock]);
};

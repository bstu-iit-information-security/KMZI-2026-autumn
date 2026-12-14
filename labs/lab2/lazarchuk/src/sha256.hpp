// Собственная реализация SHA-256 (FIPS 180-4). Сторонние крипто-библиотеки
// по условию лабы разрешены только для арифметики больших чисел.
#pragma once
#include <cstddef>
#include <cstdint>

class Sha256 {
public:
    static constexpr size_t DIGEST = 32;
    static constexpr size_t BLOCK = 64;

    Sha256();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[DIGEST]);  // после final объект использовать нельзя

private:
    void compress(const uint8_t block[BLOCK]);
    uint32_t h_[8];
    uint8_t buf_[BLOCK];
    uint64_t total_;
    size_t blen_;
};

void sha256(const uint8_t* data, size_t len, uint8_t out[Sha256::DIGEST]);

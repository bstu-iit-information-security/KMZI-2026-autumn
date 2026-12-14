// Примитивы constant-time: никаких ветвлений и индексаций, зависящих от секрета.
// Маска = 0xFFFFFFFF ("истина") или 0x00000000 ("ложь").
#pragma once
#include <cstddef>
#include <cstdint>

namespace ct {

// Барьер для компилятора: не даёт ему "увидеть" значение и превратить
// маскирование обратно в условный переход.
inline uint32_t barrier(uint32_t x) {
    asm volatile("" : "+r"(x));
    return x;
}

// 0xFFFFFFFF, если x != 0, иначе 0
inline uint32_t nonzero_mask(uint32_t x) {
    x = barrier(x);
    return 0u - ((x | (0u - x)) >> 31);
}
// 0xFFFFFFFF, если x == 0, иначе 0
inline uint32_t zero_mask(uint32_t x) { return ~nonzero_mask(x); }
// 0xFFFFFFFF, если a == b
inline uint32_t eq_mask(uint32_t a, uint32_t b) { return zero_mask(a ^ b); }
// 0xFFFFFFFF, если a < b (обе величины < 2^31)
inline uint32_t lt_mask(uint32_t a, uint32_t b) {
    return 0u - (barrier(a - b) >> 31);
}
// mask ? a : b
inline uint32_t select32(uint32_t mask, uint32_t a, uint32_t b) {
    return (mask & a) | (~mask & b);
}
inline uint8_t select8(uint32_t mask, uint8_t a, uint8_t b) {
    return static_cast<uint8_t>(select32(mask, a, b));
}

// XOR-аккумулятор (вариант 5): проходит ВСЕ n байт, без раннего выхода.
// acc |= a[i] ^ b[i]. Результат 0 <=> массивы равны.
// (Накопление через "acc ^= ..." было бы ошибкой: две одинаковые разницы
//  взаимно уничтожились бы. Поэтому XOR-разности собираются через OR.)
inline uint8_t xor_accumulate(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= static_cast<uint8_t>(a[i] ^ b[i]);
    return acc;
}

// Сравнение за константное время: 0xFFFFFFFF, если массивы равны.
inline uint32_t equal_mask(const uint8_t* a, const uint8_t* b, size_t n) {
    return zero_mask(xor_accumulate(a, b, n));
}

// Зануление буфера, которое компилятор не вправе выкинуть.
inline void secure_zero(void* p, size_t n) {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) v[i] = 0;
}

}  // namespace ct

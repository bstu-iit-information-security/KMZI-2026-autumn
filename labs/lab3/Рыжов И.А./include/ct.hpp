#pragma once

#include "ec.hpp"

#include <cstddef>
#include <cstdint>

// Модуль 3: constant-time защита и оптимизация скалярного умножения.
//
// Вариант 9: метод фиксированного окна (fixed-window) без утечек через
// кэш-память. Таблица кратных точек 0·P .. 15·P читается целиком, а нужный
// элемент выбирается битовыми масками. Количество окон, удвоений и сложений
// не зависит от секретного скаляра.
namespace ct {

constexpr int kWindowBits = 4;
constexpr int kWindowCount = 256 / kWindowBits;  // 64 окна
constexpr int kTableSize = 1 << kWindowBits;     // 16 точек

// branchless-примитивы.
uint64_t ct_is_zero_u64(uint64_t x);
uint64_t ct_eq_u64(uint64_t a, uint64_t b);
uint64_t ct_lt_u256(const U256& a, const U256& b);
uint64_t ct_equal_u256(const U256& a, const U256& b);
bool ct_equal_bytes(const uint8_t* a, const uint8_t* b, std::size_t n);
U256 ct_select_u256(const U256& a, const U256& b, uint64_t bit);
PointJac ct_select_point(const PointJac& a, const PointJac& b, uint64_t bit);

// Построение таблицы 0P, P, 2P, ..., 15P.
void build_window_table(const Curve& curve, const PointJac& p, PointJac table[kTableSize]);

// Constant-time выбор table[index]: просматриваются все kTableSize элементов.
PointJac ct_lookup(const PointJac table[kTableSize], unsigned index);

// d·P методом фиксированного окна с constant-time доступом к таблице.
PointJac fixed_window_mul(const Curve& curve, const PointJac& p, const U256& d);

// Публичный вход модуля 2: всегда использует защищённое умножение.
PointJac secure_mul(const Curve& curve, const PointJac& p, const U256& d);

}  // namespace ct

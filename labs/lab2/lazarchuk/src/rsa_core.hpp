// МОДУЛЬ 2. Вычислительное ядро RSA с CRT (алгоритм Гарнера).
#pragma once
#include <cstddef>
#include <cstdint>

#include "numtheory.hpp"

namespace rsa {

// c = m^e mod N, 0 <= m < N.
void encrypt(const nt::Big& m, const nt::Big& n, const nt::Big& e, nt::Big& c, nt::Ctx& ctx);

// m = c^d mod N "в лоб" (без CRT) - только для сравнения скорости и тестов.
void decrypt_plain(const nt::KeyPair& key, const nt::Big& c, nt::Big& m, nt::Ctx& ctx);

// m = c^d mod N через CRT (алгоритм Гарнера):
//   m1 = c^dp mod p,  m2 = c^dq mod q,
//   h  = qinv * (m1 - m2) mod p   (если m1 < m2, прибавляется p),
//   m  = m2 + h*q.
void garner(const nt::Big& c, const nt::Big& p, const nt::Big& q, const nt::Big& dp,
            const nt::Big& dq, const nt::Big& qinv, nt::Big& m, nt::Ctx& ctx);

void decrypt_crt(const nt::KeyPair& key, const nt::Big& c, nt::Big& m, nt::Ctx& ctx);

// Байтовые обёртки: big-endian, ровно k байт (k = длина N).
// Возвращают false, если вход >= N (это публичная проверка диапазона).
bool encrypt_bytes(const nt::Big& n, const nt::Big& e, const uint8_t* m, size_t k, uint8_t* c);
bool decrypt_crt_bytes(const nt::KeyPair& key, const uint8_t* c, size_t k, uint8_t* m);

}  // namespace rsa

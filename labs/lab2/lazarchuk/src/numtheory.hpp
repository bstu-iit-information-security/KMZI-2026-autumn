// МОДУЛЬ 1. Теория чисел и арифметика RSA.
// От внешней библиотеки используется ТОЛЬКО арифметика больших чисел (OpenSSL BIGNUM):
// сложение/умножение/деление/возведение в степень по модулю. Всё остальное
// (расширенный Евклид, Миллер-Рабин, генерация простых, генерация ключей) - своё.
#pragma once
#include <openssl/bn.h>

#include <cstddef>
#include <cstdint>

namespace nt {

// RAII для рабочего контекста BIGNUM
class Ctx {
public:
    Ctx();
    ~Ctx();
    Ctx(const Ctx&) = delete;
    Ctx& operator=(const Ctx&) = delete;
    BN_CTX* get() const { return c_; }
private:
    BN_CTX* c_;
};

// RAII-обёртка над BIGNUM. При уничтожении память ЗАНУЛЯЕТСЯ (BN_clear_free),
// чтобы секретные величины не оставались в куче.
class Big {
public:
    Big();
    explicit Big(unsigned long w);
    ~Big();
    Big(const Big&) = delete;
    Big& operator=(const Big&) = delete;
    Big(Big&& o) noexcept;
    Big& operator=(Big&& o) noexcept;

    BIGNUM* get() { return b_; }
    const BIGNUM* get() const { return b_; }

    void set_word(unsigned long w);
    void from_bytes(const uint8_t* buf, size_t len);       // big-endian
    bool to_bytes_padded(uint8_t* out, size_t len) const;  // big-endian, с ведущими нулями
    int bits() const;
    bool is_zero() const;
    bool is_one() const;
private:
    BIGNUM* b_;
};

// --- НОД и обратный элемент ---------------------------------------------------
// Расширенный алгоритм Евклида: g = gcd(a,b) = a*x + b*y  (a,b >= 0).
void egcd(const Big& a, const Big& b, Big& g, Big& x, Big& y, Ctx& ctx);
// out = a^{-1} mod m. false, если gcd(a,m) != 1.
bool mod_inverse(const Big& a, const Big& m, Big& out, Ctx& ctx);

// --- Модульное возведение в степень ------------------------------------------
// r = base^exp mod mod. secret_exp=true помечает показатель как секретный
// (BN_FLG_CONSTTIME: фиксированное окно + маскированный доступ к таблице).
void mod_pow(Big& r, const Big& base, const Big& exp, const Big& mod, Ctx& ctx,
             bool secret_exp = false);

// --- Простые числа ------------------------------------------------------------
// Тест Миллера-Рабина (случайные основания) + пробное деление малыми простыми.
bool is_probable_prime(const Big& n, int rounds, Ctx& ctx);
// Случайное простое ровно `bits` бит (bits % 8 == 0), два старших бита = 1
// (чтобы N = p*q имело ровно 2*bits бит), gcd(e, p-1) = 1.
void generate_prime(Big& p, int bits, unsigned long e, Ctx& ctx);

// --- Ключи --------------------------------------------------------------------
struct KeyPair {
    Big n, e;                     // открытый ключ (N, e)
    Big d, p, q;                  // секретный ключ (d, p, q)
    Big dp, dq, qinv;             // CRT-компоненты: d mod (p-1), d mod (q-1), q^{-1} mod p
    size_t k = 0;                 // длина модуля в байтах
};

// Генерация RSA-ключа длины `bits` (кратно 16), открытая экспонента e.
// lambda(N) = lcm(p-1, q-1); d = e^{-1} mod lambda(N).
void generate_keypair(int bits, unsigned long e, KeyPair& out, Ctx& ctx);

}  // namespace nt

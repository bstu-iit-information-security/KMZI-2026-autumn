// bigint.hpp -- 256-bit arithmetic with fixed size (heap-free, no dynamic containers).
//
// U256   : 4 x uint64_t limbs, little-endian limb order.
// Mont   : Montgomery arithmetic modulo an odd 256-bit prime (top bit of modulus set).
//
// All functions that may touch secret values (Mont::mul/add/sub/neg, ct_* helpers)
// are branch-free and have data-independent memory access patterns.
// Only Mont::pow() branches, and only on bits of its (PUBLIC) exponent.
#pragma once
#include <cstdint>
#include <cstddef>

__extension__ typedef unsigned __int128 u128;

struct U256 {
    uint64_t w[4];
};

struct Hex64 {          // fixed buffer for the hex representation of a U256
    char s[65];
};

// ---------- constant-time helpers (masks are 0 or 0xFF..FF) ----------
inline uint64_t ct_mask(uint64_t bit) { return 0 - bit; }

inline uint64_t ct_is_zero_u64(uint64_t x) {            // 1 if x==0 else 0
    return 1 ^ ((x | (0 - x)) >> 63);
}

inline uint64_t ct_is_zero(const U256& a) {
    return ct_is_zero_u64(a.w[0] | a.w[1] | a.w[2] | a.w[3]);
}

inline uint64_t ct_eq(const U256& a, const U256& b) {   // XOR accumulator, no early exit
    uint64_t acc = 0;
    for (int i = 0; i < 4; i++) acc |= a.w[i] ^ b.w[i];
    return ct_is_zero_u64(acc);
}

// returns a if mask==all ones, b if mask==0
inline U256 ct_select(uint64_t mask, const U256& a, const U256& b) {
    U256 r;
    for (int i = 0; i < 4; i++) r.w[i] = b.w[i] ^ (mask & (a.w[i] ^ b.w[i]));
    return r;
}

inline void ct_cswap(uint64_t mask, U256& a, U256& b) {
    for (int i = 0; i < 4; i++) {
        uint64_t d = mask & (a.w[i] ^ b.w[i]);
        a.w[i] ^= d;
        b.w[i] ^= d;
    }
}

// r = a + b, returns carry (0/1)
inline uint64_t u256_add(U256& r, const U256& a, const U256& b) {
    uint64_t c = 0;
    for (int i = 0; i < 4; i++) {
        u128 t = (u128)a.w[i] + b.w[i] + c;
        r.w[i] = (uint64_t)t;
        c = (uint64_t)(t >> 64);
    }
    return c;
}

// r = a - b, returns borrow (0/1)
inline uint64_t u256_sub(U256& r, const U256& a, const U256& b) {
    uint64_t br = 0;
    for (int i = 0; i < 4; i++) {
        u128 t = (u128)a.w[i] - b.w[i] - br;
        r.w[i] = (uint64_t)t;
        br = (uint64_t)(t >> 64) & 1;
    }
    return br;
}

// 1 if a < b else 0  (constant time)
inline uint64_t ct_lt(const U256& a, const U256& b) {
    U256 t;
    return u256_sub(t, a, b);
}

inline uint64_t u256_bit(const U256& a, unsigned i) { return (a.w[i >> 6] >> (i & 63)) & 1; }

inline U256 u256_from_u64(uint64_t v) { U256 r = {{v, 0, 0, 0}}; return r; }
inline U256 u256_zero() { U256 r = {{0, 0, 0, 0}}; return r; }

// ---------- I/O (public data only) ----------
bool   u256_from_hex(U256& out, const char* hex);        // big-endian hex, up to 64 digits
Hex64  u256_to_hex(const U256& a);                        // 64 uppercase hex digits
void   u256_from_bytes_be(U256& out, const uint8_t* b32);
void   u256_to_bytes_be(uint8_t* b32, const U256& a);

// volatile wipe that the optimiser may not remove
void secure_zero(void* p, size_t n);

// ---------- Montgomery arithmetic ----------
struct Mont {
    U256     m;       // modulus (odd, 2^255 <= m < 2^256)
    uint64_t n0inv;   // -m^{-1} mod 2^64
    U256     r1;      // R   mod m  (Montgomery form of 1)
    U256     r2;      // R^2 mod m  (R = 2^256)

    void init(const U256& modulus);

    U256 mul(const U256& a, const U256& b) const;   // a*b*R^{-1} mod m
    U256 sqr(const U256& a) const { return mul(a, a); }
    U256 add(const U256& a, const U256& b) const;
    U256 sub(const U256& a, const U256& b) const;
    U256 neg(const U256& a) const;

    U256 to(const U256& a) const   { return mul(a, r2); }
    U256 from(const U256& a) const { return mul(a, u256_from_u64(1)); }

    // base in Montgomery form, exponent is PUBLIC (branches on its bits)
    U256 pow(const U256& base, const U256& exp) const;
    // a^{-1} via Fermat (a^{m-2}); input/output in Montgomery form. inv(0) = 0.
    U256 inv(const U256& a) const;

    // convenience for canonical (non-Montgomery) values modulo m
    U256 mul_mod(const U256& a, const U256& b) const { return mul(mul(a, r2), b); }
    U256 inv_mod(const U256& a) const { return from(inv(to(a))); }
    // reduces a value < 2^256 modulo m (needs m >= 2^255 => one subtraction is enough)
    U256 reduce(const U256& a) const;
};

#include "bigint.hpp"

// ---------------------------------------------------------------- I/O
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool u256_from_hex(U256& out, const char* hex) {
    size_t n = 0;
    while (hex[n]) n++;
    if (n == 0 || n > 64) return false;
    out = u256_zero();
    for (size_t i = 0; i < n; i++) {
        int v = hexval(hex[i]);
        if (v < 0) return false;
        size_t pos = n - 1 - i;                       // nibble index from the least significant end
        out.w[pos / 16] |= (uint64_t)v << ((pos % 16) * 4);
    }
    return true;
}

Hex64 u256_to_hex(const U256& a) {
    static const char* d = "0123456789ABCDEF";
    Hex64 h;
    for (int i = 0; i < 64; i++) {
        int pos = 63 - i;
        h.s[i] = d[(a.w[pos / 16] >> ((pos % 16) * 4)) & 0xF];
    }
    h.s[64] = 0;
    return h;
}

void u256_from_bytes_be(U256& out, const uint8_t* b) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | b[(3 - i) * 8 + j];
        out.w[i] = v;
    }
}

void u256_to_bytes_be(uint8_t* b, const U256& a) {
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) b[(3 - i) * 8 + j] = (uint8_t)(a.w[i] >> (56 - 8 * j));
}

void secure_zero(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while (n--) *v++ = 0;
}

// ---------------------------------------------------------------- Montgomery
U256 Mont::add(const U256& a, const U256& b) const {
    U256 s, d;
    uint64_t carry  = u256_add(s, a, b);
    uint64_t borrow = u256_sub(d, s, m);
    // subtract m iff (a+b >= 2^256) or (s >= m)
    uint64_t sel = carry | (borrow ^ 1);
    return ct_select(ct_mask(sel), d, s);
}

U256 Mont::sub(const U256& a, const U256& b) const {
    U256 d, t;
    uint64_t borrow = u256_sub(d, a, b);
    u256_add(t, d, m);
    return ct_select(ct_mask(borrow), t, d);
}

U256 Mont::neg(const U256& a) const { return sub(u256_zero(), a); }

U256 Mont::mul(const U256& a, const U256& b) const {
    // CIOS Montgomery multiplication, fixed 4x4 limbs, no data-dependent branches
    uint64_t t[6] = {0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 4; j++) {
            u128 s = (u128)a.w[j] * b.w[i] + t[j] + c;
            t[j] = (uint64_t)s;
            c = (uint64_t)(s >> 64);
        }
        u128 s = (u128)t[4] + c;
        t[4] = (uint64_t)s;
        t[5] = (uint64_t)(s >> 64);

        uint64_t q = t[0] * n0inv;
        s = (u128)q * m.w[0] + t[0];
        c = (uint64_t)(s >> 64);
        for (int j = 1; j < 4; j++) {
            s = (u128)q * m.w[j] + t[j] + c;
            t[j - 1] = (uint64_t)s;
            c = (uint64_t)(s >> 64);
        }
        s = (u128)t[4] + c;
        t[3] = (uint64_t)s;
        t[4] = t[5] + (uint64_t)(s >> 64);
        t[5] = 0;
    }
    U256 r = {{t[0], t[1], t[2], t[3]}};
    U256 d;
    uint64_t borrow = u256_sub(d, r, m);
    uint64_t sel = t[4] | (borrow ^ 1);
    return ct_select(ct_mask(sel), d, r);
}

U256 Mont::reduce(const U256& a) const {
    U256 d;
    uint64_t borrow = u256_sub(d, a, m);
    return ct_select(ct_mask(borrow ^ 1), d, a);
}

void Mont::init(const U256& modulus) {
    m = modulus;
    // n0inv = -m^{-1} mod 2^64 by Newton iteration
    uint64_t inv = 1;
    for (int i = 0; i < 6; i++) inv *= 2 - m.w[0] * inv;
    n0inv = 0 - inv;
    // R mod m = 2^256 - m (valid because m >= 2^255)
    U256 zero = u256_zero();
    u256_sub(r1, zero, m);
    // R^2 mod m = 256 modular doublings of R
    U256 x = r1;
    for (int i = 0; i < 256; i++) x = add(x, x);
    r2 = x;
}

U256 Mont::pow(const U256& base, const U256& exp) const {
    U256 r = r1;
    for (int i = 255; i >= 0; i--) {
        r = sqr(r);
        if (u256_bit(exp, (unsigned)i)) r = mul(r, base);   // exponent is public
    }
    return r;
}

U256 Mont::inv(const U256& a) const {
    U256 e, two = u256_from_u64(2);
    u256_sub(e, m, two);
    return pow(a, e);
}

#include "numtheory.hpp"

#include <cstdlib>
#include <cstring>
#include <new>

#include "ct.hpp"
#include "rng.hpp"

namespace nt {

// ---------------------------------------------------------------- Ctx / Big
Ctx::Ctx() {
    c_ = BN_CTX_new();
    if (!c_) throw std::bad_alloc();
}
Ctx::~Ctx() { BN_CTX_free(c_); }

Big::Big() {
    b_ = BN_new();
    if (!b_) throw std::bad_alloc();
}
Big::Big(unsigned long w) : Big() { BN_set_word(b_, w); }
Big::~Big() { BN_clear_free(b_); }
Big::Big(Big&& o) noexcept : b_(o.b_) { o.b_ = nullptr; }
Big& Big::operator=(Big&& o) noexcept {
    if (this != &o) {
        BN_clear_free(b_);
        b_ = o.b_;
        o.b_ = nullptr;
    }
    return *this;
}
void Big::set_word(unsigned long w) { BN_set_word(b_, w); }
void Big::from_bytes(const uint8_t* buf, size_t len) {
    if (!BN_bin2bn(buf, static_cast<int>(len), b_)) throw std::bad_alloc();
}
bool Big::to_bytes_padded(uint8_t* out, size_t len) const {
    return BN_bn2binpad(b_, out, static_cast<int>(len)) == static_cast<int>(len);
}
int Big::bits() const { return BN_num_bits(b_); }
bool Big::is_zero() const { return BN_is_zero(b_) == 1; }
bool Big::is_one() const { return BN_is_one(b_) == 1; }

// ---------------------------------------------------------------- Евклид
void egcd(const Big& a, const Big& b, Big& g, Big& x, Big& y, Ctx& ctx) {
    Big old_r, r, old_s(1), s(0), old_t(0), t(1), q, rem, tmp, tmp2;
    BN_copy(old_r.get(), a.get());
    BN_copy(r.get(), b.get());
    while (!r.is_zero()) {
        BN_div(q.get(), rem.get(), old_r.get(), r.get(), ctx.get());
        BN_copy(old_r.get(), r.get());
        BN_copy(r.get(), rem.get());

        BN_mul(tmp.get(), q.get(), s.get(), ctx.get());           // q*s
        BN_sub(tmp2.get(), old_s.get(), tmp.get());               // old_s - q*s
        BN_copy(old_s.get(), s.get());
        BN_copy(s.get(), tmp2.get());

        BN_mul(tmp.get(), q.get(), t.get(), ctx.get());           // q*t
        BN_sub(tmp2.get(), old_t.get(), tmp.get());               // old_t - q*t
        BN_copy(old_t.get(), t.get());
        BN_copy(t.get(), tmp2.get());
    }
    BN_copy(g.get(), old_r.get());
    BN_copy(x.get(), old_s.get());
    BN_copy(y.get(), old_t.get());
}

bool mod_inverse(const Big& a, const Big& m, Big& out, Ctx& ctx) {
    Big g, x, y;
    egcd(a, m, g, x, y, ctx);
    if (!g.is_one()) return false;
    BN_nnmod(out.get(), x.get(), m.get(), ctx.get());  // x может быть отрицательным
    return true;
}

// ---------------------------------------------------------------- modpow
void mod_pow(Big& r, const Big& base, const Big& exp, const Big& mod, Ctx& ctx,
             bool secret_exp) {
    Big e2;
    BN_copy(e2.get(), exp.get());
    if (secret_exp) BN_set_flags(e2.get(), BN_FLG_CONSTTIME);
    if (BN_mod_exp(r.get(), base.get(), e2.get(), mod.get(), ctx.get()) != 1)
        throw std::bad_alloc();
}

// ---------------------------------------------------------------- простые
namespace {
constexpr int MAX_SMALL = 2000;
struct SmallPrimes {
    uint16_t v[400];
    int n = 0;
    SmallPrimes() {
        bool comp[MAX_SMALL + 1] = {};
        for (int i = 2; i <= MAX_SMALL; ++i) {
            if (comp[i]) continue;
            v[n++] = static_cast<uint16_t>(i);
            for (int j = i * i; j <= MAX_SMALL; j += i) comp[j] = true;
        }
    }
};
const SmallPrimes& small_primes() {
    static const SmallPrimes sp;
    return sp;
}
constexpr size_t MAX_BYTES = 1100;  // до ~8800 бит
}  // namespace

bool is_probable_prime(const Big& n, int rounds, Ctx& ctx) {
    if (BN_cmp(n.get(), BN_value_one()) <= 0) return false;
    const SmallPrimes& sp = small_primes();
    for (int i = 0; i < sp.n; ++i) {
        if (BN_is_word(n.get(), sp.v[i])) return true;
        if (BN_mod_word(n.get(), sp.v[i]) == 0) return false;
    }
    // n - 1 = 2^s * d, d нечётно
    Big nm1, nm3, d, a, x;
    BN_sub(nm1.get(), n.get(), BN_value_one());
    int s = 0;
    while (!BN_is_bit_set(nm1.get(), s)) ++s;
    BN_rshift(d.get(), nm1.get(), s);
    Big three(3);
    BN_sub(nm3.get(), n.get(), three.get());

    const size_t nbytes = (static_cast<size_t>(n.bits()) + 7) / 8 + 8;  // +64 бит: смещение mod ничтожно
    uint8_t buf[MAX_BYTES + 8];
    if (nbytes > sizeof buf) std::abort();

    for (int r = 0; r < rounds; ++r) {
        rng::random_bytes(buf, nbytes);
        a.from_bytes(buf, nbytes);
        BN_nnmod(a.get(), a.get(), nm3.get(), ctx.get());   // [0, n-4]
        BN_add_word(a.get(), 2);                            // [2, n-2]

        mod_pow(x, a, d, n, ctx);
        if (x.is_one() || BN_cmp(x.get(), nm1.get()) == 0) continue;
        bool composite = true;
        for (int i = 1; i < s; ++i) {
            BN_mod_sqr(x.get(), x.get(), n.get(), ctx.get());
            if (BN_cmp(x.get(), nm1.get()) == 0) { composite = false; break; }
        }
        if (composite) return false;
    }
    return true;
}

void generate_prime(Big& p, int bits, unsigned long e, Ctx& ctx) {
    if (bits % 8 != 0 || static_cast<size_t>(bits / 8) > MAX_BYTES) std::abort();
    const size_t nbytes = static_cast<size_t>(bits / 8);
    uint8_t buf[MAX_BYTES];
    for (;;) {
        rng::random_bytes(buf, nbytes);
        buf[0] |= 0xC0;               // два старших бита
        buf[nbytes - 1] |= 0x01;      // нечётное
        p.from_bytes(buf, nbytes);
        // gcd(e, p-1) = 1  <=>  p mod e != 1 (e простое)
        if (BN_mod_word(p.get(), e) == 1) continue;
        // 2048-битные p,q: 8 раундов M-R + пробное деление (ошибка << 2^-80 для случайных кандидатов)
        if (is_probable_prime(p, 8, ctx)) break;
    }
    ct::secure_zero(buf, sizeof buf);
}

// ---------------------------------------------------------------- ключи
void generate_keypair(int bits, unsigned long e_val, KeyPair& K, Ctx& ctx) {
    const int half = bits / 2;
    K.e.set_word(e_val);
    K.k = static_cast<size_t>(bits) / 8;
    Big pm1, qm1, g, x, y, lambda, tmp, diff;
    for (;;) {
        generate_prime(K.p, half, e_val, ctx);
        generate_prime(K.q, half, e_val, ctx);
        int c = BN_cmp(K.p.get(), K.q.get());
        if (c == 0) continue;
        if (c < 0) BN_swap(K.p.get(), K.q.get());  // p > q

        // |p - q| должно быть велико (защита от факторизации Ферма)
        BN_sub(diff.get(), K.p.get(), K.q.get());
        if (diff.bits() <= half - 100) continue;

        BN_mul(K.n.get(), K.p.get(), K.q.get(), ctx.get());
        if (K.n.bits() != bits) continue;

        // lambda(N) = lcm(p-1, q-1) = (p-1)(q-1) / gcd(p-1, q-1)
        BN_sub(pm1.get(), K.p.get(), BN_value_one());
        BN_sub(qm1.get(), K.q.get(), BN_value_one());
        egcd(pm1, qm1, g, x, y, ctx);
        BN_mul(tmp.get(), pm1.get(), qm1.get(), ctx.get());
        BN_div(lambda.get(), nullptr, tmp.get(), g.get(), ctx.get());

        // d = e^{-1} mod lambda; d должно быть > 2^(bits/2) (иначе атака Винера/Бонэ-Дерфи)
        if (!mod_inverse(K.e, lambda, K.d, ctx)) continue;
        if (K.d.bits() <= half) continue;

        // CRT-компоненты
        BN_nnmod(K.dp.get(), K.d.get(), pm1.get(), ctx.get());
        BN_nnmod(K.dq.get(), K.d.get(), qm1.get(), ctx.get());
        if (!mod_inverse(K.q, K.p, K.qinv, ctx)) continue;
        break;
    }
}

}  // namespace nt

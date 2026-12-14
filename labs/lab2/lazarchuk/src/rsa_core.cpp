#include "rsa_core.hpp"

#include "ct.hpp"

namespace rsa {
using nt::Big;
using nt::Ctx;

void encrypt(const Big& m, const Big& n, const Big& e, Big& c, Ctx& ctx) {
    nt::mod_pow(c, m, e, n, ctx, /*secret_exp=*/false);  // e открыт
}

void decrypt_plain(const nt::KeyPair& key, const Big& c, Big& m, Ctx& ctx) {
    nt::mod_pow(m, c, key.d, key.n, ctx, /*secret_exp=*/true);
}

void garner(const Big& c, const Big& p, const Big& q, const Big& dp, const Big& dq,
            const Big& qinv, Big& m, Ctx& ctx) {
    Big cp, cq, m1, m2, diff, h, t;
    // c приводится по каждому модулю (BN_mod_exp сделал бы это и сам, но явно нагляднее)
    BN_nnmod(cp.get(), c.get(), p.get(), ctx.get());
    BN_nnmod(cq.get(), c.get(), q.get(), ctx.get());

    nt::mod_pow(m1, cp, dp, p, ctx, true);  // m1 = c^dp mod p
    nt::mod_pow(m2, cq, dq, q, ctx, true);  // m2 = c^dq mod q

    // h = qinv * (m1 - m2) mod p.  Если m1 - m2 < 0, прибавляем p.
    BN_sub(diff.get(), m1.get(), m2.get());
    if (BN_is_negative(diff.get())) BN_add(diff.get(), diff.get(), p.get());
    // (m1 - m2) может оказаться >= p, если m2 > p; нормализуем по модулю p
    BN_nnmod(diff.get(), diff.get(), p.get(), ctx.get());
    BN_mod_mul(h.get(), qinv.get(), diff.get(), p.get(), ctx.get());

    // m = m2 + h*q
    BN_mul(t.get(), h.get(), q.get(), ctx.get());
    BN_add(m.get(), m2.get(), t.get());
}

void decrypt_crt(const nt::KeyPair& key, const Big& c, Big& m, Ctx& ctx) {
    garner(c, key.p, key.q, key.dp, key.dq, key.qinv, m, ctx);
}

bool encrypt_bytes(const Big& n, const Big& e, const uint8_t* m, size_t k, uint8_t* c) {
    Ctx ctx;
    Big mb, cb;
    mb.from_bytes(m, k);
    if (BN_cmp(mb.get(), n.get()) >= 0) return false;
    encrypt(mb, n, e, cb, ctx);
    return cb.to_bytes_padded(c, k);
}

bool decrypt_crt_bytes(const nt::KeyPair& key, const uint8_t* c, size_t k, uint8_t* m) {
    Ctx ctx;
    Big cb, mb;
    cb.from_bytes(c, k);
    if (BN_cmp(cb.get(), key.n.get()) >= 0) return false;
    decrypt_crt(key, cb, mb, ctx);
    bool ok = mb.to_bytes_padded(m, k);
    return ok;
}

}  // namespace rsa

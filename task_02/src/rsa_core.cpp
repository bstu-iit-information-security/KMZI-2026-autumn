#include "rsa_core.hpp"

namespace {

bool in_range(const Bn& message, const Bn& n) {
    return !BN_is_negative(message.raw()) && BN_cmp(message.raw(), n.raw()) < 0;
}

}

bool RsaCore::encrypt(Bn& cipher, const Bn& message, const Bn& e, const Bn& n) {
    if (!in_range(message, n)) {
        return false;
    }
    return RsaMath::mod_exp(cipher, message, e, n);
}

bool RsaCore::decrypt_crt(Bn& message, const Bn& cipher, const RsaPrivateKey& key) {
    if (!in_range(cipher, key.n)) {
        return false;
    }

    Bn m1;
    Bn m2;
    if (!RsaMath::mod_exp(m1, cipher, key.dp, key.p)) {
        return false;
    }
    if (!RsaMath::mod_exp(m2, cipher, key.dq, key.q)) {
        return false;
    }

    BN_CTX* ctx = BN_CTX_new();
    if (ctx == nullptr) {
        return false;
    }
    BN_CTX_start(ctx);
    BIGNUM* diff = BN_CTX_get(ctx);
    BIGNUM* h = BN_CTX_get(ctx);
    BIGNUM* hq = BN_CTX_get(ctx);
    BIGNUM* m = BN_CTX_get(ctx);
    bool ok = diff != nullptr && h != nullptr && hq != nullptr && m != nullptr;
    ok = ok && BN_mod_sub(diff, m1.raw(), m2.raw(), key.p.raw(), ctx) == 1;
    ok = ok && BN_mod_mul(h, key.qinv.raw(), diff, key.p.raw(), ctx) == 1;
    ok = ok && BN_mul(hq, h, key.q.raw(), ctx) == 1;
    ok = ok && BN_add(m, m2.raw(), hq) == 1;
    ok = ok && BN_copy(message.raw(), m) != nullptr;
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

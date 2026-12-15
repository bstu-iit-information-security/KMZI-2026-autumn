#include "stb_sign.hpp"

#include "ct.hpp"
#include "sha256.hpp"

#include <windows.h>
#include <wincrypt.h>

#include <cstring>

namespace {

// DER-кодировка OID для SHA-256 (2.16.840.1.101.3.4.2.1).
// В стандарте здесь стоит OID belt-hash; так как хэш заменён на SHA-256,
// используется его OID. Длина (11 байт) совпадает с belt-OID.
const uint8_t kHashOid[11] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                              0x65, 0x03, 0x04, 0x02, 0x01};

bool scalar_valid(const Mod& fn, const U256& d) {
    return !u256::is_zero(d) && u256::compare(d, fn.modulus()) < 0;
}

// S0 + 2^l, l = 128. S0 < 2^128, поэтому сумма занимает 129 бит.
U256 add_two_pow_l(const U256& s0) {
    U256 t = s0;
    t.w[2] |= 1ull;  // 2^128
    return t;
}

// Constant-time rejection sampling: всегда выполняется 64 попытки,
// первое допустимое значение переносится маской. Время не зависит от того,
// на какой попытке найдено k.
bool random_scalar_ct(const Mod& fn, U256& out) {
    constexpr int kAttempts = 64;
    uint8_t pool[kAttempts * 32];

    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextA(&provider, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return false;
    }
    const BOOL ok = CryptGenRandom(provider, static_cast<DWORD>(sizeof(pool)), pool);
    CryptReleaseContext(provider, 0);
    if (ok != TRUE) {
        return false;
    }

    U256 result;
    u256::zero(result);
    uint64_t found = 0;
    for (int i = 0; i < kAttempts; ++i) {
        U256 candidate;
        u256::from_bytes(candidate, pool + 32 * i, 32);

        const uint64_t nonzero = ct::ct_is_zero_u64(candidate.w[0] | candidate.w[1] |
                                                    candidate.w[2] | candidate.w[3]) ^ 1u;
        const uint64_t valid = ct::ct_lt_u256(candidate, fn.modulus()) & nonzero;
        const uint64_t use = valid & (found ^ 1u);

        result = u256::select(result, candidate, use);
        found |= valid;
    }

    out = result;
    return found != 0;
}

}  // namespace

U256 StbSign::hash_scalar(const Mod& fn, const uint8_t hash[kHashLen]) {
    U256 h;
    u256::from_bytes(h, hash, kHashLen);
    return fn.reduce(h);
}

U256 StbSign::compute_s0(const Curve& /*curve*/, const U256& rx,
                         const uint8_t hash[kHashLen]) {
    uint8_t buf[sizeof(kHashOid) + 32 + kHashLen];
    std::memcpy(buf, kHashOid, sizeof(kHashOid));
    u256::to_bytes(rx, buf + sizeof(kHashOid));
    std::memcpy(buf + sizeof(kHashOid) + 32, hash, kHashLen);

    uint8_t digest[Sha256::kDigestLen];
    Sha256::hash(buf, sizeof(buf), digest);

    U256 s0;
    u256::from_bytes(s0, digest, static_cast<int>(kS0Len));
    return s0;
}

bool StbSign::public_key(const Curve& curve, const U256& d, PointAff& q) {
    if (!scalar_valid(curve.order(), d)) {
        return false;
    }
    const PointJac p = ct::secure_mul(curve, curve.generator(), d);
    q = ec_to_affine(curve, p);
    return !q.infinity && curve.on_curve(q);
}

bool StbSign::generate_key(const Curve& curve, EcKeyPair& key) {
    if (!random_scalar_ct(curve.order(), key.d)) {
        return false;
    }
    return public_key(curve, key.d, key.q);
}

bool StbSign::ecdh_shared(const Curve& curve, const U256& d, const PointAff& peer,
                          U256& shared_x) {
    if (!scalar_valid(curve.order(), d) || peer.infinity || !curve.on_curve(peer)) {
        return false;
    }
    const PointJac p = ec_from_affine(curve, peer.x, peer.y);
    const PointAff shared = ec_to_affine(curve, ct::secure_mul(curve, p, d));
    if (shared.infinity) {
        return false;
    }
    shared_x = shared.x;
    return true;
}

bool StbSign::sign_with_k(const Curve& curve, const U256& d, const uint8_t hash[kHashLen],
                          const U256& k, StbSignature& sig) {
    const Mod& fn = curve.order();
    if (!scalar_valid(fn, d) || !scalar_valid(fn, k)) {
        return false;
    }

    // R = k·G; R = O отбраковывается (вероятность пренебрежимо мала).
    const PointAff r_point =
        ec_to_affine(curve, ct::secure_mul(curve, curve.generator(), k));
    if (r_point.infinity) {
        return false;
    }

    // S0 = <h(OID(h) || <R>_2l || H)>_l.
    sig.s0 = compute_s0(curve, r_point.x, hash);

    // S1 = (k − H − (S0 + 2^l)·d) mod q.
    const U256 h = hash_scalar(fn, hash);
    const U256 t = add_two_pow_l(sig.s0);

    const U256 km = fn.to_mont(k);
    const U256 hm = fn.to_mont(h);
    const U256 tm = fn.to_mont(t);
    const U256 dm = fn.to_mont(d);

    sig.s1 = fn.from_mont(fn.sub(fn.sub(km, hm), fn.mul(tm, dm)));
    return true;
}

bool StbSign::sign(const Curve& curve, const U256& d, const uint8_t hash[kHashLen],
                   StbSignature& sig) {
    for (int attempt = 0; attempt < 32; ++attempt) {
        U256 k;
        if (!random_scalar_ct(curve.order(), k)) {
            return false;
        }
        if (sign_with_k(curve, d, hash, k, sig)) {
            return true;
        }
    }
    return false;
}

bool StbSign::verify(const Curve& curve, const PointAff& q, const uint8_t hash[kHashLen],
                     const StbSignature& sig) {
    const Mod& fn = curve.order();
    if (q.infinity || !curve.on_curve(q)) {
        return false;
    }
    // S0 должен занимать ровно l бит, S1 — быть меньше q.
    if (sig.s0.w[2] != 0 || sig.s0.w[3] != 0) {
        return false;
    }
    if (u256::compare(sig.s1, fn.modulus()) >= 0) {
        return false;
    }

    const U256 h = hash_scalar(fn, hash);

    // (S1 + H) mod q.
    const U256 s1h = fn.from_mont(fn.add(fn.to_mont(sig.s1), fn.to_mont(h)));
    const U256 t = add_two_pow_l(sig.s0);

    // R' = ((S1 + H) mod q)·G + (S0 + 2^l)·Q.
    const PointJac p1 = ct::secure_mul(curve, curve.generator(), s1h);
    const PointJac p2 = ct::secure_mul(curve, ec_from_affine(curve, q.x, q.y), t);
    const PointAff r_point = ec_to_affine(curve, ec_add(curve, p1, p2));
    if (r_point.infinity) {
        return false;
    }

    const U256 t0 = compute_s0(curve, r_point.x, hash);
    return ct::ct_equal_u256(t0, sig.s0) != 0;
}

void StbSign::serialize(const StbSignature& sig, uint8_t out[kSignatureLen]) {
    uint8_t bytes[32];
    u256::to_bytes(sig.s0, bytes);
    std::memcpy(out, bytes + 16, kS0Len);
    u256::to_bytes(sig.s1, out + kS0Len);
}

bool StbSign::deserialize(const uint8_t in[kSignatureLen], StbSignature& sig) {
    if (in == nullptr) {
        return false;
    }
    u256::from_bytes(sig.s0, in, static_cast<int>(kS0Len));
    u256::from_bytes(sig.s1, in + kS0Len, static_cast<int>(kS1Len));
    return true;
}

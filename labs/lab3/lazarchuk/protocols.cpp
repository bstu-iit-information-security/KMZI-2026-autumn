#include "protocols.hpp"
#include "ct.hpp"

bool KeyPairFromPrivate(const Curve& c, const U256& d, KeyPair& kp) {
    if (ct_is_zero(d) || !ct_lt(d, c.q)) return false;
    kp.d = d;
    kp.Q = ct::SecureMultiply(c, d, c.G);
    return !kp.Q.inf;
}

bool GenerateKeyPair(const Curve& c, KeyPair& kp) {
    U256 d;
    if (!ct::GenerateScalar(c, d)) return false;
    bool ok = KeyPairFromPrivate(c, d, kp);
    secure_zero(&d, sizeof d);
    return ok;
}

bool ECDH(const Curve& c, const U256& d, const Point& peerQ, U256& sharedX) {
    // public-key validation (public data)
    if (peerQ.inf || !c.IsOnCurve(peerQ)) return false;
    Point K = ct::SecureMultiply(c, d, peerQ);
    if (K.inf) return false;
    U256 y;
    c.ToAffine(K, sharedX, y);
    return true;
}

U256 HashToScalar(const Curve& c, const U256& H) {
    U256 e = c.fq.reduce(H);                        // H < 2^256 < 2q: one subtraction suffices
    uint64_t z = ct_is_zero(e);
    return ct_select(ct_mask(z), u256_from_u64(1), e);
}

bool StbSign(const Curve& c, const U256& d, const U256& H, Signature& sig) {
    if (ct_is_zero(d) || !ct_lt(d, c.q)) return false;
    U256 e = HashToScalar(c, H);

    for (int attempt = 0; attempt < 16; attempt++) {
        U256 k;
        if (!ct::GenerateScalar(c, k)) return false;          // 1. k in (0,q), constant time
        Point C = ct::SecureMultiply(c, k, c.G);              // 2. C = k*G
        if (C.inf) { secure_zero(&k, sizeof k); continue; }
        U256 xc, yc;
        c.ToAffine(C, xc, yc);
        U256 r = c.fq.reduce(xc);                             // 3. r = x_c mod q (x_c < p < 2^256)
        if (ct_is_zero(r)) { secure_zero(&k, sizeof k); continue; }   // negligible, public event
        // 4. s = r*d + k*e mod q
        U256 s = c.fq.add(c.fq.mul_mod(r, d), c.fq.mul_mod(k, e));
        secure_zero(&k, sizeof k);
        if (ct_is_zero(s)) continue;
        sig.r = r;
        sig.s = s;
        return true;                                          // 5. signature (r, s)
    }
    return false;
}

bool StbVerify(const Curve& c, const Point& Q, const U256& H, const Signature& sig) {
    // 1. 0 < r, s < q
    if (ct_is_zero(sig.r) || !ct_lt(sig.r, c.q)) return false;
    if (ct_is_zero(sig.s) || !ct_lt(sig.s, c.q)) return false;
    if (Q.inf || !c.IsOnCurve(Q)) return false;

    U256 e  = HashToScalar(c, H);
    U256 v  = c.fq.inv_mod(e);                                // 2. v = e^{-1} mod q
    U256 z1 = c.fq.mul_mod(sig.s, v);                         // 3. z1 = s*v
    U256 z2 = c.fq.neg(c.fq.mul_mod(sig.r, v));               //    z2 = -r*v
    Point C1 = c.Multiply(z1, c.G);                           // 4. C' = z1*G + z2*Q
    Point C2 = c.Multiply(z2, Q);
    Point Cp = c.Add(C1, C2);
    if (Cp.inf) return false;
    U256 x, y;
    c.ToAffine(Cp, x, y);
    U256 R = c.fq.reduce(x);                                  // 5. R = x_c' mod q
    return ct_eq(R, sig.r) == 1;
}

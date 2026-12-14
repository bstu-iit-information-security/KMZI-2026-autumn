#include "ct.hpp"
#include "rng.hpp"

namespace ct {

uint64_t SecureCompare(const U256& A, const U256& B) { return ct_eq(A, B); }

uint64_t SecureComparePoint(const Point& A, const Point& B) {
    uint64_t acc = A.inf ^ B.inf;
    for (int i = 0; i < 4; i++) {
        acc |= A.x.w[i] ^ B.x.w[i];
        acc |= A.y.w[i] ^ B.y.w[i];
    }
    return ct_is_zero_u64(acc);
}

void CSwapPoint(uint64_t mask, Point& A, Point& B) {
    ct_cswap(mask, A.x, B.x);
    ct_cswap(mask, A.y, B.y);
    uint64_t d = mask & (A.inf ^ B.inf);
    A.inf ^= d;
    B.inf ^= d;
}

// ---- scalar lifting: k' = k + q or k + 2q, chosen so that bit 256 of k' is ALWAYS 1.
// Then the ladder has a fixed length (257 bits) and starts from (P, 2P), so the point at
// infinity never appears inside the ladder. k'*P = k*P because q*P = O.
struct Scalar5 { uint64_t w[5]; };

static Scalar5 LiftScalar(const Curve& c, const U256& k) {
    Scalar5 s1, s2;
    U256 t;
    s1.w[4] = u256_add(t, k, c.q);                    // k + q   (up to 257 bits)
    for (int i = 0; i < 4; i++) s1.w[i] = t.w[i];

    uint64_t carry = 0;                                // s2 = s1 + q
    for (int i = 0; i < 4; i++) {
        u128 v = (u128)s1.w[i] + c.q.w[i] + carry;
        s2.w[i] = (uint64_t)v;
        carry = (uint64_t)(v >> 64);
    }
    s2.w[4] = s1.w[4] + carry;

    uint64_t mask = ct_mask(s1.w[4] & 1);              // bit 256 of s1
    Scalar5 r;
    for (int i = 0; i < 5; i++) r.w[i] = s2.w[i] ^ (mask & (s1.w[i] ^ s2.w[i]));
    return r;
}

Point MontgomeryLadder(const Curve& c, const U256& k, const Point& P) {
    if (P.inf) return c.Infinity();
    Scalar5 kp = LiftScalar(c, k);                     // bit 256 == 1

    Point R0 = P;                                      // invariant: R1 - R0 = P
    Point R1 = c.DoubleRaw(P);
    for (int i = 255; i >= 0; i--) {
        uint64_t bit  = (kp.w[i >> 6] >> (i & 63)) & 1;
        uint64_t mask = ct_mask(bit);
        CSwapPoint(mask, R0, R1);                      // bit=1: swap roles
        R1 = c.AddDistinct(R0, R1);                    // always one addition ...
        R0 = c.DoubleRaw(R0);                          // ... and one doubling
        CSwapPoint(mask, R0, R1);
    }
    secure_zero(&kp, sizeof kp);
    return R0;
}

Point RandomPoint(const Curve& c) {
    for (;;) {
        uint8_t buf[33];
        RandomBytes(buf, sizeof buf);
        U256 x;
        u256_from_bytes_be(x, buf);
        if (!ct_lt(x, c.fp.m)) continue;               // random data only: branch is harmless
        U256 xm  = c.fp.to(x);
        U256 rhs = c.Rhs(xm);
        uint64_t ok;
        U256 y = c.Sqrt(rhs, ok);
        if (!ok || ct_is_zero(y)) continue;            // ~50% of x have no root
        y = ct_select(ct_mask(buf[32] & 1), c.fp.neg(y), y);
        Point R;
        R.x = xm; R.y = y; R.inf = 0;
        return R;                                       // cofactor 1 => R has order q
    }
}

Point SecureMultiply(const Curve& c, const U256& k, const Point& P) {
    // validation of PUBLIC data (point)
    if (P.inf || !c.IsOnCurve(P)) return c.Infinity();
    // Weak / invalid scalars: k = 0, k = 1, k = q-1, k >= q. For k = +-1 the affine ladder meets
    // the point at infinity in its last step (m*P = O), where the affine formulas break down.
    // Valid secret keys never take these values, so the (single) branch below only fires for
    // keys that are rejected anyway; the flag is computed with masks, without early exits.
    U256 qm1;
    u256_sub(qm1, c.q, u256_from_u64(1));
    uint64_t weak = ct_is_zero(k) | ct_eq(k, u256_from_u64(1)) | ct_eq(k, qm1) | (1 ^ ct_lt(k, c.q));
    if (weak) return c.Infinity();

    for (int attempt = 0; attempt < 16; attempt++) {
        Point R = RandomPoint(c);
        if (ct_eq(P.x, R.x)) continue;                 // P == +-R, probability 2/q; random event
        Point S = c.AddDistinct(P, R);                 // S = P + R   (blinded base point)
        Point A = MontgomeryLadder(c, k, S);           // k*(P+R)
        Point B = MontgomeryLadder(c, k, R);           // k*R
        Point Q = c.Add(A, c.Neg(B));                  // k*P = A - B
        if (!c.IsOnCurve(Q)) return c.Infinity();      // cheap sanity check of the result
        return Q;
    }
    return c.Infinity();
}

bool GenerateScalar(const Curve& c, U256& k) {
    uint64_t found = 0;
    U256 res = u256_zero();
    for (int it = 0; it < 100; it++) {                 // fixed iteration count
        uint8_t buf[32];
        RandomBytes(buf, sizeof buf);
        U256 cand;
        u256_from_bytes_be(cand, buf);
        secure_zero(buf, sizeof buf);
        uint64_t valid = ct_lt(cand, c.q) & (1 ^ ct_is_zero(cand));   // 0 < cand < q
        uint64_t take  = valid & (found ^ 1);                          // first valid only
        res   = ct_select(ct_mask(take), cand, res);                   // CMOV
        found |= valid;
        secure_zero(&cand, sizeof cand);
    }
    k = res;
    secure_zero(&res, sizeof res);
    return found == 1;
}

}  // namespace ct

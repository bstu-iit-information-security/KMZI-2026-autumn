#include "ec.hpp"

// bign-curve256v1, STB 34.101.45. p = 2^256 - 189, a = p - 3, cofactor 1.
const CurveHex STB_CURVE256V1 = {
    /* p  */ "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43",
    /* a  */ "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF40",
    /* b  */ "77CE6C1515F3A8EDD2C13AABE4D8FBBE4CF55069978B9253B22E7D6BD69C03F1",
    /* q  */ "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD95C8ED60DFB4DFC7E5ABF99263D6607",
    /* Gx */ "0",
    /* Gy */ "6BF7FC3CFB16D69F5CE4C9A351D6835D78913966C408F6521E29CF1804516A93",
};

bool Curve::Init(const CurveHex& h) {
    U256 P, A, B, Q, gx, gy;
    if (!u256_from_hex(P, h.p) || !u256_from_hex(A, h.a) || !u256_from_hex(B, h.b) ||
        !u256_from_hex(Q, h.q) || !u256_from_hex(gx, h.gx) || !u256_from_hex(gy, h.gy))
        return false;
    // Montgomery code requires the top bit set and odd moduli
    if (!(u256_bit(P, 255) && (P.w[0] & 1) && u256_bit(Q, 255) && (Q.w[0] & 1))) return false;
    if ((P.w[0] & 3) != 3) return false;                 // sqrt via (p+1)/4 needs p = 3 mod 4
    fp.init(P);
    fq.init(Q);
    a = fp.to(A);
    b = fp.to(B);
    q = Q;
    // (p+1)/4 = (p >> 2) + 1   (p = 3 mod 4)
    U256 t;
    for (int i = 0; i < 4; i++) {
        t.w[i] = (P.w[i] >> 2) | (i < 3 ? (P.w[i + 1] << 62) : 0);
    }
    u256_add(p_plus1_div4, t, u256_from_u64(1));
    G = FromAffine(gx, gy);
    return IsOnCurve(G);
}

Point Curve::Infinity() const {
    Point O;
    O.x = u256_zero();
    O.y = u256_zero();
    O.inf = 1;
    return O;
}

Point Curve::FromAffine(const U256& x, const U256& y) const {
    Point P;
    P.x = fp.to(x);
    P.y = fp.to(y);
    P.inf = 0;
    return P;
}

void Curve::ToAffine(const Point& P, U256& x, U256& y) const {
    x = fp.from(P.x);
    y = fp.from(P.y);
}

U256 Curve::Rhs(const U256& x) const {
    U256 x2 = fp.sqr(x);
    U256 x3 = fp.mul(x2, x);
    return fp.add(fp.add(x3, fp.mul(a, x)), b);
}

bool Curve::IsOnCurve(const Point& P) const {
    if (P.inf) return true;
    return ct_eq(fp.sqr(P.y), Rhs(P.x)) == 1;
}

bool Curve::PointsEqual(const Point& P, const Point& Q) const {
    if (P.inf || Q.inf) return P.inf == Q.inf;
    return ct_eq(P.x, Q.x) && ct_eq(P.y, Q.y);
}

Point Curve::Neg(const Point& P) const {
    Point R = P;
    R.y = fp.neg(P.y);          // -0 = 0, so O keeps its representation (0,0,inf=1)
    return R;
}

// s = (y2-y1)/(x2-x1); x3 = s^2-x1-x2; y3 = s(x1-x3)-y1
Point Curve::AddDistinct(const Point& P, const Point& Q) const {
    U256 dx = fp.sub(Q.x, P.x);
    U256 dy = fp.sub(Q.y, P.y);
    U256 s  = fp.mul(dy, fp.inv(dx));
    U256 x3 = fp.sub(fp.sub(fp.sqr(s), P.x), Q.x);
    U256 y3 = fp.sub(fp.mul(s, fp.sub(P.x, x3)), P.y);
    Point R;
    R.x = x3; R.y = y3; R.inf = 0;
    return R;
}

// s = (3x^2+a)/(2y); x3 = s^2-2x; y3 = s(x-x3)-y
Point Curve::DoubleRaw(const Point& P) const {
    U256 x2  = fp.sqr(P.x);
    U256 num = fp.add(fp.add(fp.add(x2, x2), x2), a);
    U256 den = fp.add(P.y, P.y);
    U256 s   = fp.mul(num, fp.inv(den));
    U256 x3  = fp.sub(fp.sqr(s), fp.add(P.x, P.x));
    U256 y3  = fp.sub(fp.mul(s, fp.sub(P.x, x3)), P.y);
    Point R;
    R.x = x3; R.y = y3; R.inf = 0;
    return R;
}

Point Curve::Double(const Point& P) const {
    if (P.inf) return P;
    if (ct_is_zero(P.y)) return Infinity();      // 2-torsion point
    return DoubleRaw(P);
}

Point Curve::Add(const Point& P, const Point& Q) const {
    if (P.inf) return Q;
    if (Q.inf) return P;
    if (ct_eq(P.x, Q.x)) {
        if (ct_eq(P.y, Q.y)) return Double(P);
        return Infinity();                        // Q = -P
    }
    return AddDistinct(P, Q);
}

Point Curve::Multiply(const U256& k, const Point& P) const {
    Point R = Infinity();
    for (int i = 255; i >= 0; i--) {
        R = Double(R);
        if (u256_bit(k, (unsigned)i)) R = Add(R, P);   // PUBLIC scalars only!
    }
    return R;
}

U256 Curve::Sqrt(const U256& v, uint64_t& ok) const {
    U256 r = fp.pow(v, p_plus1_div4);
    ok = ct_eq(fp.sqr(r), v);
    return r;
}

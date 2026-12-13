#include "ec.hpp"
#include <random>

Curve CURVE = {
    from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
    from_hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),
    from_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
};

std::string to_hex(const mpz_class& x) {
    return x.get_str(16);
}

mpz_class from_hex(const std::string& s) {
    mpz_class r(0);
    if (!s.empty()) mpz_set_str(r.get_mpz_t(), s.c_str(), 16);
    return r;
}

mpz_class fmod(mpz_class x) {
    x %= CURVE.p;
    if (x < 0) x += CURVE.p;
    return x;
}

mpz_class finv(const mpz_class& x) {
    mpz_class r, e = CURVE.p - 2;
    mpz_powm(r.get_mpz_t(), x.get_mpz_t(), e.get_mpz_t(), CURVE.p.get_mpz_t());
    return r;
}

mpz_class cmov(unsigned long bit, const mpz_class& s, const mpz_class& d) {
    return fmod(d + mpz_class(bit) * (s - d));
}

Point pt_infinity() {
    return Point{mpz_class(0), mpz_class(1), mpz_class(0)};
}

Point pt_from_affine(const mpz_class& x, const mpz_class& y) {
    return Point{fmod(x), fmod(y), mpz_class(1)};
}

bool pt_is_infinity(const Point& P) {
    return P.Z == 0;
}

bool pt_on_curve(const Point& P) {
    if (pt_is_infinity(P)) return true;
    mpz_class x = pt_x(P), y = pt_y(P);
    return fmod(y * y) == fmod(x * x * x + CURVE.a * x + CURVE.b);
}

mpz_class pt_x(const Point& P) {
    if (pt_is_infinity(P)) return mpz_class(0);
    mpz_class z2 = fmod(P.Z * P.Z);
    return fmod(P.X * finv(z2));
}

mpz_class pt_y(const Point& P) {
    if (pt_is_infinity(P)) return mpz_class(0);
    mpz_class z3 = fmod(P.Z * P.Z * P.Z);
    return fmod(P.Y * finv(z3));
}

Point pt_dbl(const Point& P) {
    mpz_class Y2 = fmod(P.Y * P.Y);
    mpz_class S = fmod(4 * P.X * Y2);
    mpz_class Z2 = fmod(P.Z * P.Z);
    mpz_class M = fmod(3 * P.X * P.X + CURVE.a * fmod(Z2 * Z2));
    mpz_class X3 = fmod(M * M - 2 * S);
    mpz_class Y3 = fmod(M * (S - X3) - 8 * fmod(Y2 * Y2));
    mpz_class Z3 = fmod(2 * P.Y * P.Z);
    return Point{X3, Y3, Z3};
}

Point pt_add(const Point& P, const Point& Q) {
    mpz_class Z1Z1 = fmod(P.Z * P.Z);
    mpz_class Z2Z2 = fmod(Q.Z * Q.Z);
    mpz_class U1 = fmod(P.X * Z2Z2);
    mpz_class U2 = fmod(Q.X * Z1Z1);
    mpz_class S1 = fmod(P.Y * Z2Z2 * Q.Z);
    mpz_class S2 = fmod(Q.Y * Z1Z1 * P.Z);
    mpz_class H = fmod(U2 - U1);
    mpz_class R = fmod(S2 - S1);
    mpz_class H2 = fmod(H * H);
    mpz_class H3 = fmod(H2 * H);
    mpz_class X3 = fmod(R * R - H3 - 2 * U1 * H2);
    mpz_class Y3 = fmod(R * (U1 * H2 - X3) - S1 * H3);
    mpz_class Z3 = fmod(H * P.Z * Q.Z);
    Point sum{X3, Y3, Z3};

    unsigned long eq = (H == 0 && R == 0) ? 1 : 0;
    Point D = pt_dbl(P);
    Point res{cmov(eq, D.X, sum.X), cmov(eq, D.Y, sum.Y), cmov(eq, D.Z, sum.Z)};

    unsigned long pz = pt_is_infinity(P) ? 1 : 0;
    unsigned long qz = pt_is_infinity(Q) ? 1 : 0;
    res = Point{cmov(pz, Q.X, res.X), cmov(pz, Q.Y, res.Y), cmov(pz, Q.Z, res.Z)};
    res = Point{cmov(qz, P.X, res.X), cmov(qz, P.Y, res.Y), cmov(qz, P.Z, res.Z)};
    return res;
}

Point pt_mul(const Point& P, const mpz_class& k) {
    Point R0 = pt_infinity();
    Point R1 = P;
    int bits = mpz_sizeinbase(k.get_mpz_t(), 2);
    for (int i = bits - 1; i >= 0; i--) {
        unsigned long b = mpz_tstbit(k.get_mpz_t(), i);
        Point sum = pt_add(R0, R1);
        Point d0 = pt_dbl(R0);
        Point d1 = pt_dbl(R1);
        Point n0{cmov(b, sum.X, d0.X), cmov(b, sum.Y, d0.Y), cmov(b, sum.Z, d0.Z)};
        Point n1{cmov(b, d1.X, sum.X), cmov(b, d1.Y, sum.Y), cmov(b, d1.Z, sum.Z)};
        R0 = n0;
        R1 = n1;
    }
    return R0;
}

Point base_point() {
    return pt_from_affine(CURVE.gx, CURVE.gy);
}

mpz_class rand_scalar() {
    static gmp_randclass rng(gmp_randinit_default);
    static bool seeded = false;
    if (!seeded) {
        std::random_device rd;
        mpz_class seed = mpz_class(rd()) * mpz_class(rd()) + mpz_class(rd());
        rng.seed(seed);
        seeded = true;
    }
    return rng.get_z_range(CURVE.q - 1) + 1;
}

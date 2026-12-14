// ec.hpp -- MODULE 1: elliptic-curve algebra over GF(p), short Weierstrass form,
// affine coordinates:  y^2 = x^3 + a*x + b  (mod p).
//
// Point coordinates are stored in Montgomery form of GF(p). A Point is a plain
// fixed-size struct (no pointers, no heap): O is encoded by inf == 1.
#pragma once
#include "bigint.hpp"

struct Point {
    U256     x, y;     // Montgomery form
    uint64_t inf;      // 1 -> point at infinity (neutral element), 0 otherwise
};

struct CurveHex {      // curve parameters given as big-endian hex strings
    const char *p, *a, *b, *q, *gx, *gy;
};

class Curve {
public:
    Mont fp;           // arithmetic mod p
    Mont fq;           // arithmetic mod q (group order, used by signatures)
    U256 a, b;         // Montgomery form (mod p)
    U256 q;            // canonical
    U256 p_plus1_div4; // (p+1)/4 for square roots (p = 3 mod 4)
    Point G;

    bool Init(const CurveHex& h);

    // ---- point utilities ----
    Point Infinity() const;
    Point FromAffine(const U256& x, const U256& y) const;     // canonical -> Montgomery
    void  ToAffine(const Point& P, U256& x, U256& y) const;   // Montgomery -> canonical
    bool  IsOnCurve(const Point& P) const;                    // O counts as on the curve
    bool  PointsEqual(const Point& P, const Point& Q) const;  // for public data
    Point Neg(const Point& P) const;

    // ---- general group law (handles O, P==Q, P==-Q with branches => PUBLIC data only) ----
    Point Add(const Point& P, const Point& Q) const;
    Point Double(const Point& P) const;
    // classic left-to-right double-and-add (branches on bits of k => PUBLIC scalars only)
    Point Multiply(const U256& k, const Point& P) const;

    // ---- raw, branch-free formulas used by the constant-time ladder (module 3) ----
    // Preconditions (not checked): P,Q != O, x_P != x_Q  /  y_P != 0.
    // Violations give a well-defined garbage value (inv(0)=0), never a crash or a branch.
    Point AddDistinct(const Point& P, const Point& Q) const;
    Point DoubleRaw(const Point& P) const;

    // sqrt in GF(p) (p = 3 mod 4); input/output in Montgomery form, ok=1 iff root exists
    U256 Sqrt(const U256& v, uint64_t& ok) const;
    U256 Rhs(const U256& x) const;                            // x^3 + a x + b (Montgomery)
};

// bign-curve256v1 (STB 34.101.45), values as big-endian numbers
extern const CurveHex STB_CURVE256V1;

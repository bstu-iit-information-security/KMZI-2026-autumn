#include "ec_curve.hpp"

#include <cstdlib>
#include <stdexcept>

namespace kmzi {

mpz_class mpz_from_hex(const char* hex) {
    mpz_class x;
    if (mpz_set_str(x.get_mpz_t(), hex, 16) != 0) {
        throw std::runtime_error("bad hex");
    }
    return x;
}

std::string mpz_hex(const mpz_class& x) {
    char* s = mpz_get_str(nullptr, 16, x.get_mpz_t());
    std::string out(s);
    free(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'f') {
            c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return out;
}

mpz_class mod_inv(const mpz_class& a, const mpz_class& m) {
    mpz_class inv;
    if (mpz_invert(inv.get_mpz_t(), a.get_mpz_t(), m.get_mpz_t()) == 0) {
        throw std::runtime_error("no inverse");
    }
    return inv;
}

static mpz_class modp(const mpz_class& x, const mpz_class& p) {
    mpz_class r = x % p;
    if (r < 0) {
        r += p;
    }
    return r;
}

Curve gost2012_test_curve() {
    // ГОСТ Р 34.10-2012, тестовые параметры 256 бит
    Curve c;
    c.p = mpz_from_hex("8000000000000000000000000000000000000000000000000000000000000431");
    c.a = mpz_from_hex("7");
    c.b = mpz_from_hex("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E");
    c.q = mpz_from_hex("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3");
    return c;
}

Point gost2012_base_point() {
    Point G;
    G.x = mpz_from_hex("2");
    G.y = mpz_from_hex("08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8");
    G.inf = false;
    return G;
}

bool on_curve(const Curve& c, const Point& P) {
    if (P.inf) {
        return true;
    }
    if (P.x < 0 || P.x >= c.p || P.y < 0 || P.y >= c.p) {
        return false;
    }
    const mpz_class left = modp(P.y * P.y, c.p);
    const mpz_class right = modp(P.x * P.x * P.x + c.a * P.x + c.b, c.p);
    return left == right;
}

static Point infinity() {
    Point O;
    O.inf = true;
    return O;
}

Point point_double(const Curve& c, const Point& P) {
    if (P.inf || P.y == 0) {
        return infinity();
    }
    const mpz_class num = modp(3 * P.x * P.x + c.a, c.p);
    const mpz_class den = modp(2 * P.y, c.p);
    const mpz_class s = modp(num * mod_inv(den, c.p), c.p);
    Point R;
    R.x = modp(s * s - 2 * P.x, c.p);
    R.y = modp(s * (P.x - R.x) - P.y, c.p);
    R.inf = false;
    return R;
}

Point point_add(const Curve& c, const Point& P, const Point& Q) {
    if (P.inf) {
        return Q;
    }
    if (Q.inf) {
        return P;
    }
    if (P.x == Q.x) {
        if (P.y == Q.y) {
            return point_double(c, P);
        }
        return infinity();
    }
    const mpz_class num = modp(Q.y - P.y, c.p);
    const mpz_class den = modp(Q.x - P.x, c.p);
    const mpz_class s = modp(num * mod_inv(den, c.p), c.p);
    Point R;
    R.x = modp(s * s - P.x - Q.x, c.p);
    R.y = modp(s * (P.x - R.x) - P.y, c.p);
    R.inf = false;
    return R;
}

Point scalar_mul(const Curve& c, const mpz_class& k, const Point& P) {
    if (P.inf || k == 0) {
        return infinity();
    }
    Point R = infinity();
    Point base = P;
    mpz_class e = k;
    if (e < 0) {
        e = -e;
    }
    while (e > 0) {
        if (mpz_odd_p(e.get_mpz_t())) {
            R = point_add(c, R, base);
        }
        base = point_double(c, base);
        mpz_fdiv_q_2exp(e.get_mpz_t(), e.get_mpz_t(), 1);
    }
    return R;
}

}  // namespace kmzi

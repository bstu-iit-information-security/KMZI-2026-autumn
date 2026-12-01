#include "protocols.hpp"

#include <fstream>
#include <stdexcept>

namespace kmzi {
namespace {

void fill_random(unsigned char* buf, std::size_t n) {
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (!ur) {
        throw std::runtime_error("no /dev/urandom");
    }
    ur.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(n));
    if (static_cast<std::size_t>(ur.gcount()) != n) {
        throw std::runtime_error("short urandom");
    }
}

gmp_randclass& rng() {
    static gmp_randclass r(gmp_randinit_default);
    static bool inited = false;
    if (!inited) {
        unsigned char seed[32];
        fill_random(seed, sizeof(seed));
        mpz_class s;
        mpz_import(s.get_mpz_t(), sizeof(seed), 1, 1, 0, 0, seed);
        r.seed(s);
        inited = true;
    }
    return r;
}

mpz_class prepare_e(const mpz_class& hash, const mpz_class& q) {
    mpz_class e = hash % q;
    if (e < 0) {
        e += q;
    }
    if (e == 0) {
        e = 1;
    }
    return e;
}

bool valid_scalar(const Curve& c, const mpz_class& x) {
    return x > 0 && x < c.q;
}

}  // namespace

mpz_class random_scalar(const Curve& c) {
    for (;;) {
        mpz_class x = rng().get_z_bits(mpz_sizeinbase(c.q.get_mpz_t(), 2));
        x %= c.q;
        if (valid_scalar(c, x)) {
            return x;
        }
    }
}

KeyPair make_keypair(const Curve& c, const Point& G, const mpz_class& d) {
    if (!valid_scalar(c, d)) {
        throw std::runtime_error("bad d");
    }
    KeyPair kp;
    kp.d = d;
    kp.Q = scalar_mul(c, d, G);
    return kp;
}

KeyPair make_keypair(const Curve& c, const Point& G) {
    return make_keypair(c, G, random_scalar(c));
}

mpz_class ecdh_shared_x(const Curve& c, const mpz_class& d, const Point& Q_other) {
    if (!valid_scalar(c, d)) {
        throw std::runtime_error("ECDH bad d");
    }
    if (Q_other.inf || !on_curve(c, Q_other)) {
        throw std::runtime_error("ECDH bad Q");
    }
    const Point K = scalar_mul(c, d, Q_other);
    if (K.inf) {
        throw std::runtime_error("ECDH got O");
    }
    return K.x;
}

bool gost_sign(const Curve& c, const Point& G, const KeyPair& kp,
               const mpz_class& hash, const mpz_class& k,
               Signature& out, FaultReport& report) {
    report = FaultReport{};
    if (!valid_scalar(c, kp.d) || !valid_scalar(c, k)) {
        return false;
    }
    const mpz_class e = prepare_e(hash, c.q);
    const Point C = scalar_mul(c, k, G);
    if (C.inf) {
        return false;
    }

    mpz_class r = C.x % c.q;
    if (r < 0) {
        r += c.q;
    }
    mpz_class s = (r * kp.d + k * e) % c.q;
    if (s < 0) {
        s += c.q;
    }

    report = check_before_sign(c, G, kp.d, kp.Q, C);
    if (!report.ok()) {
        return false;
    }
    if (r == 0 || s == 0) {
        return false;
    }
    out.r = r;
    out.s = s;
    return true;
}

bool gost_sign_auto_k(const Curve& c, const Point& G, const KeyPair& kp,
                      const mpz_class& hash, Signature& out, FaultReport& report) {
    for (int i = 0; i < 128; ++i) {
        const mpz_class k = random_scalar(c);
        if (gost_sign(c, G, kp, hash, k, out, report)) {
            return true;
        }
        if (!report.ok() && (report.key_ok == false || report.q_on_curve == false)) {
            return false;
        }
    }
    return false;
}

bool gost_verify(const Curve& c, const Point& G, const Point& Q,
                 const mpz_class& hash, const Signature& sig) {
    if (sig.r <= 0 || sig.r >= c.q || sig.s <= 0 || sig.s >= c.q) {
        return false;
    }
    if (Q.inf || !on_curve(c, Q)) {
        return false;
    }
    const mpz_class e = prepare_e(hash, c.q);
    const mpz_class v = mod_inv(e, c.q);
    const mpz_class z1 = (sig.s * v) % c.q;
    mpz_class z2 = ((c.q - sig.r) * v) % c.q;
    const Point C = point_add(c, scalar_mul(c, z1, G), scalar_mul(c, z2, Q));
    if (C.inf) {
        return false;
    }
    mpz_class R = C.x % c.q;
    if (R < 0) {
        R += c.q;
    }
    return R == sig.r;
}

}  // namespace kmzi

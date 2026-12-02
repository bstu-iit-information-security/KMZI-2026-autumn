#include "rsa_math.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <stdexcept>


namespace kmzi {
namespace {

void fill_random(unsigned char* buf, std::size_t n) {
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (!ur) {
        throw std::runtime_error("нет /dev/urandom");
    }
    ur.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(n));
    if (static_cast<std::size_t>(ur.gcount()) != n) {
        throw std::runtime_error("короткое чтение /dev/urandom");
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

}  // namespace

mpz_class mod_pow(const mpz_class& base, const mpz_class& exp, const mpz_class& mod) {
    mpz_class r;
    mpz_powm(r.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return r;
}

mpz_class gcd_mpz(const mpz_class& a, const mpz_class& b) {
    mpz_class g;
    mpz_gcd(g.get_mpz_t(), a.get_mpz_t(), b.get_mpz_t());
    return g;
}

mpz_class lcm_mpz(const mpz_class& a, const mpz_class& b) {
    mpz_class r;
    mpz_lcm(r.get_mpz_t(), a.get_mpz_t(), b.get_mpz_t());
    return r;
}

mpz_class egcd_inv(const mpz_class& a, const mpz_class& m) {
    mpz_class inv;
    if (mpz_invert(inv.get_mpz_t(), a.get_mpz_t(), m.get_mpz_t()) == 0) {
        throw std::runtime_error("обратного элемента нет");
    }
    return inv;
}

mpz_class random_prime(unsigned bitlen) {
    if (bitlen < 16) {
        throw std::runtime_error("bitlen слишком мал");
    }
    mpz_class p;
    for (;;) {
        p = rng().get_z_bits(bitlen);
        mpz_setbit(p.get_mpz_t(), bitlen - 1);
        mpz_setbit(p.get_mpz_t(), 0);
        if (mpz_probab_prime_p(p.get_mpz_t(), 40) > 0) {
            return p;
        }
    }
}

RsaPrivateKey generate_keypair(unsigned n_bits, unsigned long e_val) {
    if (n_bits < 512 || (n_bits % 2) != 0) {
        throw std::runtime_error("n_bits должен быть чётным и >= 512");
    }
    const unsigned half = n_bits / 2;
    RsaPrivateKey key;
    key.e = e_val;

    for (;;) {
        key.p = random_prime(half);
        key.q = random_prime(half);
        if (key.p == key.q) {
            continue;
        }
        if (key.p < key.q) {
            std::swap(key.p, key.q);
        }
        key.n = key.p * key.q;
        if (mpz_sizeinbase(key.n.get_mpz_t(), 2) != n_bits) {
            continue;
        }

        const mpz_class pm1 = key.p - 1;
        const mpz_class qm1 = key.q - 1;
        const mpz_class lam = lcm_mpz(pm1, qm1);
        if (gcd_mpz(key.e, lam) != 1) {
            continue;
        }
        key.d = egcd_inv(key.e, lam);
        key.dp = key.d % pm1;
        key.dq = key.d % qm1;
        key.qinv = egcd_inv(key.q, key.p);
        return key;
    }
}

std::vector<std::uint8_t> mpz_to_fixed_be(const mpz_class& x, std::size_t len) {
    std::vector<std::uint8_t> out(len, 0);
    const std::size_t need = (mpz_sizeinbase(x.get_mpz_t(), 2) + 7) / 8;
    if (x == 0) {
        return out;
    }
    if (need > len) {
        throw std::runtime_error("число не влезает в буфер");
    }
    std::size_t count = 0;
    mpz_export(out.data() + (len - need), &count, 1, 1, 1, 0, x.get_mpz_t());
    (void)count;
    return out;
}

mpz_class mpz_from_be(const std::uint8_t* data, std::size_t len) {
    mpz_class x;
    mpz_import(x.get_mpz_t(), len, 1, 1, 1, 0, data);
    return x;
}

std::string mpz_hex(const mpz_class& x) {
    char* s = mpz_get_str(nullptr, 16, x.get_mpz_t());
    std::string out(s);
    free(s);
    return out;
}

}  // namespace kmzi

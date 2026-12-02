#pragma once

#include <gmpxx.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace kmzi {

struct RsaPublicKey {
    mpz_class n;
    mpz_class e;
};

struct RsaPrivateKey {
    mpz_class n;
    mpz_class e;
    mpz_class d;
    mpz_class p;
    mpz_class q;
    mpz_class dp;
    mpz_class dq;
    mpz_class qinv;
};

mpz_class mod_pow(const mpz_class& base, const mpz_class& exp, const mpz_class& mod);
mpz_class egcd_inv(const mpz_class& a, const mpz_class& m);
mpz_class gcd_mpz(const mpz_class& a, const mpz_class& b);
mpz_class lcm_mpz(const mpz_class& a, const mpz_class& b);

mpz_class random_prime(unsigned bitlen);
RsaPrivateKey generate_keypair(unsigned n_bits = 2048, unsigned long e = 65537);

std::vector<std::uint8_t> mpz_to_fixed_be(const mpz_class& x, std::size_t len);
mpz_class mpz_from_be(const std::uint8_t* data, std::size_t len);
std::string mpz_hex(const mpz_class& x);

}  // namespace kmzi

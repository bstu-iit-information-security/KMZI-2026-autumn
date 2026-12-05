#pragma once

#include <openssl/bn.h>
#include <cstdint>
#include <string>

class Bn {
public:
    Bn();
    ~Bn();
    Bn(const Bn&);
    Bn& operator=(const Bn&);
    Bn(Bn&&) noexcept;
    Bn& operator=(Bn&&) noexcept;
    BIGNUM* raw() { return v_; }
    const BIGNUM* raw() const { return v_; }
private:
    BIGNUM* v_;
};

struct RsaPrivateKey {
    Bn n, e, d, p, q, dp, dq, qinv;
};

class RsaMath {
public:
    static constexpr int kModulusBits = 3072;
    static constexpr unsigned long kPublicExponent = 65537UL;
    static constexpr int kMrRounds = 5;
    static constexpr int kFixedSquarings = 128;

    static bool mod_exp(Bn& out, const Bn& base, const Bn& exp, const Bn& mod);
    static bool mod_inverse(Bn& out, const Bn& a, const Bn& mod);
    static bool extended_gcd(Bn& gcd, Bn& x, Bn& y, const Bn& a, const Bn& b);

    static bool miller_rabin_ct(const Bn& n, const Bn* bases, int n_bases);
    static bool generate_prime(Bn& prime, int bits, unsigned long exponent);
    static bool generate_keypair(RsaPrivateKey& key, int modulus_bits = kModulusBits);
    static bool derive_private(RsaPrivateKey& key);

    static bool from_word(Bn& v, unsigned long w);
    static bool from_bytes(Bn& v, const uint8_t* in, int len);
    static bool to_bytes_pad(const Bn& v, uint8_t* out, int len);
    static int bit_length(const Bn& v);
    static std::string hex(const Bn& v);
};

#include "rsa_crt.hpp"

#include <iostream>
#include <stdexcept>

namespace kmzi {

mpz_class rsa_encrypt_raw(const mpz_class& m, const RsaPublicKey& pub) {
    if (m < 0 || m >= pub.n) {
        throw std::runtime_error("m вне диапазона [0, n)");
    }
    return mod_pow(m, pub.e, pub.n);
}

// CRT / Гарнер
mpz_class rsa_decrypt_crt(const mpz_class& c, const RsaPrivateKey& priv) {
    if (c < 0 || c >= priv.n) {
        throw std::runtime_error("c вне диапазона [0, n)");
    }
    mpz_class m1 = mod_pow(c, priv.dp, priv.p);
    mpz_class m2 = mod_pow(c, priv.dq, priv.q);

    mpz_class diff = m1 - m2;
    diff %= priv.p;
    if (diff < 0) {
        diff += priv.p;
    }
    mpz_class h = (priv.qinv * diff) % priv.p;
    return m2 + h * priv.q;
}

std::vector<std::uint8_t> rsa_encrypt_bytes(const std::uint8_t* m, std::size_t m_len,
                                            const RsaPublicKey& pub) {
    const std::size_t k = (mpz_sizeinbase(pub.n.get_mpz_t(), 2) + 7) / 8;
    if (m_len != k) {
        throw std::runtime_error("длина m должна равняться |n| в байтах");
    }
    const mpz_class mm = mpz_from_be(m, m_len);
    const mpz_class cc = rsa_encrypt_raw(mm, pub);
    return mpz_to_fixed_be(cc, k);
}

std::vector<std::uint8_t> rsa_decrypt_bytes(const std::uint8_t* c, std::size_t c_len,
                                            const RsaPrivateKey& priv) {
    const std::size_t k = (mpz_sizeinbase(priv.n.get_mpz_t(), 2) + 7) / 8;
    if (c_len != k) {
        throw std::runtime_error("длина c должна равняться |n| в байтах");
    }
    const mpz_class cc = mpz_from_be(c, c_len);
    const mpz_class mm = rsa_decrypt_crt(cc, priv);
    return mpz_to_fixed_be(mm, k);
}

void demo_garner_small() {
    // p=61 q=53 e=17
    RsaPrivateKey key;
    key.p = 61;
    key.q = 53;
    key.n = key.p * key.q;
    key.e = 17;
    const mpz_class lam = lcm_mpz(key.p - 1, key.q - 1);
    key.d = egcd_inv(key.e, lam);
    key.dp = key.d % (key.p - 1);
    key.dq = key.d % (key.q - 1);
    key.qinv = egcd_inv(key.q, key.p);

    RsaPublicKey pub{key.n, key.e};
    const mpz_class m = 123;
    const mpz_class c = rsa_encrypt_raw(m, pub);
    const mpz_class m2 = rsa_decrypt_crt(c, key);

    std::cout << "Garner demo: n=" << key.n << " e=" << key.e << " d=" << key.d << "\n";
    std::cout << "  m=" << m << " -> c=" << c << " -> m'=" << m2
              << (m2 == m ? "  OK\n" : "  FAIL\n");
}

}  // namespace kmzi

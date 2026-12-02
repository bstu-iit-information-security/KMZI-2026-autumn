#pragma once

#include "rsa_math.hpp"

#include <cstdint>
#include <vector>

namespace kmzi {

mpz_class rsa_encrypt_raw(const mpz_class& m, const RsaPublicKey& pub);
mpz_class rsa_decrypt_crt(const mpz_class& c, const RsaPrivateKey& priv);

std::vector<std::uint8_t> rsa_encrypt_bytes(const std::uint8_t* m, std::size_t m_len,
                                            const RsaPublicKey& pub);
std::vector<std::uint8_t> rsa_decrypt_bytes(const std::uint8_t* c, std::size_t c_len,
                                            const RsaPrivateKey& priv);

void demo_garner_small();

}  // namespace kmzi

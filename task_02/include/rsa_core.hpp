#pragma once

#include "rsa_math.hpp"

class RsaCore {
public:
    static bool encrypt(Bn& cipher, const Bn& message, const Bn& e, const Bn& n);
    static bool decrypt_crt(Bn& message, const Bn& cipher, const RsaPrivateKey& key);
};

#pragma once
#include "ec.hpp"
#include <string>

struct Signature {
    mpz_class r, s;
    bool valid;
};

struct PublicKey {
    Point Q;
    bool valid;
};

std::string sha256(const std::string& msg);
mpz_class hash_to_scalar(const std::string& msg);
std::string ecdh_shared(const mpz_class& priv, const Point& peer);
extern mpz_class last_k;

PublicKey make_public_key(const mpz_class& d);
Signature ecdsa_sign(const mpz_class& d, const std::string& msg);
bool ecdsa_verify(const Point& Q, const std::string& msg, const mpz_class& r, const mpz_class& s);

#pragma once

#include "ec_curve.hpp"
#include "fault_guard.hpp"

// ECDH и ГОСТ Р 34.10-2012

namespace kmzi {

struct KeyPair {
    mpz_class d;
    Point Q;
};

struct Signature {
    mpz_class r;
    mpz_class s;
};

mpz_class random_scalar(const Curve& c);
KeyPair make_keypair(const Curve& c, const Point& G, const mpz_class& d);
KeyPair make_keypair(const Curve& c, const Point& G);

mpz_class ecdh_shared_x(const Curve& c, const mpz_class& d, const Point& Q_other);

bool gost_sign(const Curve& c, const Point& G, const KeyPair& kp,
               const mpz_class& hash, const mpz_class& k,
               Signature& out, FaultReport& report);

bool gost_sign_auto_k(const Curve& c, const Point& G, const KeyPair& kp,
                      const mpz_class& hash, Signature& out, FaultReport& report);

bool gost_verify(const Curve& c, const Point& G, const Point& Q,
                 const mpz_class& hash, const Signature& sig);

}  // namespace kmzi

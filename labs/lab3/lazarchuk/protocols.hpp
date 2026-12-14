// protocols.hpp -- MODULE 2: ECDH and the STB 34.101.45 signature scheme (as specified
// in the lab text: s = r*d + k*e mod q, verification via z1 = s/e, z2 = -r/e).
// Secret-scalar multiplications go through ct::SecureMultiply (module 3);
// verification works on public data and uses module 1 (Curve::Multiply / Add).
#pragma once
#include "ec.hpp"

struct KeyPair {
    U256  d;   // secret key, 0 < d < q
    Point Q;   // public key, Q = d*G
};

struct Signature {
    U256 r, s;
};

bool GenerateKeyPair(const Curve& c, KeyPair& kp);                       // random d
bool KeyPairFromPrivate(const Curve& c, const U256& d, KeyPair& kp);      // fixed d (tests)

// Shared secret = x-coordinate of d*Qpeer (canonical). Peer key is validated first.
bool ECDH(const Curve& c, const U256& d, const Point& peerQ, U256& sharedX);

// e = H mod q (H is a 256-bit hash given as a number); e == 0 is replaced by 1.
U256 HashToScalar(const Curve& c, const U256& H);

bool StbSign(const Curve& c, const U256& d, const U256& H, Signature& sig);
bool StbVerify(const Curve& c, const Point& Q, const U256& H, const Signature& sig);

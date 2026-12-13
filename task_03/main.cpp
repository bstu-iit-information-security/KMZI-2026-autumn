#include "crypto.hpp"
#include <iostream>

int main() {
    std::cout << "curve: secp256r1 (P-256), coords: Jacobi, scalar mult: Joye double-add\n";
    std::cout << "p  = " << to_hex(CURVE.p) << "\n";
    std::cout << "n  = " << to_hex(CURVE.q) << "\n";
    std::cout << "G on curve: " << (pt_on_curve(base_point()) ? "yes" : "no") << "\n\n";

    mpz_class dA = rand_scalar();
    mpz_class dB = rand_scalar();
    Point QA = pt_mul(base_point(), dA);
    Point QB = pt_mul(base_point(), dB);

    std::cout << "ECDH\n";
    std::cout << "  dA   = " << to_hex(dA) << "\n";
    std::cout << "  QA.x = " << to_hex(pt_x(QA)) << "\n";
    std::cout << "  dB   = " << to_hex(dB) << "\n";
    std::cout << "  QB.x = " << to_hex(pt_x(QB)) << "\n";
    std::string sA = ecdh_shared(dA, QB);
    std::string sB = ecdh_shared(dB, QA);
    std::cout << "  shared (A) = " << sA << "\n";
    std::cout << "  shared (B) = " << sB << "\n";
    std::cout << "  match: " << (sA == sB ? "yes" : "no") << "\n\n";

    std::string msg = "KMZI lab3 variant 11";
    mpz_class d = rand_scalar();
    PublicKey pk = make_public_key(d);
    Signature sig = ecdsa_sign(d, msg);

    std::cout << "ECDSA\n";
    std::cout << "  message = " << msg << "\n";
    std::cout << "  hash    = " << sha256(msg) << "\n";
    std::cout << "  Q.x     = " << to_hex(pt_x(pk.Q)) << "\n";
    std::cout << "  r       = " << to_hex(sig.r) << "\n";
    std::cout << "  s       = " << to_hex(sig.s) << "\n";
    std::cout << "  verify original   : " << (ecdsa_verify(pk.Q, msg, sig.r, sig.s) ? "valid" : "invalid") << "\n";

    mpz_class s_bad = (sig.s + 1) % CURVE.q;
    std::cout << "  verify s+1        : " << (ecdsa_verify(pk.Q, msg, sig.r, s_bad) ? "valid" : "invalid") << "\n";
    std::cout << "  verify other msg  : " << (ecdsa_verify(pk.Q, msg + "!", sig.r, sig.s) ? "valid" : "invalid") << "\n";
    return 0;
}

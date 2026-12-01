#include "ec_curve.hpp"
#include "fault_guard.hpp"
#include "protocols.hpp"

#include <iostream>
#include <string>

namespace {

void print_point(const char* name, const kmzi::Point& P) {
    if (P.inf) {
        std::cout << name << " = O\n";
        return;
    }
    std::cout << name << ".x = " << kmzi::mpz_hex(P.x) << "\n";
    std::cout << name << ".y = " << kmzi::mpz_hex(P.y) << "\n";
}

void usage(const char* argv0) {
    std::cerr
        << "КМЗИ ЛР3 вариант 10\n\n"
        << "  " << argv0 << " demo\n";
}

int cmd_demo() {
    using namespace kmzi;

    std::cout << "ГОСТ Р 34.10-2012, аффинные координаты\n\n";

    const Curve c = gost2012_test_curve();
    const Point G = gost2012_base_point();
    std::cout << "G on curve: " << (on_curve(c, G) ? "yes" : "no") << "\n";
    std::cout << "q*G = O: " << (scalar_mul(c, c.q, G).inf ? "yes" : "no") << "\n\n";

    std::cout << "ECDH:\n";
    KeyPair alice = make_keypair(c, G);
    KeyPair bob = make_keypair(c, G);
    print_point("Alice.Q", alice.Q);
    print_point("Bob.Q", bob.Q);
    const mpz_class sA = ecdh_shared_x(c, alice.d, bob.Q);
    const mpz_class sB = ecdh_shared_x(c, bob.d, alice.Q);
    std::cout << "shared A = " << mpz_hex(sA) << "\n";
    std::cout << "shared B = " << mpz_hex(sB) << "\n";
    std::cout << "match: " << (sA == sB ? "OK" : "FAIL") << "\n\n";

    std::cout << "Подпись / проверка:\n";
    const mpz_class d = mpz_from_hex(
        "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28");
    const mpz_class e = mpz_from_hex(
        "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
    const mpz_class k = mpz_from_hex(
        "77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3");
    KeyPair kp = make_keypair(c, G, d);
    print_point("Q", kp.Q);

    Signature sig;
    FaultReport rep;
    const bool ok = gost_sign(c, G, kp, e, k, sig, rep);
    std::cout << "checks: Q=dG=" << rep.key_ok
              << " Q_on_curve=" << rep.q_on_curve
              << " C_on_curve=" << rep.c_on_curve << "\n";
    std::cout << "sign: " << (ok ? "OK" : "FAIL") << "\n";
    if (ok) {
        std::cout << "r = " << mpz_hex(sig.r) << "\n";
        std::cout << "s = " << mpz_hex(sig.s) << "\n";
        std::cout << "verify: " << (gost_verify(c, G, kp.Q, e, sig) ? "OK" : "FAIL")
                  << "\n";
        Signature bad = sig;
        bad.s += 1;
        std::cout << "bad s: "
                  << (gost_verify(c, G, kp.Q, e, bad) ? "accepted" : "rejected")
                  << "\n";
    }
    return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }
    try {
        if (std::string(argv[1]) == "demo") {
            return cmd_demo();
        }
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
    usage(argv[0]);
    return 1;
}

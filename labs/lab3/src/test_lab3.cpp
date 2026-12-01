#include "ec_curve.hpp"
#include "fault_guard.hpp"
#include "protocols.hpp"

#include <iostream>

namespace {

int g_failed = 0;

void expect(bool cond, const char* name) {
    if (cond) {
        std::cout << "[OK] " << name << "\n";
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

}  // namespace

int main() {
    using namespace kmzi;
    std::cout << "lab3 tests (variant 10)\n";

    const Curve c = gost2012_test_curve();
    const Point G = gost2012_base_point();
    expect(on_curve(c, G), "G on curve");
    expect(scalar_mul(c, c.q, G).inf, "q*G = O");

    KeyPair alice = make_keypair(c, G);
    KeyPair bob = make_keypair(c, G);
    expect(ecdh_shared_x(c, alice.d, bob.Q) == ecdh_shared_x(c, bob.d, alice.Q),
           "ECDH shared equal");

    const mpz_class d = mpz_from_hex(
        "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28");
    const mpz_class e = mpz_from_hex(
        "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
    const mpz_class k = mpz_from_hex(
        "77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3");
    const mpz_class Qx = mpz_from_hex(
        "7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B");
    const mpz_class Qy = mpz_from_hex(
        "26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA");
    const mpz_class r_exp = mpz_from_hex(
        "41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493");
    const mpz_class s_exp = mpz_from_hex(
        "01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40");

    KeyPair kp = make_keypair(c, G, d);
    expect(kp.Q.x == Qx && kp.Q.y == Qy, "Q matches standard");

    Signature sig;
    FaultReport rep;
    expect(gost_sign(c, G, kp, e, k, sig, rep), "sign ok");
    expect(rep.ok(), "fault checks passed");
    expect(sig.r == r_exp && sig.s == s_exp, "signature matches standard");
    expect(gost_verify(c, G, kp.Q, e, sig), "verify ok");

    Signature bad = sig;
    bad.s += 1;
    expect(!gost_verify(c, G, kp.Q, e, bad), "reject bad s");

    KeyPair bad_kp = kp;
    bad_kp.Q.x += 1;
    FaultReport rep2;
    Signature sig2;
    expect(!gost_sign(c, G, bad_kp, e, k, sig2, rep2), "reject faulty Q");
    expect(!rep2.key_ok || !rep2.q_on_curve, "fault detected");

    std::cout << (g_failed ? "FAILED count=" : "ALL PASSED, failures=") << g_failed
              << "\n";
    return g_failed ? 1 : 0;
}

// Lab 3, variant 5: STB 34.101.45 signature, Weierstrass curve, affine coordinates,
// side-channel protection = point blinding.
//
// Usage: ./lab3 [--det] [--timing]
//   --det     deterministic test RNG (reproducible output; NOT for real use)
//   --timing  extra experiment: timing of double-and-add vs Montgomery ladder
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include "ct.hpp"
#include "ec.hpp"
#include "protocols.hpp"
#include "rng.hpp"

static int g_fail = 0;

static void check(const char* name, bool ok) {
    std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) g_fail++;
}

static U256 H(const char* hex) {
    U256 v;
    if (!u256_from_hex(v, hex)) { std::printf("bad hex constant\n"); std::abort(); }
    return v;
}

static void print_u256(const char* label, const U256& v) {
    std::printf("  %-12s= %s\n", label, u256_to_hex(v).s);
}

static void print_point(const Curve& c, const char* label, const Point& P) {
    if (P.inf) { std::printf("  %-12s= O (point at infinity)\n", label); return; }
    U256 x, y;
    c.ToAffine(P, x, y);
    std::printf("  %s.x = %s\n  %s.y = %s\n", label, u256_to_hex(x).s, label, u256_to_hex(y).s);
}

static double now_ms() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

// ---------------------------------------------------------------------------
static void test_parameters(const Curve& c) {
    std::printf("\n=== 1. Curve bign-curve256v1 (STB 34.101.45) ===\n");
    print_u256("p", c.fp.m);
    print_u256("a", c.fp.from(c.a));
    print_u256("b", c.fp.from(c.b));
    print_u256("q", c.q);
    print_point(c, "G", c.G);
    check("G lies on the curve", c.IsOnCurve(c.G));
    check("q*G = O", c.Multiply(c.q, c.G).inf == 1);
    U256 qm1;
    u256_sub(qm1, c.q, u256_from_u64(1));
    check("(q-1)*G = -G", c.PointsEqual(c.Multiply(qm1, c.G), c.Neg(c.G)));
    check("p = 3 (mod 4)", (c.fp.m.w[0] & 3) == 3);
}

static void test_field(const Curve& c) {
    std::printf("\n=== 2. GF(p) / GF(q) arithmetic ===\n");
    U256 pm1;
    u256_sub(pm1, c.fp.m, u256_from_u64(1));
    U256 m = c.fp.to(pm1);
    check("(p-1)^2 = 1 (mod p)", ct_eq(c.fp.from(c.fp.sqr(m)), u256_from_u64(1)) == 1);
    uint8_t buf[32];
    bool ok = true;
    for (int i = 0; i < 50; i++) {
        RandomBytes(buf, 32);
        buf[0] &= 0x7F;                                   // < p, nonzero w.h.p.
        U256 x;
        u256_from_bytes_be(x, buf);
        U256 xm = c.fp.to(x);
        ok &= ct_eq(c.fp.from(c.fp.mul(xm, c.fp.inv(xm))), u256_from_u64(1)) == 1;
        ok &= ct_eq(c.fp.add(c.fp.sub(xm, xm), xm), xm) == 1;
        ok &= ct_eq(c.fq.mul_mod(x, c.fq.inv_mod(x)), u256_from_u64(1)) == 1;
    }
    check("a*a^-1 = 1 mod p and mod q, (a-a)+a = a  (50 random a)", ok);
    check("0^-1 = 0 by convention (no branch)", ct_is_zero(c.fp.inv(u256_zero())) == 1);
}

static void test_scalar_mult(const Curve& c) {
    std::printf("\n=== 3. Scalar multiplication: double-and-add vs ladder vs blinded ===\n");
    U256 qm1, qm2;
    u256_sub(qm1, c.q, u256_from_u64(1));
    u256_sub(qm2, c.q, u256_from_u64(2));
    U256 qm3;
    u256_sub(qm3, c.q, u256_from_u64(3));
    U256 ks[6] = {u256_from_u64(2), u256_from_u64(3), u256_from_u64(4), qm3, qm2, H("123456789ABCDEF")};
    bool ok = true;
    for (int i = 0; i < 6; i++) {
        Point A = c.Multiply(ks[i], c.G);
        Point B = ct::MontgomeryLadder(c, ks[i], c.G);
        Point C = ct::SecureMultiply(c, ks[i], c.G);
        ok &= c.PointsEqual(A, B) && c.PointsEqual(A, C);
    }
    check("k = 2, 3, 4, q-3, q-2, 0x123456789ABCDEF: all three methods agree", ok);

    ok = true;
    for (int i = 0; i < 5; i++) {
        U256 k;
        ct::GenerateScalar(c, k);
        Point A = c.Multiply(k, c.G);
        ok &= c.PointsEqual(A, ct::MontgomeryLadder(c, k, c.G));
        ok &= c.PointsEqual(A, ct::SecureMultiply(c, k, c.G));
        ok &= c.IsOnCurve(A);
    }
    check("5 random k: three methods agree, result on curve", ok);

    U256 two = u256_from_u64(2);
    Point P2 = c.Multiply(two, c.G);
    print_point(c, "2G", P2);
    check("2G = Double(G) = Add(G,G)", c.PointsEqual(P2, c.Double(c.G)) && c.PointsEqual(P2, c.Add(c.G, c.G)));
    check("k = 0 rejected by SecureMultiply", ct::SecureMultiply(c, u256_zero(), c.G).inf == 1);
    check("weak k = 1 and k = q-1 rejected", ct::SecureMultiply(c, u256_from_u64(1), c.G).inf == 1 &&
                                             ct::SecureMultiply(c, qm1, c.G).inf == 1);
    check("k = q rejected", ct::SecureMultiply(c, c.q, c.G).inf == 1);
    check("nonzero blinding: two runs give same result", c.PointsEqual(ct::SecureMultiply(c, H("ABCDEF"), c.G),
                                                                         ct::SecureMultiply(c, H("ABCDEF"), c.G)));
}

static void test_ecdh(const Curve& c) {
    std::printf("\n=== 4. ECDH ===\n");
    // fixed keys (raw hex, as required)
    U256 dA = H("A1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0FEDCBA9876543210");
    U256 dB = H("0F1E2D3C4B5A69788796A5B4C3D2E1F0112233445566778899AABBCCDDEEFF01");
    KeyPair A, B;
    bool ok = KeyPairFromPrivate(c, dA, A) && KeyPairFromPrivate(c, dB, B);
    check("key pairs generated", ok);
    print_u256("dA", A.d);
    print_point(c, "QA", A.Q);
    print_u256("dB", B.d);
    print_point(c, "QB", B.Q);
    check("QA = dA*G (cross-check with double-and-add)", c.PointsEqual(A.Q, c.Multiply(dA, c.G)));
    U256 kA, kB;
    bool ea = ECDH(c, A.d, B.Q, kA);
    bool eb = ECDH(c, B.d, A.Q, kB);
    check("ECDH succeeded on both sides", ea && eb);
    print_u256("Alice K.x", kA);
    print_u256("Bob K.x", kB);
    check("Alice and Bob obtain the same shared secret", ct_eq(kA, kB) == 1);

    // random ephemeral pairs
    KeyPair EA, EB;
    GenerateKeyPair(c, EA);
    GenerateKeyPair(c, EB);
    U256 s1, s2;
    ECDH(c, EA.d, EB.Q, s1);
    ECDH(c, EB.d, EA.Q, s2);
    check("random ephemeral keys: shared secrets match", ct_eq(s1, s2) == 1);

    // peer validation
    Point bad = B.Q;
    bad.y = c.fp.add(bad.y, c.fp.r1);   // y+1: off the curve
    U256 dummy;
    check("peer point off the curve is rejected", !ECDH(c, A.d, bad, dummy));
    check("peer point O is rejected", !ECDH(c, A.d, c.Infinity(), dummy));
}

static void test_signature(const Curve& c) {
    std::printf("\n=== 5. STB 34.101.45 signature ===\n");
    U256 d = H("A1B2C3D4E5F60718293A4B5C6D7E8F90123456789ABCDEF0FEDCBA9876543210");
    KeyPair kp;
    KeyPairFromPrivate(c, d, kp);
    print_point(c, "Q", kp.Q);

    // Test hashes: SHA-256 of the strings below stand in for Hash(M) (see report).
    const char* names[3] = {"\"lab3 message 1\"", "\"STB 34.101.45 test\"", "\"Hello, Minsk!\""};
    const char* hashes[3] = {
        "2F6C4324662A266C34FADA334C16E2F7596F9057B7337B6FBBC596DB066C46E0",
        "53A31D5A92F479E032AE7B9D23EC8D642EF44DF5AEE5EE86C88956ABFE7BF850",
        "683FC296307613B594D7EAB9D33C46051C54195D30C25BFA1E71D8270BCAB8B3"};

    for (int i = 0; i < 3; i++) {
        std::printf("\n  message %s\n", names[i]);
        U256 h = H(hashes[i]);
        print_u256("hash", h);
        Signature sig;
        bool ok = StbSign(c, kp.d, h, sig);
        check("signature produced", ok);
        print_u256("r", sig.r);
        print_u256("s", sig.s);
        check("valid signature accepted", StbVerify(c, kp.Q, h, sig));

        Signature t = sig;
        t.s.w[0] ^= 0xFF;                                  // corrupt one byte of s
        print_u256("s (1 byte changed)", t.s);
        check("signature with corrupted byte in s REJECTED", !StbVerify(c, kp.Q, h, t));

        t = sig;
        t.r.w[3] ^= 0x01ULL << 56;                         // corrupt one bit of r
        check("signature with corrupted r rejected", !StbVerify(c, kp.Q, h, t));

        U256 h2 = h;
        h2.w[0] ^= 1;                                      // different message hash
        check("signature for a different hash rejected", !StbVerify(c, kp.Q, h2, sig));

        Signature z = {u256_zero(), sig.s};
        check("r = 0 rejected", !StbVerify(c, kp.Q, h, z));
        Signature big = {sig.r, c.q};
        check("s = q rejected (range check)", !StbVerify(c, kp.Q, h, big));
    }

    // wrong public key
    KeyPair other;
    GenerateKeyPair(c, other);
    Signature sig;
    StbSign(c, kp.d, H(hashes[0]), sig);
    check("valid signature rejected under another public key", !StbVerify(c, other.Q, H(hashes[0]), sig));

    // many random round trips
    bool ok = true;
    for (int i = 0; i < 10; i++) {
        KeyPair rk;
        GenerateKeyPair(c, rk);
        uint8_t hb[32];
        RandomBytes(hb, 32);
        U256 h;
        u256_from_bytes_be(h, hb);
        Signature s;
        ok &= StbSign(c, rk.d, h, s) && StbVerify(c, rk.Q, h, s);
    }
    check("10 random keys / hashes: sign -> verify round trip", ok);

    // hash = 0 and hash >= q edge cases
    ok = true;
    Signature s0;
    ok &= StbSign(c, kp.d, u256_zero(), s0) && StbVerify(c, kp.Q, u256_zero(), s0);
    U256 allf = H("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    Signature sf;
    ok &= StbSign(c, kp.d, allf, sf) && StbVerify(c, kp.Q, allf, sf);
    check("edge hashes (0 -> e=1, 2^256-1 >= q) handled", ok);
}

static void timing_demo(const Curve& c) {
    std::printf("\n=== 6. Timing experiment: dependence on the secret scalar ===\n");
    U256 low  = u256_zero();  low.w[3]  = 1ULL << 62;            // Hamming weight 1
    U256 high = H("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");  // weight 254
    const int N = 5;
    double t[4] = {0, 0, 0, 0};
    for (int i = 0; i < N; i++) {
        double s = now_ms(); c.Multiply(low, c.G);                    t[0] += now_ms() - s;
        s = now_ms();        c.Multiply(high, c.G);                   t[1] += now_ms() - s;
        s = now_ms();        ct::MontgomeryLadder(c, low, c.G);       t[2] += now_ms() - s;
        s = now_ms();        ct::MontgomeryLadder(c, high, c.G);      t[3] += now_ms() - s;
    }
    std::printf("  scalar A: Hamming weight 1,   scalar B: Hamming weight 254 (mean of %d runs)\n", N);
    std::printf("  double-and-add : A = %8.2f ms   B = %8.2f ms   ratio B/A = %.2f\n", t[0] / N, t[1] / N, t[1] / t[0]);
    std::printf("  Montgomery     : A = %8.2f ms   B = %8.2f ms   ratio B/A = %.2f\n", t[2] / N, t[3] / N, t[3] / t[2]);
    double s = now_ms();
    ct::SecureMultiply(c, high, c.G);
    std::printf("  SecureMultiply (blinded ladder, 2 ladders + random point): %.2f ms\n", now_ms() - s);
}

int main(int argc, char** argv) {
    bool timing = false;
    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "--det")) RngSeedDeterministic(0x1ab5eedULL);
        else if (!std::strcmp(argv[i], "--timing")) timing = true;
    }
    Curve c;
    if (!c.Init(STB_CURVE256V1)) {
        std::printf("curve initialisation failed\n");
        return 2;
    }
    test_parameters(c);
    test_field(c);
    test_scalar_mult(c);
    test_ecdh(c);
    test_signature(c);
    if (timing) timing_demo(c);
    std::printf("\n%s (%d failed checks)\n", g_fail ? "SOME TESTS FAILED" : "ALL TESTS PASSED", g_fail);
    return g_fail ? 1 : 0;
}

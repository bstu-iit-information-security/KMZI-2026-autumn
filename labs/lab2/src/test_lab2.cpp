#include "oaep.hpp"
#include "rsa_crt.hpp"
#include "rsa_math.hpp"
#include "sha3.hpp"

#include <chrono>
#include <cstring>
#include <iostream>
#include <string>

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

std::string to_hex(const std::uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 0xF];
    }
    return s;
}

void test_sha3_empty() {
    const std::string ref =
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26";
    std::uint8_t h[64];
    kmzi::sha3_512(reinterpret_cast<const std::uint8_t*>(""), 0, h);
    expect(to_hex(h, 64) == ref, "SHA3-512 empty");
}

void test_sha3_abc() {
    const std::string ref =
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
    std::uint8_t h[64];
    const char* msg = "abc";
    kmzi::sha3_512(reinterpret_cast<const std::uint8_t*>(msg), 3, h);
    expect(to_hex(h, 64) == ref, "SHA3-512 abc");
}

void test_garner_small() {
    kmzi::RsaPrivateKey key;
    key.p = 61;
    key.q = 53;
    key.n = key.p * key.q;
    key.e = 17;
    const mpz_class lam = kmzi::lcm_mpz(key.p - 1, key.q - 1);
    key.d = kmzi::egcd_inv(key.e, lam);
    key.dp = key.d % (key.p - 1);
    key.dq = key.d % (key.q - 1);
    key.qinv = kmzi::egcd_inv(key.q, key.p);
    kmzi::RsaPublicKey pub{key.n, key.e};
    const mpz_class m = 65;
    const mpz_class c = kmzi::rsa_encrypt_raw(m, pub);
    const mpz_class m2 = kmzi::rsa_decrypt_crt(c, key);
    expect(m2 == m, "Garner small RSA");
}

void test_oaep_roundtrip(std::size_t mlen, const char* name) {
    std::uint8_t msg[kmzi::OAEP_MAX_M];
    for (std::size_t i = 0; i < mlen; ++i) {
        msg[i] = static_cast<std::uint8_t>(i * 17 + 3);
    }
    std::uint8_t em[kmzi::OAEP_K];
    const bool enc = kmzi::oaep_encode(msg, mlen, em);
    expect(enc, name);
    if (!enc) {
        return;
    }
    std::uint8_t out[kmzi::OAEP_MAX_M];
    std::size_t out_len = 0;
    const bool dec = kmzi::oaep_decode(em, out, &out_len, sizeof(out));
    expect(dec && out_len == mlen && std::memcmp(msg, out, mlen) == 0, name);
}

void test_oaep_tamper() {
    const char* msg = "hi";
    std::uint8_t em[kmzi::OAEP_K];
    expect(kmzi::oaep_encode(reinterpret_cast<const std::uint8_t*>(msg), 2, em),
           "OAEP encode for tamper");
    em[5] ^= 0xFF;
    std::uint8_t out[kmzi::OAEP_MAX_M];
    std::size_t out_len = 0;
    expect(!kmzi::oaep_decode(em, out, &out_len, sizeof(out)), "OAEP reject tampered");
}

void test_rsa_oaep_full() {
    using namespace kmzi;
    RsaPrivateKey priv = generate_keypair(2048, 65537);
    RsaPublicKey pub{priv.n, priv.e};
    expect(mpz_sizeinbase(priv.n.get_mpz_t(), 2) == 2048, "n is 2048-bit");

    const char* msg = "lab2 test msg";
    const std::size_t mlen = std::strlen(msg);
    std::uint8_t em[OAEP_K];
    expect(oaep_encode(reinterpret_cast<const std::uint8_t*>(msg), mlen, em), "full encode");
    auto ct = rsa_encrypt_bytes(em, OAEP_K, pub);
    auto em2 = rsa_decrypt_bytes(ct.data(), ct.size(), priv);
    std::uint8_t out[OAEP_MAX_M];
    std::size_t out_len = 0;
    expect(oaep_decode(em2.data(), out, &out_len, sizeof(out)), "full decode");
    expect(out_len == mlen && std::memcmp(out, msg, mlen) == 0, "full roundtrip");
}

void test_timing_rough() {
    using namespace kmzi;
    std::uint8_t em_ok[OAEP_K];
    std::uint8_t em_bad[OAEP_K];
    const char* msg = "timing";
    oaep_encode(reinterpret_cast<const std::uint8_t*>(msg), 6, em_ok);
    std::memcpy(em_bad, em_ok, OAEP_K);
    em_bad[0] = 0x01;

    std::uint8_t out[OAEP_MAX_M];
    std::size_t out_len = 0;
    constexpr int N = 200;

    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < N; ++i) {
        oaep_decode(em_ok, out, &out_len, sizeof(out));
    }
    auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < N; ++i) {
        oaep_decode(em_bad, out, &out_len, sizeof(out));
    }
    auto t2 = std::chrono::steady_clock::now();

    const auto us_ok =
        std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();
    const auto us_bad =
        std::chrono::duration_cast<std::chrono::microseconds>(t2 - t1).count();
    std::cout << "  timing OAEP decode: ok=" << us_ok << "us bad=" << us_bad << "us\n";
    expect(true, "timing measured");
}

}  // namespace

int main() {
    std::cout << "lab2 tests (variant 10)\n";
    test_sha3_empty();
    test_sha3_abc();
    test_garner_small();
    test_oaep_roundtrip(0, "OAEP empty message");
    test_oaep_roundtrip(1, "OAEP 1-byte message");
    test_oaep_roundtrip(kmzi::OAEP_MAX_M, "OAEP max message");
    test_oaep_tamper();
    test_rsa_oaep_full();
    test_timing_rough();
    std::cout << (g_failed ? "FAILED count=" : "ALL PASSED, failures=") << g_failed << "\n";
    return g_failed ? 1 : 0;
}

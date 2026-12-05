#include "oaep.hpp"
#include "rsa_core.hpp"
#include "rsa_math.hpp"
#include "sha256.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

int g_failed = 0;

std::string hex_of(const uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 0x0F];
    }
    return s;
}

void ok(const char* name, bool cond) {
    std::printf("  [%s] %s\n", cond ? "OK" : "FAIL", name);
    if (!cond) ++g_failed;
}

uint64_t now_ns() {
    using clk = std::chrono::steady_clock;
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(clk::now().time_since_epoch()).count());
}

}

int main() {
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::printf("Лабораторная работа 2, вариант 11 (RSA-%d, SHA-256, CRT, OAEP, CT-MR)\n\n",
                RsaMath::kModulusBits);

    // SHA-256
    {
        uint8_t out[32];
        Sha256::hash(nullptr, 0, out);
        ok("SHA-256 пустая строка", hex_of(out, 32) ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        const uint8_t abc[] = {'a', 'b', 'c'};
        Sha256::hash(abc, 3, out);
        ok("SHA-256 abc", hex_of(out, 32) ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    // Арифметика
    {
        Bn b, e, m, r, a, g, x, y;
        RsaMath::from_word(b, 2); RsaMath::from_word(e, 10); RsaMath::from_word(m, 1000);
        ok("2^10 mod 1000", RsaMath::mod_exp(r, b, e, m) && BN_is_word(r.raw(), 24));
        RsaMath::from_word(a, 7); RsaMath::from_word(m, 80);
        ok("inv(7,80)", RsaMath::mod_inverse(r, a, m) && BN_is_word(r.raw(), 23));
        Bn bb; RsaMath::from_word(bb, 80);
        ok("gcd(7,80)=1", RsaMath::extended_gcd(g, x, y, a, bb) && BN_is_one(g.raw()));
    }

    // Малый RSA-CRT (p=11,q=17,e=7,m=42)
    {
        RsaPrivateKey k;
        RsaMath::from_word(k.p, 11); RsaMath::from_word(k.q, 17); RsaMath::from_word(k.e, 7);
        ok("derive_private", RsaMath::derive_private(k));
        Bn msg, c, back;
        RsaMath::from_word(msg, 42);
        ok("encrypt m=42 -> 15", RsaCore::encrypt(c, msg, k.e, k.n) && BN_is_word(c.raw(), 15));
        ok("CRT 15 -> 42", RsaCore::decrypt_crt(back, c, k) && BN_is_word(back.raw(), 42));
        ok("n=187, d=23, dp=3, dq=7, qinv=2",
           BN_is_word(k.n.raw(), 187) && BN_is_word(k.d.raw(), 23) &&
           BN_is_word(k.dp.raw(), 3) && BN_is_word(k.dq.raw(), 7) &&
           BN_is_word(k.qinv.raw(), 2));
    }

    // Миллер-Рабин
    {
        Bn bases[5]; unsigned long w[] = {2, 3, 5, 7, 11};
        for (int i = 0; i < 5; ++i) RsaMath::from_word(bases[i], w[i]);
        unsigned long primes[] = {97, 101, 409, 1223};
        unsigned long comps[] = {91, 341, 561, 2047};
        for (unsigned long p : primes) { Bn n; RsaMath::from_word(n, p);
            char buf[32]; std::snprintf(buf, sizeof(buf), "CT %lu простое", p);
            ok(buf, RsaMath::miller_rabin_ct(n, bases, 5)); }
        for (unsigned long c : comps) { Bn n; RsaMath::from_word(n, c);
            char buf[32]; std::snprintf(buf, sizeof(buf), "CT %lu составное", c);
            ok(buf, !RsaMath::miller_rabin_ct(n, bases, 5)); }
    }

    // OAEP
    {
        const uint8_t msg[] = {'K', 'M', 'Z', 'I', '-', '1', '1'};
        uint8_t seed[Oaep::kHashLen];
        for (int i = 0; i < Oaep::kHashLen; ++i) seed[i] = static_cast<uint8_t>(i);
        std::array<uint8_t, Oaep::kModulusBytes> em{};
        std::array<uint8_t, Oaep::kMaxMessage> back{};
        std::size_t len = 99;
        ok("OAEP encode", Oaep::encode_with_seed(msg, sizeof(msg), nullptr, 0, seed, em));
        ok("OAEP decode", Oaep::decode(em, nullptr, 0, back, len) && len == sizeof(msg) &&
                          std::memcmp(back.data(), msg, sizeof(msg)) == 0);
        auto bad = em; bad[0] ^= 1;
        ok("OAEP битый отвергнут", !Oaep::decode(bad, nullptr, 0, back, len) && len == 0);
        auto full = back; full.fill(0xA5);
        ok("OAEP max 318", Oaep::encode_with_seed(full.data(), full.size(), nullptr, 0, seed, em) &&
                           Oaep::decode(em, nullptr, 0, back, len) &&
                           len == static_cast<std::size_t>(Oaep::kMaxMessage));
        ok("OAEP переполнение отвергнуто",
           !Oaep::encode_with_seed(full.data(), full.size() + 1, nullptr, 0, seed, em));
    }

    if (g_failed) { std::printf("\nПровалов до генерации ключа: %d\n", g_failed); return 1; }

    // Полный ключ + сквозной OAEP
    RsaPrivateKey key;
    const uint64_t t0 = now_ns();
    ok("генерация ключа RSA-3072", RsaMath::generate_keypair(key, RsaMath::kModulusBits));
    std::printf("  генерация: %.2f с\n", static_cast<double>(now_ns() - t0) / 1e9);
    if (g_failed) return 1;

    const uint8_t text[] = "Variant 11: RSA-3072, SHA-256, CRT, OAEP";
    std::array<uint8_t, Oaep::kModulusBytes> ct{};
    std::array<uint8_t, Oaep::kMaxMessage> back{};
    std::size_t len = 0;
    {
        std::array<uint8_t, Oaep::kModulusBytes> em{};
        Bn m, c;
        ok("seal", Oaep::encode(text, sizeof(text) - 1, nullptr, 0, em) &&
                   RsaMath::from_bytes(m, em.data(), Oaep::kModulusBytes) &&
                   RsaCore::encrypt(c, m, key.e, key.n) &&
                   RsaMath::to_bytes_pad(c, ct.data(), Oaep::kModulusBytes));
        Bn cc, mm;
        ok("open", RsaMath::from_bytes(cc, ct.data(), Oaep::kModulusBytes) &&
                   RsaCore::decrypt_crt(mm, cc, key) &&
                   RsaMath::to_bytes_pad(mm, em.data(), Oaep::kModulusBytes) &&
                   Oaep::decode(em, nullptr, 0, back, len) && len == sizeof(text) - 1 &&
                   std::memcmp(back.data(), text, len) == 0);
    }

    // Constant-time: CT-валидный vs CT-битый OAEP
    {
        uint8_t seed[Oaep::kHashLen];
        for (int i = 0; i < Oaep::kHashLen; ++i) seed[i] = static_cast<uint8_t>(0xA0 + i);
        std::array<uint8_t, Oaep::kModulusBytes> good{};
        Oaep::encode_with_seed(text, sizeof(text) - 1, nullptr, 0, seed, good);
        auto bad = good; bad[0] = 0x01;
        std::array<uint8_t, Oaep::kMaxMessage> out{};
        volatile unsigned sink = 0;
        auto bench = [&](const std::array<uint8_t, Oaep::kModulusBytes>& blk) {
            const uint64_t a = now_ns();
            for (int i = 0; i < 2000; ++i) {
                std::size_t l = 0;
                sink ^= Oaep::decode(blk, nullptr, 0, out, l) ? 1u : 0u;
                sink += static_cast<unsigned>(l);
            }
            return (now_ns() - a) / 2000;
        };
        const uint64_t tg = bench(good), tb = bench(bad);
        std::printf("\nCT decode: валидный %.2f us, битый %.2f us, отношение %.3f\n",
                    tg / 1e3, tb / 1e3, static_cast<double>(tb) / static_cast<double>(tg));
        std::printf("(sink %u)\n", sink);
    }

    std::printf("\n%s, провалов: %d\n",
                g_failed ? "Есть ошибки" : "Все проверки пройдены", g_failed);
    return g_failed ? 1 : 0;
}

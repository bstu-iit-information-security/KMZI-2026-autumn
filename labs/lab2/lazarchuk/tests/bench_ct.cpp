// Замер тактов (rdtsc) для доказательства constant-time природы.
//  A) сравнение lHash: XOR-аккумулятор vs наивное сравнение с ранним выходом (контроль);
//  B) OAEP decode: валидный контейнер vs разные виды повреждений;
//  C) полное расшифрование RSA-OAEP: валидный vs повреждённый шифротекст.
// Классы измеряются вперемешку (случайный порядок), чтобы дрейф частоты/шума
// действовал на все классы одинаково. Для t-статистики Уэлча верхние 5% выбросов
// отбрасываются (приём dudect).
#include <x86intrin.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

#include "ct.hpp"
#include "oaep.hpp"
#include "rng.hpp"
#include "rsa_oaep.hpp"
#include "sha256.hpp"

static inline uint64_t tick() {
    _mm_lfence();
    uint64_t t = __rdtsc();
    _mm_lfence();
    return t;
}

static uint64_t g_s = 0x9E3779B97F4A7C15ULL;
static inline uint32_t rnd() {
    g_s ^= g_s << 13; g_s ^= g_s >> 7; g_s ^= g_s << 17;
    return uint32_t(g_s >> 32);
}

struct Stats { double mean, median, t; };

// сравнение класса с эталонным классом 0
static void report(const char* name, std::vector<uint64_t> a, std::vector<uint64_t> base, bool is_base) {
    auto crop = [](std::vector<uint64_t>& v, uint64_t lim) {
        v.erase(std::remove_if(v.begin(), v.end(), [&](uint64_t x) { return x > lim; }), v.end());
    };
    std::vector<uint64_t> all = base;
    all.insert(all.end(), a.begin(), a.end());
    std::sort(all.begin(), all.end());
    const uint64_t lim = all[all.size() * 95 / 100];
    std::vector<uint64_t> A = a, B = base;
    crop(A, lim); crop(B, lim);
    auto ms = [](const std::vector<uint64_t>& v, double& m, double& var) {
        double s = 0; for (auto x : v) s += x; m = s / v.size();
        double q = 0; for (auto x : v) q += (x - m) * (x - m); var = q / (v.size() - 1);
    };
    double ma, va, mb, vb; ms(A, ma, va); ms(B, mb, vb);
    double t = (ma - mb) / std::sqrt(va / A.size() + vb / B.size());
    std::sort(a.begin(), a.end());
    std::printf("  %-44s median %9llu  mean %11.1f  t=%s%6.2f\n", name,
                (unsigned long long)a[a.size() / 2], ma, is_base ? "  (эталон)" : "", is_base ? 0.0 : t);
}

__attribute__((noinline)) static bool naive_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return false;  // ранний выход - утечка позиции первого различия
    return true;
}

int main() {
    using namespace oaep;
    std::printf("Замер тактов (rdtsc). |t| < 4.5 - нет статистически значимой зависимости времени от класса.\n\n");

    // ---------------- A) сравнение lHash ----------------
    {
        const int N = 400000;
        uint8_t ref[32], arr[4][32];
        rng::random_bytes(ref, 32);
        for (int c = 0; c < 4; ++c) std::memcpy(arr[c], ref, 32);
        arr[1][0] ^= 1;    // различие в первом байте
        arr[2][31] ^= 1;   // различие в последнем байте
        arr[3][15] ^= 0x80;
        // класс 0 = полностью равные
        const char* names[4] = {"равны", "различие в байте 0", "различие в байте 31", "различие в байте 15"};
        std::vector<uint64_t> tc[4], tn[4];
        volatile uint32_t sink = 0;
        for (int i = 0; i < N; ++i) {
            int c = rnd() & 3;
            uint64_t t0 = tick();
            uint32_t r = ct::equal_mask(ref, arr[c], 32);
            uint64_t t1 = tick();
            sink += r;
            tc[c].push_back(t1 - t0);
            t0 = tick();
            bool r2 = naive_equal(ref, arr[c], 32);
            t1 = tick();
            sink += r2;
            tn[c].push_back(t1 - t0);
        }
        std::printf("A) Сравнение lHash (32 байта), такты на вызов:\n");
        std::printf(" XOR-аккумулятор (наша реализация):\n");
        for (int c = 0; c < 4; ++c) report(names[c], tc[c], tc[0], c == 0);
        std::printf(" Наивное сравнение с ранним выходом (контроль - ДОЛЖНА утекать):\n");
        for (int c = 0; c < 4; ++c) report(names[c], tn[c], tn[0], c == 0);
        std::printf("\n");
    }

    // ---------------- B) oaep::decode ----------------
    {
        const int N = 100000;
        const size_t mlen = 100;
        uint8_t seed[HLEN], db[DB_LEN], lh[HLEN];
        rng::random_bytes(seed, HLEN);
        sha256(nullptr, 0, lh);
        auto build = [&]() {
            std::memcpy(db, lh, HLEN);
            std::memset(db + HLEN, 0, MAX_MSG - mlen);
            db[HLEN + MAX_MSG - mlen] = 1;
            rng::random_bytes(db + HLEN + MAX_MSG - mlen + 1, mlen);
        };
        const int NC = 8;
        static uint8_t em[NC][K];
        const char* names[NC] = {"валидный контейнер", "Y (EM[0]) != 0", "lHash: ошибка в байте 0",
                                 "lHash: ошибка в байте 31", "нет разделителя 0x01",
                                 "мусор в PS", "случайный EM", "разделитель 0x02"};
        build(); mask_and_pack(db, seed, em[0]);
        build(); mask_and_pack(db, seed, em[1]); em[1][0] = 0x55;
        build(); db[0] ^= 1; mask_and_pack(db, seed, em[2]);
        build(); db[31] ^= 1; mask_and_pack(db, seed, em[3]);
        build(); std::memset(db + HLEN, 0, PSM_LEN); mask_and_pack(db, seed, em[4]);
        build(); db[HLEN] = 0x37; mask_and_pack(db, seed, em[5]);
        rng::random_bytes(em[6], K); em[6][0] = 0;
        build(); db[HLEN + MAX_MSG - mlen] = 2; mask_and_pack(db, seed, em[7]);

        std::vector<uint64_t> t[NC];
        uint8_t out[MAX_MSG]; size_t olen;
        volatile int sink = 0;
        for (int i = 0; i < N * NC; ++i) {
            int c = rnd() % NC;
            uint64_t t0 = tick();
            int s = decode(em[c], nullptr, 0, out, &olen);
            uint64_t t1 = tick();
            sink += s;
            t[c].push_back(t1 - t0);
        }
        std::printf("B) oaep::decode (распаковка EM), такты на вызов:\n");
        for (int c = 0; c < NC; ++c) report(names[c], t[c], t[0], c == 0);
        std::printf("\n");
    }

    // ---------------- C) полное расшифрование RSA-OAEP ----------------
    {
        nt::Ctx ctx;
        nt::KeyPair key;
        nt::generate_keypair(4096, 65537, key, ctx);
        uint8_t msg[200], good[K], bad_flip[K], bad_rand[K], out[MAX_MSG];
        size_t olen;
        rng::random_bytes(msg, sizeof msg);
        rsa_oaep::encrypt(key, msg, sizeof msg, nullptr, 0, good);
        std::memcpy(bad_flip, good, K);
        bad_flip[K - 1] ^= 0x01;                      // испорчен один бит
        rng::random_bytes(bad_rand, K); bad_rand[0] = 0x00;   // мусор, но c < N
        const uint8_t* cts[3] = {good, bad_flip, bad_rand};
        const char* names[3] = {"валидный шифротекст", "повреждён 1 бит", "случайный шифротекст"};
        const int N = 1200;
        std::vector<uint64_t> t[3];
        volatile int sink = 0;
        for (int i = 0; i < N * 3; ++i) {
            int c = rnd() % 3;
            uint64_t t0 = tick();
            int s = rsa_oaep::decrypt(key, cts[c], nullptr, 0, out, &olen);
            uint64_t t1 = tick();
            sink += s;
            t[c].push_back(t1 - t0);
        }
        std::printf("C) Полное расшифрование RSA-4096-OAEP-SHA256 (CRT), такты на вызов:\n");
        for (int c = 0; c < 3; ++c) report(names[c], t[c], t[0], c == 0);
    }
    return 0;
}

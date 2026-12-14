// Тесты корректности. Код тестов может использовать std::vector - это не часть
// защищённого ядра (src/), оно построено только на массивах фиксированного размера.
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "ct.hpp"
#include "oaep.hpp"
#include "rng.hpp"
#include "rsa_core.hpp"
#include "rsa_oaep.hpp"
#include "sha256.hpp"

static int g_fail = 0, g_total = 0;
#define CHECK(cond, name)                                         \
    do {                                                          \
        ++g_total;                                                \
        if (!(cond)) { ++g_fail; std::printf("  [FAIL] %s\n", name); } \
        else std::printf("  [ ok ] %s\n", name);                  \
    } while (0)

static std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
static std::string sha_hex(const std::string& s) {
    uint8_t o[32];
    sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), o);
    return hex(o, 32);
}
using nt::Big;
using nt::Ctx;

// Эталонная (НЕ constant-time) распаковка с ранними выходами - для дифференциального теста.
static bool naive_decode(const uint8_t em[oaep::K], const uint8_t* label, size_t llen,
                         std::vector<uint8_t>& out) {
    using namespace oaep;
    if (em[0] != 0) return false;
    uint8_t seed[HLEN], db[DB_LEN], mask[DB_LEN], lh[HLEN];
    sha256(label, llen, lh);
    mgf1(em + 1 + HLEN, DB_LEN, mask, HLEN);
    for (size_t i = 0; i < HLEN; ++i) seed[i] = em[1 + i] ^ mask[i];
    mgf1(seed, HLEN, mask, DB_LEN);
    for (size_t i = 0; i < DB_LEN; ++i) db[i] = em[1 + HLEN + i] ^ mask[i];
    if (std::memcmp(lh, db, HLEN) != 0) return false;
    size_t i = HLEN;
    while (i < DB_LEN && db[i] == 0) ++i;
    if (i >= DB_LEN || db[i] != 1) return false;
    out.assign(db + i + 1, db + DB_LEN);
    return true;
}

int main() {
    Ctx ctx;

    std::printf("== SHA-256 (известные ответы FIPS 180-4) ==\n");
    CHECK(sha_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256(\"\")");
    CHECK(sha_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256(\"abc\")");
    CHECK(sha_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "SHA-256(448-битное сообщение)");
    CHECK(sha_hex(std::string(1000000, 'a')) ==
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
          "SHA-256(10^6 x 'a')");

    std::printf("== Расширенный Евклид ==\n");
    {
        Big a(240), b(46), g, x, y, t1, t2, s;
        nt::egcd(a, b, g, x, y, ctx);
        BN_mul(t1.get(), a.get(), x.get(), ctx.get());
        BN_mul(t2.get(), b.get(), y.get(), ctx.get());
        BN_add(s.get(), t1.get(), t2.get());
        CHECK(BN_is_word(g.get(), 2) && BN_cmp(s.get(), g.get()) == 0, "gcd(240,46)=2, a*x+b*y=g");
        Big a2(3), m(11), inv;
        CHECK(nt::mod_inverse(a2, m, inv, ctx) && BN_is_word(inv.get(), 4), "3^-1 mod 11 = 4");
        Big a3(6), m3(9), inv3;
        CHECK(!nt::mod_inverse(a3, m3, inv3, ctx), "6^-1 mod 9 не существует");
    }

    std::printf("== Миллер-Рабин ==\n");
    {
        auto isp = [&](unsigned long v) { Big n(v); return nt::is_probable_prime(n, 20, ctx); };
        CHECK(isp(2) && isp(3) && isp(1000003) && isp(2305843009213693951UL), "простые: 2, 3, 1000003, 2^61-1");
        CHECK(!isp(1) && !isp(561) && !isp(41041) && !isp(3215031751UL) && !isp(1000001), "составные: 1, 561, 41041, 3215031751, 1000001 (числа Кармайкла / псевдопростые)");
    }

    std::printf("== Малый пример CRT/Гарнера (p=61, q=53, e=17) ==\n");
    {
        Big p(61), q(53), n, e(17), d, dp, dq, qinv, lam, g, x, y, pm1(60), qm1(52), tmp;
        BN_mul(n.get(), p.get(), q.get(), ctx.get());
        nt::egcd(pm1, qm1, g, x, y, ctx);
        BN_mul(tmp.get(), pm1.get(), qm1.get(), ctx.get());
        BN_div(lam.get(), nullptr, tmp.get(), g.get(), ctx.get());
        nt::mod_inverse(e, lam, d, ctx);
        BN_nnmod(dp.get(), d.get(), pm1.get(), ctx.get());
        BN_nnmod(dq.get(), d.get(), qm1.get(), ctx.get());
        nt::mod_inverse(q, p, qinv, ctx);
        std::printf("  N=%s lambda=%s d=%s dp=%s dq=%s qinv=%s\n", BN_bn2dec(n.get()),
                    BN_bn2dec(lam.get()), BN_bn2dec(d.get()), BN_bn2dec(dp.get()),
                    BN_bn2dec(dq.get()), BN_bn2dec(qinv.get()));
        Big m(65), c, m1, m2, m_out, h, diff, c1;
        rsa::encrypt(m, n, e, c, ctx);
        std::printf("  m=65 -> c=%s\n", BN_bn2dec(c.get()));
        nt::mod_pow(m1, c, dp, p, ctx);
        nt::mod_pow(m2, c, dq, q, ctx);
        BN_sub(diff.get(), m1.get(), m2.get());
        if (BN_is_negative(diff.get())) BN_add(diff.get(), diff.get(), p.get());
        BN_mod_mul(h.get(), qinv.get(), diff.get(), p.get(), ctx.get());
        std::printf("  m1=%s m2=%s h=%s\n", BN_bn2dec(m1.get()), BN_bn2dec(m2.get()), BN_bn2dec(h.get()));
        rsa::garner(c, p, q, dp, dq, qinv, m_out, ctx);
        CHECK(BN_is_word(c.get(), 2790) && BN_is_word(m1.get(), 4) && BN_is_word(m2.get(), 12) &&
                  BN_is_word(h.get(), 1) && BN_is_word(m_out.get(), 65),
              "c=2790, m1=4, m2=12, h=1, m=m2+h*q=65");
    }

    std::printf("== Генерация ключа 4096 бит ==\n");
    nt::KeyPair key;
    auto t0 = std::chrono::steady_clock::now();
    nt::generate_keypair(4096, 65537, key, ctx);
    auto t1 = std::chrono::steady_clock::now();
    std::printf("  время: %.2f с\n", std::chrono::duration<double>(t1 - t0).count());
    {
        Big t, one(1), pm1, qm1, r;
        CHECK(key.n.bits() == 4096 && key.p.bits() == 2048 && key.q.bits() == 2048, "|N|=4096, |p|=|q|=2048");
        BN_mul(t.get(), key.p.get(), key.q.get(), ctx.get());
        CHECK(BN_cmp(t.get(), key.n.get()) == 0, "N = p*q");
        CHECK(nt::is_probable_prime(key.p, 20, ctx) && nt::is_probable_prime(key.q, 20, ctx), "p, q простые (20 раундов M-R)");
        BN_sub(pm1.get(), key.p.get(), BN_value_one());
        BN_sub(qm1.get(), key.q.get(), BN_value_one());
        BN_mod_mul(r.get(), key.e.get(), key.d.get(), pm1.get(), ctx.get());
        bool a = r.is_one();
        BN_mod_mul(r.get(), key.e.get(), key.d.get(), qm1.get(), ctx.get());
        CHECK(a && r.is_one(), "e*d = 1 (mod p-1) и (mod q-1)");
        BN_mod_mul(r.get(), key.q.get(), key.qinv.get(), key.p.get(), ctx.get());
        CHECK(r.is_one(), "q*qinv = 1 (mod p)");
        Big dp2, dq2;
        BN_nnmod(dp2.get(), key.d.get(), pm1.get(), ctx.get());
        BN_nnmod(dq2.get(), key.d.get(), qm1.get(), ctx.get());
        CHECK(BN_cmp(dp2.get(), key.dp.get()) == 0 && BN_cmp(dq2.get(), key.dq.get()) == 0, "dp = d mod (p-1), dq = d mod (q-1)");
    }

    std::printf("== Сырое RSA: CRT == обычное расшифрование ==\n");
    {
        bool all = true, rt = true;
        for (int i = 0; i < 5; ++i) {
            uint8_t buf[512];
            rng::random_bytes(buf, sizeof buf);
            buf[0] &= 0x7F;  // гарантированно < N
            Big m, c, m_crt, m_plain;
            m.from_bytes(buf, sizeof buf);
            rsa::encrypt(m, key.n, key.e, c, ctx);
            rsa::decrypt_crt(key, c, m_crt, ctx);
            rsa::decrypt_plain(key, c, m_plain, ctx);
            all &= (BN_cmp(m_crt.get(), m_plain.get()) == 0);
            rt &= (BN_cmp(m_crt.get(), m.get()) == 0);
        }
        CHECK(all, "m_CRT == m_plain (5 случайных сообщений)");
        CHECK(rt, "decrypt(encrypt(m)) == m");

        const int N = 5;
        Big m(123456789), c, o;
        rsa::encrypt(m, key.n, key.e, c, ctx);
        auto a0 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; ++i) rsa::decrypt_plain(key, c, o, ctx);
        auto a1 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; ++i) rsa::decrypt_crt(key, c, o, ctx);
        auto a2 = std::chrono::steady_clock::now();
        double tp = std::chrono::duration<double, std::milli>(a1 - a0).count() / N;
        double tc = std::chrono::duration<double, std::milli>(a2 - a1).count() / N;
        std::printf("  без CRT: %.2f мс, с CRT: %.2f мс, ускорение x%.2f\n", tp, tc, tp / tc);
        CHECK(tc < tp, "CRT быстрее обычного расшифрования");
    }

    std::printf("== OAEP: структура и границы длины ==\n");
    {
        using namespace oaep;
        static_assert(MAX_MSG == 446, "k - 2hLen - 2");
        uint8_t msg[MAX_MSG + 1];
        rng::random_bytes(msg, sizeof msg);
        uint8_t em[K], out[MAX_MSG];
        size_t olen;
        bool all = true;
        const size_t lens[] = {0, 1, 2, 31, 32, 33, 100, 445, 446};
        for (size_t L : lens) {
            bool e1 = encode(msg, L, nullptr, 0, em);
            int s = decode(em, nullptr, 0, out, &olen);
            all &= e1 && s == 1 && olen == L && (L == 0 || std::memcmp(out, msg, L) == 0);
        }
        CHECK(all, "encode/decode: длины 0,1,2,31,32,33,100,445,446 (граничные: 0 и k-2hLen-2)");
        CHECK(!encode(msg, MAX_MSG + 1, nullptr, 0, em), "длина 447 > k-2hLen-2 отвергается при упаковке");
        encode(msg, 10, nullptr, 0, em);
        CHECK(em[0] == 0x00, "первый байт EM = 0x00");

        // метка
        const uint8_t lab[] = {'L', 'A', 'B'}, lab2[] = {'L', 'A', 'C'};
        encode(msg, 20, lab, 3, em);
        CHECK(decode(em, lab, 3, out, &olen) == 1 && olen == 20, "правильная метка принимается");
        int sw = decode(em, lab2, 3, out, &olen);
        bool zeroed = (olen == 0);
        for (size_t i = 0; i < MAX_MSG; ++i) zeroed &= (out[i] == 0);
        CHECK(sw == 0 && zeroed, "неверная метка: ошибка, out обнулён, длина 0");

        // известный ответ с фиксированным seed (детерминизм упаковки)
        uint8_t seed[HLEN], em2[K];
        std::memset(seed, 0xA5, HLEN);
        encode_with_seed(msg, 50, nullptr, 0, seed, em);
        encode_with_seed(msg, 50, nullptr, 0, seed, em2);
        CHECK(std::memcmp(em, em2, K) == 0, "при одном seed упаковка детерминирована");
        encode(msg, 50, nullptr, 0, em);
        encode(msg, 50, nullptr, 0, em2);
        CHECK(std::memcmp(em, em2, K) != 0, "разные seed -> разный EM (рандомизация)");

        // MGF1: стыковка блоков
        uint8_t m1[100], m2[64];
        const uint8_t z[3] = {'b', 'a', 'r'};
        mgf1(z, 3, m1, 100);
        mgf1(z, 3, m2, 64);
        CHECK(std::memcmp(m1, m2, 64) == 0, "MGF1: префикс длиннее маски совпадает с короткой");
        uint8_t h0[32], z0[7] = {'b', 'a', 'r', 0, 0, 0, 0};
        sha256(z0, 7, h0);
        CHECK(std::memcmp(m1, h0, 32) == 0, "MGF1: первый блок = SHA-256(Z || 00000000)");
    }

    std::printf("== OAEP: constant-time decode против эталонной (с ранними выходами) ==\n");
    {
        using namespace oaep;
        uint8_t seed[HLEN], db[DB_LEN], em[K], out[MAX_MSG];
        size_t olen;
        int mism = 0, cases = 0;
        std::vector<uint8_t> ref;
        auto compare = [&](const char* what) {
            (void)what;
            int s = decode(em, nullptr, 0, out, &olen);
            ref.clear();
            bool r = naive_decode(em, nullptr, 0, ref);
            ++cases;
            if ((s == 1) != r) { ++mism; return; }
            if (r && (olen != ref.size() || std::memcmp(out, ref.data(), olen) != 0)) ++mism;
            if (!r && olen != 0) ++mism;
        };
        for (int iter = 0; iter < 200; ++iter) {
            rng::random_bytes(seed, HLEN);
            uint8_t lh[HLEN];
            sha256(nullptr, 0, lh);
            const size_t mlen = (iter * 7) % (MAX_MSG + 1);
            auto build = [&]() {
                std::memcpy(db, lh, HLEN);
                std::memset(db + HLEN, 0, MAX_MSG - mlen);
                db[HLEN + MAX_MSG - mlen] = 1;
                rng::random_bytes(db + HLEN + MAX_MSG - mlen + 1, mlen);
            };
            // 0) корректный
            build(); mask_and_pack(db, seed, em); compare("valid");
            // 1) lHash: ошибка в одном из байтов (0, 15, 31)
            for (int pos : {0, 15, 31}) {
                build(); db[pos] ^= 0x10; mask_and_pack(db, seed, em); compare("lhash");
            }
            // 2) нет разделителя (только нули)
            build(); std::memset(db + HLEN, 0, PSM_LEN); mask_and_pack(db, seed, em); compare("nosep");
            // 3) мусор (не 0 и не 1) до разделителя
            if (mlen < MAX_MSG) {
                build(); db[HLEN] = 0x37; mask_and_pack(db, seed, em); compare("junk");
            }
            // 4) первый байт EM != 0
            build(); mask_and_pack(db, seed, em); em[0] = uint8_t(1 + iter % 255); compare("Y");
            // 5) полностью случайный EM
            rng::random_bytes(em, K); em[0] = 0; compare("random");
            // 6) разделитель 0x02 вместо 0x01
            build(); db[HLEN + MAX_MSG - mlen] = 2; mask_and_pack(db, seed, em); compare("sep2");
        }
        std::printf("  сравнено случаев: %d, расхождений: %d\n", cases, mism);
        CHECK(mism == 0, "decode (constant-time) == эталонная распаковка на всех случаях");
    }

    std::printf("== RSA-OAEP целиком ==\n");
    {
        uint8_t msg[oaep::MAX_MSG], ct1[oaep::K], out[oaep::MAX_MSG];
        size_t olen;
        rng::random_bytes(msg, sizeof msg);
        bool all = true;
        for (size_t L : {size_t(0), size_t(1), size_t(446)}) {
            bool e1 = rsa_oaep::encrypt(key, msg, L, nullptr, 0, ct1);
            int s = rsa_oaep::decrypt(key, ct1, nullptr, 0, out, &olen);
            all &= e1 && s == 1 && olen == L && (L == 0 || std::memcmp(out, msg, L) == 0);
        }
        CHECK(all, "полный цикл для длин 0, 1 и 446 (максимум)");
        CHECK(!rsa_oaep::encrypt(key, msg, 447, nullptr, 0, ct1), "сообщение 447 байт отвергается");

        rsa_oaep::encrypt(key, msg, 64, nullptr, 0, ct1);
        int bad = 0, tot = 0;
        for (size_t pos : {size_t(0), size_t(1), size_t(100), size_t(255), size_t(511)}) {
            uint8_t cc[oaep::K];
            std::memcpy(cc, ct1, sizeof cc);
            cc[pos] ^= 0x01;
            int s = rsa_oaep::decrypt(key, cc, nullptr, 0, out, &olen);
            ++tot; bad += (s == 0 && olen == 0);
        }
        CHECK(bad == tot, "повреждённый шифротекст (5 позиций) всегда отвергается, длина 0");
        uint8_t big[oaep::K];
        std::memset(big, 0xFF, sizeof big);
        CHECK(rsa_oaep::decrypt(key, big, nullptr, 0, out, &olen) == 0, "c >= N отвергается");
    }

    std::printf("\nИтого: %d проверок, провалено: %d\n", g_total, g_fail);
    return g_fail == 0 ? 0 : 1;
}

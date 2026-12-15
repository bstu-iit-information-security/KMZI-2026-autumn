#include "ct.hpp"
#include "sha256.hpp"
#include "stb_sign.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

int g_failed = 0;

std::string bytes_hex(const uint8_t* data, std::size_t len) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 0x0F]);
    }
    return out;
}

std::string hash_hex(const uint8_t* data, std::size_t len) {
    uint8_t digest[Sha256::kDigestLen];
    Sha256::hash(data, len, digest);
    return bytes_hex(digest, sizeof(digest));
}

void expect_true(const char* name, bool ok) {
    if (ok) {
        std::printf("  [OK]   %s\n", name);
    } else {
        std::printf("  [FAIL] %s\n", name);
        ++g_failed;
    }
}

void expect_hex(const char* name, const U256& got, const char* want) {
    const std::string g = u256::to_hex(got);
    if (g == want) {
        std::printf("  [OK]   %s\n", name);
    } else {
        std::printf("  [FAIL] %s\n         got  %s\n         want %s\n", name, g.c_str(), want);
        ++g_failed;
    }
}

void print_point(const char* label, const PointAff& p) {
    if (p.infinity) {
        std::printf("%s\n  infinity\n", label);
        return;
    }
    std::printf("%s\n  x = %s\n  y = %s\n", label, u256::to_hex(p.x).c_str(),
                u256::to_hex(p.y).c_str());
}

bool same_jac(const PointJac& a, const PointJac& b) {
    return u256::compare(a.x, b.x) == 0 && u256::compare(a.y, b.y) == 0 &&
           u256::compare(a.z, b.z) == 0;
}

bool same_affine(const PointAff& a, const PointAff& b) { return ec_equal_affine(a, b); }

PointJac naive_mul(const Curve& curve, const PointJac& p, const U256& d) {
    PointJac r = ec_infinity(curve);
    const int nbits = u256::bit_length(d);
    for (int i = nbits - 1; i >= 0; --i) {
        r = ec_double(curve, r);
        if (u256::bit(d, i)) {
            r = ec_add(curve, r, p);
        }
    }
    return r;
}

int run_demo() {
    std::printf("Лабораторная работа 3, вариант 9\n");
    std::printf("СТБ 34.101.45, bign-curve256v1, проективные координаты Якоби\n");
    std::printf("Constant-time: метод фиксированного окна без утечек через кэш-память\n");
    std::printf("Хэш: SHA-256(M) вместо belt-hash (документированная замена)\n");

    const Curve& curve = Curve::stb256v1();
    const Mod& fp = curve.field();
    const Mod& fn = curve.order();

    std::printf("\n== SHA-256 ==\n");
    const uint8_t empty[] = {0};
    expect_true("SHA-256(\"\")",
                hash_hex(empty, 0) ==
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const uint8_t abc[] = {'a', 'b', 'c'};
    expect_true("SHA-256(abc)",
                hash_hex(abc, 3) ==
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const char* long_msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    expect_true("SHA-256(64-байтовый вектор)",
                hash_hex(reinterpret_cast<const uint8_t*>(long_msg), std::strlen(long_msg)) ==
                    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    std::printf("\n== Арифметика GF(p) ==\n");
    expect_hex("p = 2^256 - 189", fp.modulus(),
               "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43");
    expect_hex("2 + 3 = 5", fp.from_mont(fp.add(fp.from_small(2), fp.from_small(3))),
               "0000000000000000000000000000000000000000000000000000000000000005");
    expect_hex("7 * 8 = 56", fp.from_mont(fp.mul(fp.from_small(7), fp.from_small(8))),
               "0000000000000000000000000000000000000000000000000000000000000038");
    expect_hex("7 * 7^-1 = 1",
               fp.from_mont(fp.mul(fp.from_small(7), fp.inv(fp.from_small(7)))),
               "0000000000000000000000000000000000000000000000000000000000000001");
    const U256 minus_one =
        fp.from_mont(fp.sub(fp.zero(), fp.one_mont()));  // p - 1 в обычной форме
    expect_hex("(p - 1) + 2 = 1", fp.from_mont(fp.add(fp.to_mont(minus_one), fp.from_small(2))),
               "0000000000000000000000000000000000000000000000000000000000000001");
    expect_hex("2 - 2 = 0", fp.from_mont(fp.sub(fp.from_small(2), fp.from_small(2))),
               "0000000000000000000000000000000000000000000000000000000000000000");

    std::printf("\n== Кривая bign-curve256v1 ==\n");
    expect_hex("q (порядок G)", fn.modulus(),
               "ffffffffffffffffffffffffffffffffd95c8ed60dfb4dfc7e5abf99263d6607");
    expect_hex("a = p - 3", curve.a(),
               "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff40");
    expect_hex("b", curve.b(),
               "77ce6c1515f3a8edd2c13aabe4d8fbbe4cf55069978b9253b22e7d6bd69c03f1");

    const PointAff g = ec_to_affine(curve, curve.generator());
    expect_true("G лежит на кривой", curve.on_curve(g));
    expect_hex("G.x", g.x, "0000000000000000000000000000000000000000000000000000000000000000");
    expect_hex("G.y", g.y, "6bf7fc3cfb16d69f5ce4c9a351d6835d78913966c408f6521e29cf1804516a93");

    U256 one;
    U256 two_g_scalar;
    u256::set_word(one, 1);
    u256::set_word(two_g_scalar, 2);

    const PointAff one_g = ec_to_affine(curve, ct::secure_mul(curve, curve.generator(), one));
    expect_true("1·G = G", same_affine(one_g, g));

    const PointAff two_g =
        ec_to_affine(curve, ct::secure_mul(curve, curve.generator(), two_g_scalar));
    expect_true("2G лежит на кривой", curve.on_curve(two_g));
    expect_hex("x(2G)", two_g.x,
               "2d8419e3d905d21e3611261dadc95bb35583090c2cadd0c807f53bb3828f0995");
    expect_hex("y(2G)", two_g.y,
               "e62690d81bdc754efaf5b2770054564849621e8a933a7ecd6c02387649cf258a");

    expect_true("q·G = O",
                ec_to_affine(curve, ct::secure_mul(curve, curve.generator(), fn.modulus()))
                    .infinity);

    bool multiples_ok = true;
    PointJac acc = ec_infinity(curve);
    for (uint64_t k = 1; k <= 8; ++k) {
        U256 s;
        u256::set_word(s, k);
        acc = ec_add(curve, acc, curve.generator());
        multiples_ok = multiples_ok &&
                       same_affine(ec_to_affine(curve, acc),
                                   ec_to_affine(curve, ct::secure_mul(curve, curve.generator(), s)));
    }
    expect_true("1G..8G совпадают с последовательным сложением", multiples_ok);

    const PointJac sum_gg = ec_add(curve, curve.generator(), curve.generator());
    const PointJac double_g = ec_double(curve, curve.generator());
    expect_true("G + G = 2G = Double(G)",
                same_affine(ec_to_affine(curve, sum_gg), two_g) &&
                    same_affine(ec_to_affine(curve, double_g), two_g));
    expect_true("G + (−G) = O",
                ec_to_affine(curve, ec_add(curve, curve.generator(),
                                           ec_neg(curve, curve.generator())))
                    .infinity);

    // Проверка фиксированного окна против классического Double-and-Add.
    const char* scalar_hexes[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "000000000000000000000000000000000000000000000000000000000000000f",
        "0000000000000000000000000000000000000000000000000000000000000010",
        "00000000000000000000000000000000000000000000000000000000deadbeef",
        "0000000000000000000000000000000100000000000000000000000000000000",
        "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffffd95c8ed60dfb4dfc7e5abf99263d6606",
    };
    bool window_ok = true;
    for (const char* hex : scalar_hexes) {
        U256 d;
        u256::from_hex(d, hex);
        window_ok = window_ok && same_affine(ec_to_affine(curve, ct::fixed_window_mul(curve, curve.generator(), d)),
                                             ec_to_affine(curve, naive_mul(curve, curve.generator(), d)));
    }
    expect_true("fixed-window = Double-and-Add для 9 скаляров", window_ok);

    // Constant-time выбор из таблицы: для каждого digit результат совпадает
    // с прямым обращением, но читаются все 16 элементов.
    PointJac table[ct::kTableSize];
    ct::build_window_table(curve, curve.generator(), table);
    bool lookup_ok = true;
    for (unsigned d = 0; d < ct::kTableSize; ++d) {
        lookup_ok = lookup_ok && same_jac(ct::ct_lookup(table, d), table[d]);
    }
    expect_true("ct_lookup(0..15) = table[0..15]", lookup_ok);

    std::printf("\n== ECDH ==\n");
    U256 d1;
    U256 d2;
    u256::from_hex(d1, "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210");
    u256::from_hex(d2, "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0");

    PointAff q1{};
    PointAff q2{};
    U256 s1{};
    U256 s2{};
    const bool fixed_keys = StbSign::public_key(curve, d1, q1) &&
                            StbSign::public_key(curve, d2, q2);
    expect_true("фиксированные открытые ключи сформированы", fixed_keys);
    expect_hex("Q_A.x (эталон Python)", q1.x,
               "2f9296c6b4b49323d4c186e5963e0d8dc6d4576d348461097240a4920adab311");
    expect_hex("Q_A.y (эталон Python)", q1.y,
               "e919d1806cf4ac12946a07d56fc5bf751e97fa0e967b7754308ff391de93b58b");
    const bool fixed_ecdh = fixed_keys && StbSign::ecdh_shared(curve, d1, q2, s1) &&
                            StbSign::ecdh_shared(curve, d2, q1, s2);
    expect_true("фиксированные ключи: общий секрет совпал",
                fixed_ecdh && u256::compare(s1, s2) == 0);
    expect_hex("K = x(d_A·Q_B) (эталон Python)", s1,
               "3434186eb2b2ba03df80fee3d510aa0a2aba7e1a8800ed187c206ba23140d279");

    EcKeyPair alice;
    EcKeyPair bob;
    const bool keygen = StbSign::generate_key(curve, alice) && StbSign::generate_key(curve, bob);
    const bool both = keygen && StbSign::ecdh_shared(curve, alice.d, bob.q, s1) &&
                      StbSign::ecdh_shared(curve, bob.d, alice.q, s2);
    expect_true("случайные ключи: общий секрет совпал", both && u256::compare(s1, s2) == 0);
    print_point("Алиса, открытый ключ Q_A:", alice.q);
    print_point("Боб, открытый ключ Q_B:", bob.q);
    std::printf("Общий секрет K = x(d_A·Q_B):\n  %s\n", u256::to_hex(s1).c_str());

    std::printf("\n== СТБ 34.101.45: подпись и проверка ==\n");
    const char* msg = "KMZI-2026 lab3 variant 9";
    uint8_t hash[StbSign::kHashLen];
    Sha256::hash(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg), hash);
    std::printf("M: %s\nSHA-256(M): %s\n", msg, bytes_hex(hash, sizeof(hash)).c_str());
    expect_true("SHA-256(M) контрольное значение",
                bytes_hex(hash, sizeof(hash)) ==
                    "29b096a147560353175fd1d88e8630d0b24b0043a339967b154fe7ebc537c0d3");

    // Вектор Python: d = d_A, отдельный фиксированный скаляр k.
    U256 fixed_k;
    u256::from_hex(fixed_k, "13579bdf2468ace00123456789abcdeffedcba98765432100011223344556677");
    StbSignature fixed_sig{};
    const bool fixed_sign = StbSign::sign_with_k(curve, d1, hash, fixed_k, fixed_sig);
    expect_true("фиксированная подпись сформирована", fixed_sign);
    expect_hex("S0 (эталон Python)", fixed_sig.s0,
               "00000000000000000000000000000000afe881ac62c79fafce7611f40af06361");
    expect_hex("S1 (эталон Python)", fixed_sig.s1,
               "15c4d817ccb4c826e2f7dea6fd00b1b12377153a8594b7cf1797934c599cfd5c");
    expect_true("фиксированная подпись верна",
                fixed_keys && fixed_sign && StbSign::verify(curve, q1, hash, fixed_sig));

    uint8_t serialized[StbSign::kSignatureLen];
    StbSign::serialize(fixed_sig, serialized);
    expect_true("|S| = 48 байт, S = S0 || S1",
                bytes_hex(serialized, sizeof(serialized)) ==
                    "afe881ac62c79fafce7611f40af06361"
                    "15c4d817ccb4c826e2f7dea6fd00b1b12377153a8594b7cf1797934c599cfd5c");

    StbSignature parsed;
    expect_true("deserialize(serialize(S)) = S",
                StbSign::deserialize(serialized, parsed) &&
                    u256::compare(parsed.s0, fixed_sig.s0) == 0 &&
                    u256::compare(parsed.s1, fixed_sig.s1) == 0);

    const U256 invalid_scalars[] = {U256{}, fn.modulus()};
    bool invalid_rejected = fixed_keys;
    for (const U256& invalid : invalid_scalars) {
        PointAff invalid_key;
        U256 invalid_shared;
        StbSignature invalid_sig;
        invalid_rejected &= !StbSign::public_key(curve, invalid, invalid_key);
        invalid_rejected &= !StbSign::ecdh_shared(curve, invalid, q2, invalid_shared);
        invalid_rejected &= !StbSign::sign_with_k(curve, invalid, hash, fixed_k, invalid_sig);
        invalid_rejected &= !StbSign::sign_with_k(curve, d1, hash, invalid, invalid_sig);
    }
    expect_true("секретные скаляры 0 и q отвергаются", invalid_rejected);

    StbSignature sig;
    const bool signed_ok = StbSign::sign(curve, alice.d, hash, sig);
    expect_true("случайная подпись сформирована", signed_ok);
    expect_true("случайная подпись верна", signed_ok && StbSign::verify(curve, alice.q, hash, sig));

    StbSignature bad_s1 = sig;
    bad_s1.s1.w[0] ^= 0xFF;
    expect_true("искажённый S1 отвергнут", signed_ok && !StbSign::verify(curve, alice.q, hash, bad_s1));

    StbSignature bad_s0 = sig;
    bad_s0.s0.w[0] ^= 1;
    expect_true("искажённый S0 отвергнут", signed_ok && !StbSign::verify(curve, alice.q, hash, bad_s0));

    StbSignature out_of_range = sig;
    out_of_range.s1 = fn.modulus();
    expect_true("S1 >= q отвергнут", !StbSign::verify(curve, alice.q, hash, out_of_range));

    uint8_t bad_hash[StbSign::kHashLen];
    std::memcpy(bad_hash, hash, sizeof(hash));
    bad_hash[0] ^= 1;
    expect_true("искажённый хэш отвергнут", signed_ok && !StbSign::verify(curve, alice.q, bad_hash, sig));

    EcKeyPair mallory;
    const bool mallory_ok = StbSign::generate_key(curve, mallory);
    expect_true("подпись чужим ключом отвергнута",
                signed_ok && mallory_ok && !StbSign::verify(curve, mallory.q, hash, sig));

    std::printf("Подпись:\n  S0 = %s\n  S1 = %s\n", u256::to_hex(sig.s0).c_str(),
                u256::to_hex(sig.s1).c_str());

    std::printf("\n== Оценка производительности ==\n");
    constexpr int kIterations = 32;
    const auto t0 = std::chrono::steady_clock::now();
    U256 sink;
    u256::zero(sink);
    for (int i = 0; i < kIterations; ++i) {
        const PointJac p = ct::fixed_window_mul(curve, curve.generator(), alice.d);
        const PointAff a = ec_to_affine(curve, p);
        sink = u256::select(sink, a.x, 1);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double us =
        std::chrono::duration<double, std::micro>(t1 - t0).count() / kIterations;
    std::printf("fixed-window 256-бит: %.1f мкс/операция (sink=%016llx)\n", us,
                static_cast<unsigned long long>(sink.w[0]));

    // Время умножения не должно зависеть от числа единичных битов скаляра.
    U256 low_scalar;
    U256 high_scalar;
    u256::set_word(low_scalar, 1);
    u256::from_hex(high_scalar, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    const auto bench = [&](const U256& scalar) {
        const auto start = std::chrono::steady_clock::now();
        PointJac acc = ec_infinity(curve);
        for (int i = 0; i < 24; ++i) {
            acc = ct::fixed_window_mul(curve, curve.generator(), scalar);
        }
        const auto finish = std::chrono::steady_clock::now();
        const PointAff a = ec_to_affine(curve, acc);
        sink = u256::select(sink, a.x, 1);
        return std::chrono::duration<double, std::micro>(finish - start).count() / 24.0;
    };
    const double t_low = bench(low_scalar);
    const double t_high = bench(high_scalar);
    std::printf("скаляр с 1 единичным битом: %.1f мкс; с 256 единицами: %.1f мкс; "
                "отношение %.3f (sink=%016llx)\n",
                t_low, t_high, t_high / t_low,
                static_cast<unsigned long long>(sink.w[0]));

    std::printf("\n%s, провалов: %d\n", g_failed == 0 ? "Все проверки пройдены" : "Есть ошибки",
                g_failed);
    return g_failed == 0 ? 0 : 1;
}

}  // namespace

int main() { return run_demo(); }

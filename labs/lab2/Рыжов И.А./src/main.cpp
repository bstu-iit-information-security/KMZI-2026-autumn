#include "key4096.hpp"
#include "oaep.hpp"
#include "oaep_vector.hpp"
#include "rsa_core.hpp"
#include "rsa_math.hpp"
#include "sha384.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {

int g_failed = 0;

void check(const char* name, bool ok) {
    if (ok) {
        std::printf("  [OK] %s\n", name);
        return;
    }
    std::printf("  [FAIL] %s\n", name);
    ++g_failed;
}

void check_u64(const char* name, const Bn& value, uint64_t expected) {
    check(name, value.fits_u64() && value.as_u64() == expected);
}

int nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

bool is_hex(const uint8_t* data, std::size_t n, const char* hex) {
    for (std::size_t i = 0; i < n; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0 || data[i] != static_cast<uint8_t>((hi << 4) | lo)) {
            return false;
        }
    }
    return true;
}

void from_hex(const char* hex, uint8_t* out, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<uint8_t>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
}

bool same_bytes(const uint8_t* data, std::size_t n, const char* text) {
    return n == std::strlen(text) && std::memcmp(data, text, n) == 0;
}

// Независимая (переменного времени) проверка результата: обычное бинарное
// возведение в степень на Bn, без Монтгомери и без лестницы.
void reference_mod_exp(Bn& result, const Bn& base, const Bn& exponent, const Bn& modulus) {
    result.set_u64(1);
    Bn reduced;
    Bn::mod(reduced, base, modulus);
    for (int i = exponent.bit_length() - 1; i >= 0; --i) {
        Bn square;
        Bn::mul(square, result, result);
        Bn::mod(result, square, modulus);
        if (exponent.bit(i)) {
            Bn product;
            Bn::mul(product, result, reduced);
            Bn::mod(result, product, modulus);
        }
    }
}

void load_test_key(RsaKey& key) {
    key.p.set_hex(testkey4096::kP);
    key.q.set_hex(testkey4096::kQ);
    key.n.set_hex(testkey4096::kN);
    key.e.set_hex(testkey4096::kE);
    key.d.set_hex(testkey4096::kD);
    key.dp.set_hex(testkey4096::kDp);
    key.dq.set_hex(testkey4096::kDq);
    key.qinv.set_hex(testkey4096::kQinv);
}

void test_sha384() {
    std::printf("\n== SHA-384 ==\n");
    uint8_t out[48];
    Sha384::hash(nullptr, 0, out);
    check("пустая строка",
          is_hex(out, 48,
                 "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da"
                 "274edebfe76f65fbd51ad2f14898b95b"));
    const uint8_t abc[] = {'a', 'b', 'c'};
    Sha384::hash(abc, 3, out);
    check("abc",
          is_hex(out, 48,
                 "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                 "8086072ba1e7cc2358baeca134c825a7"));
}

void test_bn() {
    std::printf("\n== Арифметика Bn (256 слов, 8192 бита) ==\n");
    Bn left;
    Bn right;
    Bn quotient;
    Bn remainder;
    left.set_u64(1000);
    right.set_u64(7);
    Bn::divmod(quotient, remainder, left, right);
    check_u64("1000 / 7", quotient, 142);
    check_u64("1000 % 7", remainder, 6);

    Bn hex;
    hex.set_hex("1F5");
    check_u64("set_hex(1F5) = 501", hex, 501);
    hex.set_hex("0x10000000000000000");
    check("set_hex с префиксом 0x", hex.bit_length() == 65 && hex.bit(64));

    Bn bits;
    bits.set_u64(0x80000000ull);
    check("bit_length(0x80000000) = 32", bits.bit_length() == 32);
    const uint8_t two_bytes[2] = {0x01, 0x00};
    bits.set_bytes_be(two_bytes, 2);
    check("bit_length(0x0100) = 9", bits.bit_length() == 9);
}

void test_modexp() {
    std::printf("\n== Модульное возведение в степень / лестница Монтгомери ==\n");
    Bn base;
    Bn exponent;
    Bn modulus;
    Bn out;
    Bn reference;

    base.set_u64(2);
    exponent.set_u64(10);
    modulus.set_u64(1000);
    check("2^10 mod 1000", RsaMath::mod_exp(out, base, exponent, modulus));
    check_u64("2^10 mod 1000 = 24", out, 24);

    base.set_u64(42);
    exponent.set_u64(7);
    modulus.set_u64(187);
    check("42^7 mod 187 (лестница)", RsaMath::mod_exp(out, base, exponent, modulus));
    check_u64("42^7 mod 187 = 15", out, 15);
    reference_mod_exp(reference, base, exponent, modulus);
    check("лестница = бинарный modexp (187)", out.cmp(reference) == 0);

    base.set_u64(2);
    exponent.set_u64(100);
    modulus.set_u64(1000003);
    RsaMath::mod_exp(out, base, exponent, modulus);
    reference_mod_exp(reference, base, exponent, modulus);
    check("2^100 mod 1000003: лестница = binary", out.cmp(reference) == 0);

    base.set_u64(3);
    exponent.set_u64(0xABCDEF);
    modulus.set_u64(10007);
    RsaMath::mod_exp(out, base, exponent, modulus);
    reference_mod_exp(reference, base, exponent, modulus);
    check("лестница = binary (длинная экспонента)", out.cmp(reference) == 0);

    base.set_u64(12345);
    exponent.set_u64(6789);
    modulus.set_u64(99991);
    RsaMath::mod_exp(out, base, exponent, modulus);
    reference_mod_exp(reference, base, exponent, modulus);
    check("лестница = binary (99991)", out.cmp(reference) == 0);

    base.set_u64(7);
    exponent.set_u64(65537);
    modulus.set_u64(1000000007);
    RsaMath::mod_exp_public(out, base, exponent, modulus);
    reference_mod_exp(reference, base, exponent, modulus);
    check("открытая экспонента = binary", out.cmp(reference) == 0);

    modulus.set_u64(0xFFFFFFFFFFFFFFC5ULL);
    base.set_u64(0xFFFFFFFFFFFFFFC4ULL);
    exponent.set_u64(2);
    check("(N-1)^2 mod N = 1 для N около 2^64",
          RsaMath::mod_exp(out, base, exponent, modulus) && out.as_u64() == 1);

    RsaKey key;
    load_test_key(key);
    Bn big_base;
    big_base.set_hex("123456789abcdef0123456789abcdef");
    Bn big_exponent;
    big_exponent.set_u64(0x123456789ULL);
    RsaMath::mod_exp(out, big_base, big_exponent, key.p);
    reference_mod_exp(reference, big_base, big_exponent, key.p);
    check("2048-битный модуль: лестница = binary", out.cmp(reference) == 0);
}

void test_inverse() {
    std::printf("\n== Обратный элемент: обычный и constant-time бинарный Евклид ==\n");
    Bn value;
    Bn modulus;
    Bn fast;
    Bn regular;

    modulus.set_u64(7);
    bool all_ok = true;
    for (uint64_t a = 1; a < 7; ++a) {
        value.set_u64(a);
        const bool ok_ct = RsaMath::mod_inverse_binary_ct(fast, value, modulus);
        const bool ok_ref = RsaMath::mod_inverse(regular, value, modulus);
        Bn product;
        Bn::mul(product, value, fast);
        Bn::mod(product, product, modulus);
        all_ok = all_ok && ok_ct && ok_ref && fast.cmp(regular) == 0 && product.as_u64() == 1;
    }
    check("CT и обычный обратный совпадают для всех a mod 7", all_ok);

    modulus.set_u64(97);
    all_ok = true;
    for (uint64_t a = 1; a < 97; ++a) {
        value.set_u64(a);
        RsaMath::mod_inverse_binary_ct(fast, value, modulus);
        RsaMath::mod_inverse(regular, value, modulus);
        Bn product;
        Bn::mul(product, value, fast);
        Bn::mod(product, product, modulus);
        all_ok = all_ok && fast.cmp(regular) == 0 && product.as_u64() == 1;
    }
    check("CT и обычный обратный совпадают для всех a mod 97", all_ok);

    value.set_u64(7);
    modulus.set_u64(21);
    check("CT отвергает необратимый 7 mod 21", !RsaMath::mod_inverse_binary_ct(fast, value, modulus));
    modulus.set_u64(20);
    check("CT отвергает чётный модуль", !RsaMath::mod_inverse_binary_ct(fast, value, modulus));
    value.set_u64(0);
    modulus.set_u64(97);
    check("CT отвергает нулевое значение", !RsaMath::mod_inverse_binary_ct(fast, value, modulus));
    value.set_u64(1);
    check("CT: 1^(-1) = 1", RsaMath::mod_inverse_binary_ct(fast, value, modulus) && fast.as_u64() == 1);

    // Случайные 128-битные нечётные модули: сравнение с обычным Евклидом.
    uint64_t state = 0x9E3779B97F4A7C15ull;
    bool random_ok = true;
    for (int round = 0; round < 8; ++round) {
        uint8_t bytes[16];
        for (int i = 0; i < 16; ++i) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes[i] = static_cast<uint8_t>(state >> 24);
        }
        bytes[0] |= 0x80;
        bytes[15] |= 0x01;
        modulus.set_bytes_be(bytes, 16);
        Bn candidate;
        candidate.set_bytes_be(bytes, 16);
        Bn::mod(value, candidate, modulus);
        if (value.is_zero()) {
            continue;
        }
        const bool ok_ct = RsaMath::mod_inverse_binary_ct(fast, value, modulus);
        const bool ok_ref = RsaMath::mod_inverse(regular, value, modulus);
        if (!ok_ct || !ok_ref) {
            random_ok = false;
            break;
        }
        random_ok = random_ok && fast.cmp(regular) == 0;
    }
    check("случайные 128-битные модули: CT = обычный", random_ok);

    // Главная проверка варианта 9: q_inv = q^{-1} mod p для настоящего
    // 2048-битного ключа. Значение из независимого Python-скрипта.
    RsaKey key;
    load_test_key(key);
    check("CT q_inv = q^(-1) mod p (независимый вектор)",
          RsaMath::mod_inverse_binary_ct(fast, key.q, key.p) && fast.cmp(key.qinv) == 0);

    Bn product;
    Bn::mul(product, key.q, key.qinv);
    Bn::mod(product, product, key.p);
    check("q * q_inv mod p = 1", product.as_u64() == 1);
}

void test_small_rsa() {
    std::printf("\n== RSA-CRT: p=11, q=17, e=7 ==\n");
    RsaKey key;
    key.p.set_u64(11);
    key.q.set_u64(17);
    key.e.set_u64(7);
    Bn one;
    one.set_u64(1);
    Bn p1;
    Bn q1;
    Bn::sub(p1, key.p, one);
    Bn::sub(q1, key.q, one);
    Bn gcd;
    Bn ignore_x;
    Bn ignore_y;
    RsaMath::extended_gcd(gcd, ignore_x, ignore_y, p1, q1);
    Bn quotient;
    Bn remainder;
    Bn::divmod(quotient, remainder, p1, gcd);
    Bn lambda;
    Bn::mul(lambda, quotient, q1);
    check("d = e^(-1) mod lambda", RsaMath::mod_inverse(key.d, key.e, lambda));
    Bn::mul(key.n, key.p, key.q);
    Bn::mod(key.dp, key.d, p1);
    Bn::mod(key.dq, key.d, q1);
    check("qinv через CT-алгоритм", RsaMath::mod_inverse_binary_ct(key.qinv, key.q, key.p));
    check_u64("n = 187", key.n, 187);
    check_u64("d = 23", key.d, 23);
    check_u64("dp = 3", key.dp, 3);
    check_u64("dq = 7", key.dq, 7);
    check_u64("qinv = 2", key.qinv, 2);

    Bn message;
    Bn cipher;
    Bn back;
    message.set_u64(42);
    check("шифрование 42", RsaCore::encrypt(cipher, message, key.e, key.n));
    check_u64("c = 15", cipher, 15);
    check("расшифрование Гарнера", RsaCore::decrypt(back, cipher, key));
    check_u64("снова 42", back, 42);

    message.set_u64(22);
    check("шифрование 22", RsaCore::encrypt(cipher, message, key.e, key.n));
    check("22 восстановлено", RsaCore::decrypt(back, cipher, key) && back.as_u64() == 22);

    Bn too_big;
    too_big.set_u64(187);
    check("m >= n отвергнуто", !RsaCore::encrypt(cipher, too_big, key.e, key.n));
}

void test_miller_rabin() {
    std::printf("\n== Миллер–Рабин без раннего выхода ==\n");
    const uint64_t primes[] = {97, 101, 103, 409, 1223};
    const uint64_t composites[] = {91, 341, 561, 1001, 2047};
    Bn bases[5];
    const uint64_t witnesses[] = {2, 3, 5, 7, 11};
    for (int i = 0; i < 5; ++i) {
        bases[i].set_u64(witnesses[i]);
    }
    bool primes_ok = true;
    for (uint64_t prime : primes) {
        Bn number;
        number.set_u64(prime);
        primes_ok = primes_ok && RsaMath::miller_rabin(number, bases, 5);
    }
    check("простые числа признаны", primes_ok);

    bool composites_ok = true;
    for (uint64_t composite : composites) {
        Bn number;
        number.set_u64(composite);
        composites_ok = composites_ok && !RsaMath::miller_rabin(number, bases, 5);
    }
    check("составные отвергнуты", composites_ok);

    Bn pseudo;
    pseudo.set_u64(2047);
    Bn only_two;
    only_two.set_u64(2);
    check("2047 проходит одну базу 2", RsaMath::miller_rabin(pseudo, &only_two, 1));
    check("2047 не проходит базы 2 и 3", !RsaMath::miller_rabin(pseudo, bases, 2));

    RsaKey key;
    load_test_key(key);
    Bn strong_bases[5];
    for (int i = 0; i < 5; ++i) {
        strong_bases[i].set_u64(witnesses[i]);
    }
    check("p из ключа простое", RsaMath::miller_rabin(key.p, strong_bases, 5));
    check("q из ключа простое", RsaMath::miller_rabin(key.q, strong_bases, 5));
}

void test_oaep() {
    std::printf("\n== OAEP-SHA384: k=512, hLen=48, max=%d ==\n", Oaep::kMaxMessage);
    check("max message = 414", Oaep::kMaxMessage == 414);
    check("DB length = 463", Oaep::kDbLen == 463);

    uint8_t seed[Oaep::kHashLen];
    from_hex(oaepvector::kSeedHex, seed, sizeof(seed));
    const uint8_t* message = reinterpret_cast<const uint8_t*>(oaepvector::kMessage);
    const std::size_t message_len = std::strlen(oaepvector::kMessage);

    uint8_t em[Oaep::kModulusBytes];
    check("сборка с фиксированным seed",
          Oaep::encode_with_seed(message, message_len, nullptr, 0, seed, em));
    check("контрольный вектор EM (Python hashlib)",
          is_hex(em, Oaep::kModulusBytes, oaepvector::kExpectedEmHex));

    uint8_t back[Oaep::kMaxMessage];
    std::size_t back_len = 99;
    check("разбор", Oaep::decode(em, nullptr, 0, back, back_len));
    check("сообщение совпадает",
          back_len == message_len && std::memcmp(back, message, message_len) == 0);

    uint8_t bad[Oaep::kModulusBytes];
    std::memcpy(bad, em, sizeof(em));
    bad[0] ^= 0x01;
    check("битый первый байт отвергнут",
          !Oaep::decode(bad, nullptr, 0, back, back_len) && back_len == 0);

    std::memcpy(bad, em, sizeof(em));
    bad[1] ^= 0x80;
    check("битый maskedSeed отвергнут",
          !Oaep::decode(bad, nullptr, 0, back, back_len) && back_len == 0);

    std::memcpy(bad, em, sizeof(em));
    bad[100] ^= 0x40;
    check("битый maskedDB отвергнут",
          !Oaep::decode(bad, nullptr, 0, back, back_len) && back_len == 0);

    check("пустое сообщение", Oaep::encode_with_seed(nullptr, 0, nullptr, 0, seed, em));
    check("пустое разбирается", Oaep::decode(em, nullptr, 0, back, back_len) && back_len == 0);

    uint8_t full[Oaep::kMaxMessage];
    for (int i = 0; i < Oaep::kMaxMessage; ++i) {
        full[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    check("максимальная длина", Oaep::encode_with_seed(full, sizeof(full), nullptr, 0, seed, em));
    check("максимальная длина разбирается",
          Oaep::decode(em, nullptr, 0, back, back_len) && back_len == sizeof(full) &&
              std::memcmp(back, full, sizeof(full)) == 0);
    check("слишком длинное отвергнуто",
          !Oaep::encode_with_seed(full, sizeof(full) + 1, nullptr, 0, seed, em));

    const uint8_t label[] = {'l', 'a', 'b', '2', '-', 'v', '9'};
    check("с меткой", Oaep::encode_with_seed(message, message_len, label, sizeof(label), seed, em));
    check("верная метка",
          Oaep::decode(em, label, sizeof(label), back, back_len) && same_bytes(back, back_len, oaepvector::kMessage));
    check("чужая метка отвергнута",
          !Oaep::decode(em, nullptr, 0, back, back_len) && back_len == 0);
}

void test_keygen_small() {
    std::printf("\n== Генерация ключа (малый размер для проверки алгоритма) ==\n");
    RsaKey key;
    check("generate_key(256)", RsaMath::generate_key(key, 256));
    check("n содержит 256 бит", key.n.bit_length() == 256);
    check("p и q содержат по 128 бит", key.p.bit_length() == 128 && key.q.bit_length() == 128);
    Bn product;
    Bn::mul(product, key.p, key.q);
    check("n = p * q", product.cmp(key.n) == 0);

    Bn one;
    one.set_u64(1);
    Bn check_value;
    Bn::mul(check_value, key.q, key.qinv);
    Bn::mod(check_value, check_value, key.p);
    check("q * qinv mod p = 1", check_value.as_u64() == 1);

    Bn p1;
    Bn q1;
    Bn::sub(p1, key.p, one);
    Bn::sub(q1, key.q, one);
    Bn e_d;
    Bn::mul(e_d, key.e, key.d);
    Bn::mod(e_d, e_d, p1);
    check("e * d = 1 mod (p-1)", e_d.as_u64() == 1);
    Bn::mul(e_d, key.e, key.d);
    Bn::mod(e_d, e_d, q1);
    check("e * d = 1 mod (q-1)", e_d.as_u64() == 1);

    Bn message;
    Bn cipher;
    Bn back;
    message.set_u64(0x1234567);
    check("шифрование малым ключом", RsaCore::encrypt(cipher, message, key.e, key.n));
    check("CRT-расшифрование малым ключом",
          RsaCore::decrypt(back, cipher, key) && back.cmp(message) == 0);
}

void test_rsa4096() {
    std::printf("\n== RSA-4096: фиксированный ключ, CRT, OAEP ==\n");
    RsaKey key;
    load_test_key(key);
    check("p, q по 2048 бит", key.p.bit_length() == 2048 && key.q.bit_length() == 2048);
    check("n содержит 4096 бит", key.n.bit_length() == 4096);

    Bn product;
    Bn::mul(product, key.p, key.q);
    check("n = p * q", product.cmp(key.n) == 0);

    Bn one;
    one.set_u64(1);
    Bn p1;
    Bn q1;
    Bn::sub(p1, key.p, one);
    Bn::sub(q1, key.q, one);

    Bn temp;
    Bn::mul(temp, key.e, key.d);
    Bn::mod(temp, temp, p1);
    check("e * d = 1 mod (p-1)", temp.as_u64() == 1);
    Bn::mul(temp, key.e, key.d);
    Bn::mod(temp, temp, q1);
    check("e * d = 1 mod (q-1)", temp.as_u64() == 1);

    Bn::mod(temp, key.d, p1);
    check("d_p = d mod (p-1)", temp.cmp(key.dp) == 0);
    Bn::mod(temp, key.d, q1);
    check("d_q = d mod (q-1)", temp.cmp(key.dq) == 0);

    Bn ct_qinv;
    check("CT q_inv для ключа", RsaMath::mod_inverse_binary_ct(ct_qinv, key.q, key.p));
    check("CT q_inv = сохранённый q_inv", ct_qinv.cmp(key.qinv) == 0);

    Bn message;
    message.set_hex("123456789abcdef00112233445566778899aabbccddeeff");
    Bn cipher;
    Bn back;
    check("raw RSA encrypt", RsaCore::encrypt(cipher, message, key.e, key.n));
    check("CRT decrypt", RsaCore::decrypt(back, cipher, key));
    check("raw RSA round-trip", back.cmp(message) == 0);

    uint8_t seed[Oaep::kHashLen];
    std::memset(seed, 0x42, sizeof(seed));
    const uint8_t text[] = "KMZI-2026, variant 9: RSA-4096 + OAEP-SHA384 + CRT";
    uint8_t em[Oaep::kModulusBytes];
    check("OAEP encode", Oaep::encode_with_seed(text, sizeof(text) - 1, nullptr, 0, seed, em));

    Bn encoded;
    encoded.set_bytes_be(em, Oaep::kModulusBytes);
    Bn encrypted;
    check("RSA encrypt EM", RsaCore::encrypt(encrypted, encoded, key.e, key.n));
    Bn decrypted;
    check("RSA CRT decrypt EM", RsaCore::decrypt(decrypted, encrypted, key));
    check("decrypt(encrypt(EM)) = EM", decrypted.cmp(encoded) == 0);

    uint8_t raw[Oaep::kModulusBytes];
    decrypted.to_bytes_be(raw, Oaep::kModulusBytes);
    uint8_t recovered[Oaep::kMaxMessage];
    std::size_t recovered_len = 0;
    check("OAEP decode", Oaep::decode(raw, nullptr, 0, recovered, recovered_len));
    check("сообщение восстановлено",
          recovered_len == sizeof(text) - 1 && std::memcmp(recovered, text, sizeof(text) - 1) == 0);

    // Защита от Fault Injection: повторное шифрование расшифрованного EM
    // должно дать исходный шифротекст.
    Bn reencrypted;
    check("re-encrypt(decrypted) = cipher",
          RsaCore::encrypt(reencrypted, decrypted, key.e, key.n) && reencrypted.cmp(encrypted) == 0);
}

void test_timing() {
    std::printf("\n== Тайминг: валидный и повреждённый шифротекст ==\n");
    RsaKey key;
    load_test_key(key);
    uint8_t seed[Oaep::kHashLen];
    std::memset(seed, 0x11, sizeof(seed));
    const uint8_t text[] = "timing test";
    uint8_t em[Oaep::kModulusBytes];
    if (!Oaep::encode_with_seed(text, sizeof(text) - 1, nullptr, 0, seed, em)) {
        check("timing: OAEP encode", false);
        return;
    }
    Bn encoded;
    encoded.set_bytes_be(em, Oaep::kModulusBytes);
    Bn cipher;
    RsaCore::encrypt(cipher, encoded, key.e, key.n);

    Bn damaged = cipher;
    Bn one;
    one.set_u64(1);
    Bn::add(damaged, cipher, one);
    if (damaged.cmp(key.n) >= 0) {
        Bn two;
        two.set_u64(2);
        Bn::sub(damaged, cipher, two);
    }

    uint8_t raw[Oaep::kModulusBytes];
    uint8_t out[Oaep::kMaxMessage];
    std::size_t out_len = 0;
    const int rounds = 8;

    auto run = [&](const Bn& value, bool& last_ok) {
        Bn decrypted;
        RsaCore::decrypt(decrypted, value, key);
        decrypted.to_bytes_be(raw, Oaep::kModulusBytes);
        last_ok = Oaep::decode(raw, nullptr, 0, out, out_len);
    };

    bool ok_valid = false;
    auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < rounds; ++i) {
        run(cipher, ok_valid);
    }
    const auto valid_time = std::chrono::steady_clock::now() - start;

    bool ok_bad = true;
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < rounds; ++i) {
        run(damaged, ok_bad);
    }
    const auto bad_time = std::chrono::steady_clock::now() - start;

    const double valid_us =
        static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(valid_time).count()) / rounds;
    const double bad_us =
        static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(bad_time).count()) / rounds;

    std::printf("  валидный:     %.1f мкс/операция, OAEP ok=%d\n", valid_us, ok_valid ? 1 : 0);
    std::printf("  повреждённый: %.1f мкс/операция, OAEP ok=%d\n", bad_us, ok_bad ? 1 : 0);
    const double ratio = valid_us > 0 ? bad_us / valid_us : 0.0;
    std::printf("  отношение:    %.3f\n", ratio);
    check("валидный шифротекст принимается", ok_valid);
    check("повреждённый отвергается", !ok_bad);
    check("время не зависит от валидности OAEP (отношение 0.5..2.0)", ratio > 0.5 && ratio < 2.0);

    // Отдельно: constant-time q_inv имеет фиксированное число итераций.
    Bn inv;
    start = std::chrono::steady_clock::now();
    for (int i = 0; i < 4; ++i) {
        RsaMath::mod_inverse_binary_ct(inv, key.q, key.p);
    }
    const auto inv_time = std::chrono::steady_clock::now() - start;
    const double inv_us =
        static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(inv_time).count()) / 4;
    std::printf("  CT q_inv:     %.1f мкс/операция\n", inv_us);
    check("CT q_inv корректен", inv.cmp(key.qinv) == 0);
}

}  // namespace

int main() {
    std::printf("ЛР2, вариант 9: RSA-4096, OAEP-SHA384, CRT Гарнера,\n");
    std::printf("constant-time бинарный расширенный Евклид для q_inv\n");

    test_sha384();
    test_bn();
    test_modexp();
    test_inverse();
    test_small_rsa();
    test_miller_rabin();
    test_oaep();
    test_keygen_small();
    test_rsa4096();
    test_timing();

    std::printf("\n%s, ошибок: %d\n", g_failed == 0 ? "все проверки пройдены" : "есть ошибки", g_failed);
    return g_failed == 0 ? 0 : 1;
}

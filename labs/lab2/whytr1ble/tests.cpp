#include "rsa.hpp"
#include "sha384.hpp"

#include <algorithm>
#include <cstdio>

namespace lab {
namespace {
using Byte = std::uint8_t;
using Db = std::array<Byte, 207>;

void check(bool ok, const char* name) {
    if (!ok) throw std::runtime_error(name);
}

template<std::size_t N>
bool matches(const std::array<Byte, N>& bytes, const char (&hex)[2 * N + 1]) {
    constexpr char digits[] = "0123456789abcdef";
    for (std::size_t i = 0; i < N; ++i) {
        if (digits[bytes[i] >> 4] != hex[2 * i] ||
            digits[bytes[i] & 15] != hex[2 * i + 1]) return false;
    }
    return true;
}

bool rejected(const Decoded& d) {
    return !d.ok && !d.size && d.bytes == Decoded{}.bytes;
}

bool recovered(const Decoded& d, const Byte* message, std::size_t size) {
    return d.ok && d.size == size &&
           std::equal(d.bytes.begin(), d.bytes.begin() + size, message) &&
           std::all_of(d.bytes.begin() + size, d.bytes.end(), [](Byte x){ return !x; });
}

void arithmetic_tests() {
    using U = UInt<1>;
    const auto eg = extended_gcd(U{12}, U{18});
    check(eg.gcd == U{6} && (12 * eg.coefficient[0]) % 18 == 6, "Евклид");
    bool caught = false;
    try { (void)inverse(U{12}, U{18}); }
    catch (const std::domain_error&) { caught = true; }
    check(caught, "Обратный элемент при НОД > 1");
    check(inverse(U{17}, U{3120}) == U{2753}, "d для малого RSA");
    check(inverse(U{53}, U{61}) == U{38}, "q_inv для малого RSA");
    const Montgomery<1> n(U{3233}), p(U{61}), q(U{53});
    check(n.ladder(U{65}, U{17}) == U{2790}, "Шифрование 65");
    check(n.ladder(U{2790}, U{2753}) == U{65}, "Возврат 65");
    const auto m1 = p.ladder(U{2790 % 61}, U{53});
    const auto m2 = q.ladder(U{2790 % 53}, U{49});
    check(m1 == U{4} && m2 == U{12} &&
          p.times(U{38}, U{m1[0] + 61 - m2[0]}) == U{1}, "Гарнер");
    check(n.ladder(U{3}, U{0}) == U{1}, "Нулевая степень");
    check(!probable_prime(Half{0}) && !probable_prime(Half{1}) &&
          probable_prime(Half{2}) && probable_prime(Half{3}) &&
          !probable_prime(Half{561}) && probable_prime(Half{65537}) &&
          !probable_prime(Half{1009 * 1031}) &&
          !probable_prime(Half{1031 * 1033}), "Тест простоты");
    std::puts("[OK] Евклид, Миллер — Рабин, малый RSA 65 -> 2790 -> 65, Гарнер");
}

void vector_tests() {
    constexpr Byte abc[] = {'a', 'b', 'c'};
    std::array<Byte, 112> zeros{};
    check(matches(sha384(nullptr, 0),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434"
        "c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"), "SHA-384 пустая");
    check(matches(sha384(abc, 3),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
        "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"), "SHA-384 abc");
    check(matches(sha384(zeros.data(), zeros.size()),
        "3e0cbf3aee0e3aa70415beae1bd12dd7db821efa446440f1"
        "2132edffce76f635e53526a111491e75ee8e27b9700eec20"), "SHA-384 112 нулей");
    std::array<Byte, 64> mask{};
    check(mgf1(abc, 3, mask.data(), mask.size()) && matches(mask,
        "a18a184a7abbdab7098707e091f3b588f10f5b7cd0f9cfdeff93d7b46c6ae4b9"
        "c5af706cb3d23492ae4a0ef2df8ee439f2ba583fcde04b44c92b29679d3ae576"),
        "MGF1 abc, 64 байта");
    check(mgf1(nullptr, 0, nullptr, 0) && !mgf1(abc, 3, mask.data(), 208),
          "Границы MGF1");
    // Фиксированный seed допустим только в тестовом векторе.
    Seed seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) seed[i] = Byte(i);
    Block em{};
    check(oaep_encode(abc, 3, seed, em) && matches(em,
        "00c398e7121ea939deba620f10d34e78d3d6ac9fb066a731c355947030a425ec"
        "fb13b049224d14b598dc063395f7718f00dceaa6679b53657bfeb1e6b566c2d1"
        "ee329a9d6759479dfb6fb9f7cbbab7b36700b2e60318b419e614ac719423b5f1"
        "42352c482da40aad3b37f333c7afa81a92b7b54551f3009efa4bdb8937492c5a"
        "fca1b141c99159b4f0f819977a4e10eb5161edd4b1734717de4106f9c184a17a"
        "9b5ee61a4399dd755f322f5d707a581cc1403b4114304b97f6f794cacaa4cfcc"
        "f9df0c77bd0d8cfc9894985e611a69e354bff1cbb96f831cd965268fd13094a2"
        "42c8c5ff2e58ae79769f042597f8060c14ba3b80cb10e35ab177aa83eb081d9b"),
        "OAEP abc, seed 00..2f");
    check(recovered(oaep_decode(em), abc, 3), "Декодирование эталона");
    std::puts("[OK] SHA-384 (3 вектора), MGF1, все 256 байт эталона OAEP");
}

// Формируем тестовый EM из заданного DB, чтобы независимо проверить поля.
Block mask_db(const Db& db) {
    Seed seed{};
    Block em{};
    mgf1(seed.data(), seed.size(), em.data() + 49, db.size());
    for (std::size_t i = 0; i < db.size(); ++i) em[49 + i] ^= db[i];
    mgf1(em.data() + 49, db.size(), em.data() + 1, seed.size());
    return em;
}

void padding_tests() {
    std::array<Byte, max_message + 1> message{};
    for (std::size_t i = 0; i < message.size(); ++i) message[i] = Byte(i * 19);
    message[1] = 1;
    Block em{};
    for (std::size_t len = 0; len <= max_message; ++len) {
        check(oaep_encode(message.data(), len, Seed{}, em) &&
              recovered(oaep_decode(em), message.data(), len), "Длина OAEP");
    }
    check(!oaep_encode(message.data(), message.size(), Seed{}, em) &&
          em == Block{}, "Слишком длинное сообщение");
    Db db{};
    const auto hash = sha384(nullptr, 0);
    std::copy(hash.begin(), hash.end(), db.begin());
    check(rejected(oaep_decode(mask_db(db))), "Нет разделителя");
    db.back() = 1;
    auto wrong = mask_db(db);
    wrong[0] = 1;
    check(rejected(oaep_decode(wrong)), "Ненулевой префикс");
    db[0] ^= 1;
    db[47] ^= 1;
    check(rejected(oaep_decode(mask_db(db))), "Парная ошибка lHash");
    std::copy(hash.begin(), hash.end(), db.begin());
    for (std::size_t j = 48; j + 1 < db.size(); ++j) {
        db[j] = 2;
        check(rejected(oaep_decode(mask_db(db))), "Неверный PS");
        db[j] = 0;
    }
    std::puts("[OK] OAEP 0..158, отказ 159, префикс, lHash, 158 позиций PS, разделитель");
}

void rsa_tests() {
    const Key key = generate_key();
    const Rsa rsa(key);
    Half a{}, b{};
    check(bit_length(key.n) == 2048 && bit_length(key.p) == 1024 &&
          bit_length(key.q) == 1024 && sub(key.q, key.p, a) &&
          key.n == product(key.p, key.q), "Размеры ключа");
    sub(key.p, Half{1}, a);
    sub(key.q, Half{1}, b);
    check(remainder(product(key.d, Full{public_e}), product(a, b)) == Full{1} &&
          key.dp == remainder(key.d, a) && key.dq == remainder(key.d, b) &&
          remainder(product(key.q, key.q_inv), key.p) == Half{1}, "Параметры ключа");

    Full last{}, multiple{};
    sub(key.n, Full{1}, last);
    std::copy(key.p.begin(), key.p.end(), multiple.begin());
    for (const auto& m : {Full{}, Full{1}, Full{42}, multiple, last}) {
        const auto c = rsa.raw_encrypt(m);
        check(rsa.raw_crt(c) == m && rsa.direct_for_test(c) == m, "CRT и прямая степень");
    }
    std::puts("[OK] Ключ 2048 бит, инварианты d и CRT, прямое сравнение для 0, 1, 42, p, N-1");

    std::array<Byte, max_message + 1> message{};
    for (std::size_t i = 0; i < message.size(); ++i) message[i] = Byte(i);
    Block c{}, other{};
    for (std::size_t len = 0; len <= max_message; ++len)
        check(rsa.encrypt(message.data(), len, c) &&
              recovered(rsa.decrypt(c), message.data(), len), "Полный цикл RSA-OAEP");
    check(rsa.encrypt(message.data(), max_message, other) && other != c &&
          recovered(rsa.decrypt(other), message.data(), max_message), "Новый seed");
    check(!rsa.encrypt(message.data(), message.size(), other) && other == Block{},
          "Отказ RSA-OAEP 159");
    c.back() ^= 1;
    Block all{};
    all.fill(255);
    check(rejected(rsa.decrypt(c)) && rejected(rsa.decrypt(Block{})) &&
          rejected(rsa.decrypt(to_bytes(key.n))) && rejected(rsa.decrypt(all)),
          "Отказ расшифрования");
    std::puts("[OK] RSA-OAEP 159 длин (0..158), отказ 159 байт, новый seed");
    std::puts("[OK] Искажённый шифротекст, 0, N и 2^2048-1 дают единый отказ и нули");
}
} // namespace

void self_test() {
    arithmetic_tests();
    vector_tests();
    padding_tests();
    rsa_tests();
    std::puts("Все проверки пройдены.");
}
} // namespace lab

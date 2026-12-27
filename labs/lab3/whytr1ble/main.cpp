#include "protocols.hpp"
#include <cstdio>
#include <stdexcept>

namespace {
using namespace lab;
using Text = std::string_view;

Digest hash_message(Text msg) {
    std::array<std::uint8_t, 4096> bytes{};
    if ((msg.size() % 2) != 0 || msg.size() > 2 * bytes.size())
        throw std::invalid_argument("Сообщение должно содержать от 0 до 4096 полных байтов Hex");
    for (std::size_t i = 0; i < msg.size() / 2; ++i)
        bytes[i] = std::uint8_t(16 * nibble(msg[2*i]) + nibble(msg[2*i + 1]));
    return streebog256(bytes.data(), msg.size() / 2);
}

bool digest_matches(const Digest& h, Text expected) {
    if (expected.size() != 64) return false;
    for (unsigned i = 0; i < 32; ++i)
        if (h[i] != 16 * nibble(expected[2*i]) + nibble(expected[2*i + 1])) return false;
    return true;
}

void number(const char* label, const UInt& value) {
    std::printf("%s=", label);
    for (auto i = value.rbegin(); i != value.rend(); ++i)
        std::printf("%08x", unsigned(*i));
    std::puts("");
}

void point(const char* who, const Affine& p) {
    if (p.infinity) throw std::runtime_error("Неожиданная точка на бесконечности");
    std::printf("%s.", who);
    number("x", p.x);
    std::printf("%s.", who);
    number("y", p.y);
}

bool same(const Affine& a, const Affine& b) {
    return equal(a.x, b.x) & equal(a.y, b.y) & (1u ^ (a.infinity ^ b.infinity));
}

unsigned checks = 0;
void expect(bool ok, const char* name) {
    if (!ok) throw std::runtime_error(name);
    ++checks;
}

template<class F> void expect_rejection(F operation, const char* name) {
    try { operation(); }
    catch (const std::invalid_argument&) { ++checks; return; }
    throw std::runtime_error(name);
}

void test_curve() {
    expect(nonsingular(), "Дискриминант");
    for (const Modulus* m : {&field, &order}) {
        const UInt one = m->encode(UInt{1}), last = m->sub(UInt{}, one);
        expect(zero(m->add(last, one)), "Сложение по модулю");
        expect(equal(m->mul(last, last), one), "Квадрат минус единицы");
        const UInt x = m->encode(hex("17"));
        expect(equal(m->mul(x, m->inverse(x)), one), "Модульная инверсия");
    }
    const Point g = generator(), o = infinity();
    const Point ng{g.x, field.sub(UInt{}, g.y), g.z};
    expect(valid_public(affine(g)), "Базовая точка");
    expect(zero(multiply(order.n, g).z), "qG");
    expect(zero(multiply(UInt{}, g).z), "0G");
    expect(zero(add(g, ng).z) && zero(twice(o).z), "Противоположные точки");
    expect(same(affine(add(o, g)), affine(g)) && same(affine(add(g, o)), affine(g)), "Нейтральный элемент");
    expect(same(affine(add(g, g)), affine(twice(g))), "Удвоение");
    // Масштаб Якоби λ = 2.
    const Point scaled{field.mul(g.x, field.encode(UInt{4})),
                       field.mul(g.y, field.encode(UInt{8})), field.encode(UInt{2})};
    expect(same(affine(scaled), affine(g)) &&
           same(affine(add(g, scaled)), affine(twice(g))), "Масштабирование");
    const UInt last = order.sub(order.n, UInt{1});
    for (const UInt& d : {UInt{1}, hex("1234567890abcdef"), last}) {
        const Affine expected = affine(multiply(d, g));
        for (int j = 0; j < 3; ++j)
            expect(same(public_key(d), expected), "Ослепление изменило результат");
    }
    expect(equal(normalize(UInt{}), UInt{1}) && equal(normalize(order.n), UInt{1}), "e = 0");
    expect_rejection([] { public_key(UInt{}); }, "d = 0");
    expect_rejection([] { public_key(order.n); }, "d = q");
    expect_rejection([] { hash_message("0"); }, "Неполный байт");
    expect_rejection([] { hash_message("xy"); }, "Недопустимый Hex");
    std::puts("Кривая, арифметика, ослепление и границы ввода   OK");
}

void test_ecdh() {
    // Собственный вектор. Ожидаемые координаты 6G получены аффинно.
    const Affine six{hex("0f9314a9e18f221d1be78295d3c0ad86bb3171fcfad16c61a98d9695c2fd7196"),
                     hex("0b0f2ecbd104f72c9613a3448eb5d851d530a0f87d90a9505772551d6e8db461")};
    const UInt a = hex("2"), b = hex("3");
    expect(same(ecdh(a, public_key(b)), six) && same(ecdh(b, public_key(a)), six), "ECDH 6G");
    expect_rejection([&] { ecdh(a, Affine{}); }, "Точка вне кривой");
    expect_rejection([&] { ecdh(a, affine(infinity())); }, "Бесконечность");
    expect_rejection([&] { ecdh(a, Affine{field.n, UInt{1}}); }, "x >= p");
    std::puts("ECDH  2(3G) = 3(2G) = 6G   OK");
    Secret alice, bob;
    const Affine qa = public_key(alice.value()), qb = public_key(bob.value());
    const Affine ka = ecdh(alice.value(), qb), kb = ecdh(bob.value(), qa);
    point("QA", qa);
    point("QB", qb);
    point("KA", ka);
    point("KB", kb);
    expect(same(ka, kb) && !ka.infinity, "Секреты ECDH различаются");
    std::puts("ECDH  KA = KB   OK");
}

void check_signature(const Affine& pub, const UInt& e, Signature sig) {
    number("r", sig.r);
    number("s", sig.s);
    expect(verify(pub, e, sig), "Подпись отклонена");
    std::puts("verify=ACCEPT");
    sig.s[0] ^= 0x01u; // Меняется только младший байт s.
    number("s_changed", sig.s);
    expect(!verify(pub, e, sig), "Искажённая подпись принята");
    std::puts("verify_changed=REJECT");
}

void test_gost() {
    // Опубликованные контрольные числа RFC 7091, раздел 7.
    const UInt d = hex("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28");
    const UInt e = hex("2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
    const UInt k = hex("77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3");
    const Affine pub{hex("7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B"),
                     hex("26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA")};
    const Signature ref{hex("41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493"),
                        hex("1456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40")};
    expect(same(public_key(d), pub), "RFC 7091 Q");
    expect(same(public_key(k), {ref.r, hex("489C375A9941A3049E33B34361DD204172AD98C3E5916DE27695D22A61FAE46E")}), "RFC 7091 C");
    const Signature result = detail::candidate(d, e, k);
    expect(equal(result.r, ref.r) && equal(result.s, ref.s), "RFC 7091 r, s");
    const UInt v = order.inverse(order.encode(e));
    expect(equal(order.decode(v), hex("271A4EE429F84EBC423E388964555BB29D3BA53C7BF945E5FAC8F381706354C2")), "RFC 7091 v");
    std::puts("ГОСТ Р 34.10-2012  RFC 7091");
    check_signature(pub, e, result);
    expect(!verify(pub, UInt{1}, ref), "Чужой хэш");
    expect(!verify(affine(generator()), e, ref), "Чужой открытый ключ");
    for (const UInt& bad : {UInt{}, order.n}) {
        expect(!verify(pub, e, {bad, ref.s}), "Диапазон r");
        expect(!verify(pub, e, {ref.r, bad}), "Диапазон s");
    }
    expect(!verify(affine(generator()), UInt{1}, {UInt{1}, UInt{1}}), "C' = O");

    // RFC 9215, D.1.1. Только 132 подписанных байта как непрозрачное сообщение.
    // Эталон подписи взят из RFC, хэш рассчитан локально для повторной проверки.
    const Digest h = hash_message(
        "30818102010030123110300E060355040313074578616D706C653066301F0608"
        "2A85030701010101301306072A85030202230006082A85030701010202034300"
        "04400BD86FE5D8DB89668F789B4E1DBA8585C5508B45EC5B59D8906DDB70E249"
        "2B7FDA77FF871A10FBDF2766D293C5D164AFBB3C7B973A41C885D11D70D689B4F126A000");
    expect(digest_matches(h, "1dfc769a9c27df87faf84679ed2fba0a118def1533e314f2adbe834d71e93444"), "Хэш 132 байт");
    const UInt s = hex("6AAAB38E35D4AAA517940301799122D855484F579F4CBB96D63CDFDF3ACC432A");
    expect(verify(pub, representative(h), {ref.r, s}), "RFC 9215 D.1.1");
    std::puts("Стрибог-256 и проверка подписи  RFC 9215 D.1.1   OK");
}

void demonstrate(Text msg, const Digest& h) {
    Secret key;
    const Affine pub = public_key(key.value());
    const UInt e = representative(h);
    std::printf("M=%.*s\nH=", int(msg.size()), msg.data());
    for (auto byte : h) std::printf("%02x", unsigned(byte));
    std::puts("");
    point("Q", pub);
    check_signature(pub, e, sign(key, e));
}

void test_messages() {
    struct Vector { Text message, digest; };
    // Пустой поток и два примера RFC 6986, раздел 10, в порядке байтов потока.
    constexpr Vector vectors[] = {
        {"", "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"},
        {"3031323334353637383930313233343536373839303132333435363738393031"
         "32333435363738393031323334353637383930313233343536373839303132",
         "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"},
        {"d1e520e2e5f2f0e82c20d1f2f0e8e1eee6e820e2edf3f6e82c20e2e5fef2fa20"
         "f120eceef0ff20f1f2f0e5ebe0ece820ede020f5f0e0e1f0fbff20efebfaeafb20c8e3eef0e5e2fb",
         "9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50"}
    };
    for (const auto& test : vectors) {
        const Digest h = hash_message(test.message);
        expect(digest_matches(h, test.digest), "Стрибог-256");
        demonstrate(test.message, h);
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 1) {
            test_curve();
            test_ecdh();
            test_gost();
            test_messages();
            std::printf("OK  проверок пройдено %u\n", checks);
            return 0;
        }
        if (argc == 2) {
            demonstrate(argv[1], hash_message(argv[1]));
            return 0;
        }
        if (argc == 6) {
            const Affine pub{hex(argv[2]), hex(argv[3])};
            const Signature sig{hex(argv[4]), hex(argv[5])};
            const bool ok = verify(pub, representative(hash_message(argv[1])), sig);
            std::puts(ok ? "ACCEPT" : "REJECT");
            return ok ? 0 : 1;
        }
        std::fprintf(stderr, "Формат   ./lab3 [M_hex [Qx Qy r s]]\n");
        return 2;
    } catch (const std::invalid_argument& err) {
        std::fprintf(stderr, "%s\n", err.what());
        return 2;
    } catch (const std::exception& err) {
        std::fprintf(stderr, "Ошибка   %s\n", err.what());
        return 3;
    }
}

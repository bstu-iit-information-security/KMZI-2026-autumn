#include "aes128.hpp"
#include "gcm.hpp"
#include "gf8.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>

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

bool is_hex(const uint8_t* data, std::size_t n, const char* hex) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < n; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0 || data[i] != static_cast<uint8_t>((hi << 4) | lo)) {
            return false;
        }
    }
    return true;
}

bool is_hex16(const uint8_t* data, const char* hex) { return is_hex(data, 16, hex); }

void from_hex(uint8_t* out, const char* hex, std::size_t n) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    for (std::size_t i = 0; i < n; ++i) {
        out[i] = static_cast<uint8_t>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
}

void print_hex(const uint8_t* data, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        std::printf("%02x", static_cast<unsigned>(data[i]));
    }
}

uint8_t schoolbook(uint8_t a, uint8_t b, uint16_t poly) {
    uint8_t result = 0;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1u) != 0) {
            result = static_cast<uint8_t>(result ^ a);
        }
        const bool high = (a & 0x80u) != 0;
        a = static_cast<uint8_t>(a << 1);
        if (high) {
            a = static_cast<uint8_t>(a ^ static_cast<uint8_t>(poly));
        }
        b = static_cast<uint8_t>(b >> 1);
    }
    return result;
}

void test_gf8() {
    std::printf("\n== GF(2^8), p(x)=0x1F5 ==\n");
    const Gf8 field(Gf8::kPoly);

    const uint16_t invalid_polys[] = {0x0F5, 0x301, 0x101};
    for (const uint16_t poly : invalid_polys) {
        bool rejected = false;
        try {
            const Gf8 invalid(poly);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check("некорректный модуль отклонён", rejected);
    }

    const uint8_t sum = Gf8::add(0x57, 0x83);
    check("add(0x57,0x83)=0xD4", sum == 0xD4);

    int mul_fail = 0;
    int inv_fail = 0;
    for (int a = 0; a < 256; ++a) {
        const uint8_t ua = static_cast<uint8_t>(a);
        const uint8_t inv = field.inverse(ua);
        const uint8_t product = field.multiply(ua, inv);
        if (product != (a == 0 ? 0 : 1)) {
            ++inv_fail;
        }
        for (int b = 0; b < 256; ++b) {
            const uint8_t ub = static_cast<uint8_t>(b);
            if (field.multiply(ua, ub) != schoolbook(ua, ub, Gf8::kPoly)) {
                ++mul_fail;
            }
        }
    }
    check("умножение совпадает со schoolbook на 65536 парах", mul_fail == 0);
    check("0^(-1)=0, для остальных a*a^(-1)=1", inv_fail == 0);

    const uint8_t doubled = field.xtime(0x80);
    check("xtime(0x80)=0xF5 (редукция по 0x1F5)", doubled == 0xF5);

    // Проверка аффинного преобразования на стандартном поле 0x11B.
    const Gf8 standard(0x11B);
    const uint8_t s1 = standard.sbox_byte(0x00);
    const uint8_t s2 = standard.sbox_byte(0x01);
    const uint8_t s3 = standard.sbox_byte(0x53);
    check("AES S-box(0x00)=0x63", s1 == 0x63);
    check("AES S-box(0x01)=0x7C", s2 == 0x7C);
    check("AES S-box(0x53)=0xED", s3 == 0xED);

    std::printf("  S-box варианта 0x1F5: ");
    print_hex(field.sbox(), 16);
    std::printf(" ...\n");
}

void test_aes() {
    std::printf("\n== AES-128 ==\n");

    uint8_t key[16];
    uint8_t plain[16];
    uint8_t cipher[16];
    from_hex(key, "000102030405060708090a0b0c0d0e0f", 16);
    from_hex(plain, "00112233445566778899aabbccddeeff", 16);

    // FIPS-197 C.1: проверяем ядро AES на стандартном p(x)=0x11B.
    Aes128 standard_aes(key, 0x11B);
    standard_aes.encrypt_block(plain, cipher);
    check("FIPS-197: AES-128(p=0x11B) вектор",
          is_hex16(cipher, "69c4e0d86a7b0430d8cdb78070b4c55a"));

    // Вариант 9: p(x)=0x1F5, S-box и Rcon строятся калькулятором.
    Aes128 variant_aes(key, Gf8::kPoly);
    variant_aes.encrypt_block(plain, cipher);
    // Вектор получен независимой реализацией того же варианта (Python-эталон).
    check("вариант 9: AES-128/0x1F5 контрольный вектор",
          is_hex16(cipher, "ccf20977acba2f6c8dfa84382733f009"));
    std::printf("  AES-128/0x1F5(K=000102..., P=001122...): ");
    print_hex(cipher, 16);
    std::printf("\n");
}

void test_swar() {
    std::printf("\n== GF(2^128): SWAR vs побитовый эталон ==\n");

    int fail = 0;
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    for (int test = 0; test < 512; ++test) {
        uint8_t x[16];
        uint8_t y[16];
        for (int i = 0; i < 16; ++i) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            x[i] = static_cast<uint8_t>(state);
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            y[i] = static_cast<uint8_t>(state);
        }
        if (test == 0) {
            std::memset(x, 0, 16);
            std::memset(y, 0, 16);
        } else if (test == 1) {
            std::memset(x, 0, 16);
            std::memset(y, 0, 16);
            x[0] = 0x80;
            y[0] = 0x80;
        } else if (test == 2) {  // x^0 * x^7
            std::memset(x, 0, 16);
            std::memset(y, 0, 16);
            x[0] = 0x80;
            y[0] = 0x01;
        } else if (test == 3) {  // x^127 * x^127
            std::memset(x, 0, 16);
            std::memset(y, 0, 16);
            x[15] = 0x01;
            y[15] = 0x01;
        } else if (test == 4) {
            std::memset(x, 0xFF, 16);
            std::memset(y, 0xFF, 16);
        }

        uint8_t swar[16];
        uint8_t ref[16];
        Gcm::gf128_mul_swar(swar, x, y);
        Gcm::gf128_mul_ref(ref, x, y);
        if (test == 3) {
            check("редукция x^127 * x^127", is_hex16(swar, "e6080000000000000000000000000003"));
        }
        if (std::memcmp(swar, ref, 16) != 0) {
            ++fail;
        }
    }
    check("512 случайных и краевых пар совпали", fail == 0);
}

void test_gcm_nist() {
    std::printf("\n== GCM: контрольные векторы NIST (p=0x11B) ==\n");

    const uint8_t zero_key[16] = {};
    const uint8_t zero_iv[12] = {};

    {
        Aes128 aes(zero_key, 0x11B);
        Gcm gcm(aes);
        uint8_t tag[16];
        gcm.encrypt(zero_iv, nullptr, 0, nullptr, 0, nullptr, tag);
        check("пустой текст: tag = 58e2fcce...",
              is_hex16(tag, "58e2fccefa7e3061367f1d57a4e7455a"));
    }

    {
        Aes128 aes(zero_key, 0x11B);
        Gcm gcm(aes);
        uint8_t plain[16] = {};
        uint8_t cipher[16];
        uint8_t tag[16];
        gcm.encrypt(zero_iv, nullptr, 0, plain, 16, cipher, tag);
        check("16 нулевых байт: ciphertext",
              is_hex16(cipher, "0388dace60b6a392f328c2b971b2fe78"));
        check("16 нулевых байт: tag",
              is_hex16(tag, "ab6e47d42cec13bdf53a67b21257bddf"));
    }

    {
        uint8_t key[16];
        uint8_t iv[12];
        uint8_t plain[60];
        uint8_t aad[20];
        uint8_t cipher[60];
        uint8_t tag[16];
        from_hex(key, "feffe9928665731c6d6a8f9467308308", 16);
        from_hex(iv, "cafebabefacedbaddecaf888", 12);
        from_hex(plain,
                 "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                 "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                 60);
        from_hex(aad, "feedfacedeadbeeffeedfacedeadbeefabaddad2", 20);

        Aes128 aes(key, 0x11B);
        Gcm gcm(aes);
        gcm.encrypt(iv, aad, 20, plain, 60, cipher, tag);
        check("AAD + 60 байт: ciphertext",
              is_hex(cipher, 60,
                     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                     "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"));
        check("AAD + 60 байт: tag", is_hex16(tag, "5bc94fbc3221a5db94fae95ae7121a47"));
    }
}

void test_gcm_variant() {
    std::printf("\n== GCM варианта 9: AES-128/0x1F5 ==\n");

    uint8_t key[16];
    uint8_t iv[12];
    uint8_t aad[4];
    uint8_t plain[21];
    uint8_t cipher[21];
    uint8_t tag[16];
    uint8_t back[21];

    from_hex(key, "000102030405060708090a0b0c0d0e0f", 16);
    from_hex(iv, "101112131415161718191a1b", 12);
    from_hex(aad, "aabbccdd", 4);
    for (int i = 0; i < 21; ++i) {
        plain[i] = static_cast<uint8_t>(0x20 + i);
    }

    Aes128 aes(key, Gf8::kPoly);
    Gcm gcm(aes);
    gcm.encrypt(iv, aad, sizeof(aad), plain, sizeof(plain), cipher, tag);

    // Векторы независимой реализации варианта 9.
    check("вариант 9: контрольный ciphertext",
          is_hex(cipher, sizeof(cipher),
                 "be2688ca1f15c5d06364f67cfbeafa9a6dd26424b6"));
    check("вариант 9: контрольный tag", is_hex16(tag, "a8ebe1ca4723c6ffab891f08fabf5fc2"));

    std::printf("  ciphertext: ");
    print_hex(cipher, sizeof(cipher));
    std::printf("\n  tag:        ");
    print_hex(tag, sizeof(tag));
    std::printf("\n");

    check("round-trip: тег принят",
          gcm.decrypt(iv, aad, sizeof(aad), cipher, sizeof(cipher), tag, back));
    check("round-trip: открытый текст восстановлен",
          std::memcmp(back, plain, sizeof(plain)) == 0);

    uint8_t bad_tag[16];
    std::memcpy(bad_tag, tag, 16);
    bad_tag[15] ^= 0x01;
    std::memset(back, 0xA5, sizeof(back));
    check("испорченный тег отвергнут",
          !gcm.decrypt(iv, aad, sizeof(aad), cipher, sizeof(cipher), bad_tag, back));
    bool wiped = true;
    for (int i = 0; i < 21; ++i) {
        wiped = wiped && back[i] == 0;
    }
    check("при неверном теге открытый текст не выдаётся", wiped);

    uint8_t bad_aad[4];
    std::memcpy(bad_aad, aad, 4);
    bad_aad[0] ^= 0x80;
    check("изменённый AAD отвергнут",
          !gcm.decrypt(iv, bad_aad, sizeof(bad_aad), cipher, sizeof(cipher), tag, back));

    check("сравнение тегов: равные", Gcm::tags_equal(tag, tag));
    uint8_t other[16] = {};
    check("сравнение тегов: разные", !Gcm::tags_equal(tag, other));

    // Пустой текст и пустой AAD.
    uint8_t empty_tag[16];
    gcm.encrypt(iv, nullptr, 0, nullptr, 0, nullptr, empty_tag);
    check("пустой текст: round-trip",
          gcm.decrypt(iv, nullptr, 0, nullptr, 0, empty_tag, nullptr));
}

}  // namespace

int main() {
    std::printf("ЛР1, вариант 9: AES-128 + GCM, p(x)=0x1F5, CT SWAR в GF(2^128)\n");
    test_gf8();
    test_aes();
    test_swar();
    test_gcm_nist();
    test_gcm_variant();
    std::printf("\n%s, ошибок: %d\n", g_failed == 0 ? "проверки пройдены" : "есть ошибки", g_failed);
    return g_failed == 0 ? 0 : 1;
}

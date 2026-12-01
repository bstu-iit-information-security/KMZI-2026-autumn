#include "belt.hpp"
#include "galois.hpp"
#include "gcm.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string hex(const std::uint8_t* p, std::size_t n) {
    static const char* digits = "0123456789ABCDEF";
    std::string s;
    s.resize(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = digits[p[i] >> 4];
        s[2 * i + 1] = digits[p[i] & 0xF];
    }
    return s;
}

bool parse_hex(const std::string& s, std::vector<std::uint8_t>& out) {
    if (s.size() % 2 != 0) {
        return false;
    }
    out.clear();
    out.reserve(s.size() / 2);
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = val(s[i]);
        const int lo = val(s[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

void print_usage(const char* argv0) {
    std::cerr
        << "КМЗИ ЛР1 вариант 10 (БелТ + GCM)\n\n"
        << "Использование:\n"
        << "  " << argv0 << " demo\n"
        << "  " << argv0 << " encrypt-block <key32hex> <block16hex>\n"
        << "  " << argv0 << " decrypt-block <key32hex> <block16hex>\n"
        << "  " << argv0 << " gcm-encrypt <key32hex> <ivhex> <aadhex> <pthex>\n"
        << "  " << argv0 << " gcm-decrypt <key32hex> <ivhex> <aadhex> <cthex> <tag16hex>\n";
}

int cmd_demo() {
    using namespace kmzi;

    std::cout << "GF(2^8), p(x)=0x11B:\n";
    GaloisField8 gf(0x11B);
    std::cout << "  0x57 * 0x83 = 0x" << std::hex << std::uppercase
              << static_cast<int>(gf.multiply(0x57, 0x83)) << std::dec
              << "  (ожидается 0xC1 для AES-поля)\n";
    std::cout << "  inv(0x57) = 0x" << std::hex << std::uppercase
              << static_cast<int>(gf.inverse(0x57)) << std::dec << "\n";

    std::array<std::uint8_t, 256> sbox{};
    gf.generate_aes_like_sbox(sbox);
    std::cout << "  AES-like S[0x53] = 0x" << std::hex << std::uppercase
              << static_cast<int>(sbox[0x53]) << std::dec << "  (эталон AES: 0xED)\n";

    std::cout << "\nBelT, тест A.1:\n";
    const std::uint8_t key[32] = {
        0xE9, 0xDE, 0xE7, 0x2C, 0x8F, 0x0C, 0x0F, 0xA6, 0x2D, 0xDB, 0x49, 0xF4, 0x6F, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xED, 0x24, 0x7A, 0x37, 0x39, 0xCB, 0xA3, 0x83, 0x03, 0xA9, 0x8B, 0xF6};
    const std::uint8_t pt[16] = {
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B, 0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4};
    const std::uint8_t ct_exp[16] = {
        0x69, 0xCC, 0xA1, 0xC9, 0x35, 0x57, 0xC9, 0xE3, 0xD6, 0x6B, 0xC3, 0xE0, 0xFA, 0x88, 0xFA, 0x6E};

    Belt belt;
    belt.set_key(key);
    std::cout << "  masks m_in=0x" << std::hex << std::uppercase << static_cast<int>(belt.mask_in())
              << " m_out=0x" << static_cast<int>(belt.mask_out()) << std::dec << "\n";

    std::uint8_t ct[16]{};
    belt.encrypt_block(pt, ct);
    std::cout << "  C = " << hex(ct, 16) << (std::memcmp(ct, ct_exp, 16) == 0 ? "  OK\n" : "  FAIL\n");

    std::uint8_t pt2[16]{};
    belt.decrypt_block(ct, pt2);
    std::cout << "  P'= " << hex(pt2, 16) << (std::memcmp(pt2, pt, 16) == 0 ? "  OK\n" : "  FAIL\n");

    std::cout << "\nBelT-GCM:\n";
    BeltGcm gcm(belt);
    const std::uint8_t iv[12] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B};
    const char* aad_s = "KMZI-AAD";
    const char* msg = "Hello, BelT-GCM variant 10!";
    auto enc = gcm.encrypt(iv, sizeof(iv),
                           reinterpret_cast<const std::uint8_t*>(aad_s), std::strlen(aad_s),
                           reinterpret_cast<const std::uint8_t*>(msg), std::strlen(msg));
    std::cout << "  CT  = " << hex(enc.ciphertext.data(), enc.ciphertext.size()) << "\n";
    std::cout << "  Tag = " << hex(enc.tag.data(), 16) << "\n";

    std::vector<std::uint8_t> dec;
    const bool ok = gcm.decrypt(iv, sizeof(iv),
                                reinterpret_cast<const std::uint8_t*>(aad_s), std::strlen(aad_s),
                                enc.ciphertext.data(), enc.ciphertext.size(), enc.tag, dec);
    std::cout << "  decrypt tag OK: " << (ok ? "yes" : "no") << "\n";
    std::cout << "  PT' = " << std::string(dec.begin(), dec.end()) << "\n";

    Block128 bad = enc.tag;
    bad[0] ^= 0x01;
    std::vector<std::uint8_t> dec_bad;
    const bool ok_bad = gcm.decrypt(iv, sizeof(iv),
                                    reinterpret_cast<const std::uint8_t*>(aad_s), std::strlen(aad_s),
                                    enc.ciphertext.data(), enc.ciphertext.size(), bad, dec_bad);
    std::cout << "  tampered tag rejected: " << (!ok_bad ? "yes" : "no") << "\n";
    return (std::memcmp(ct, ct_exp, 16) == 0 && ok && !ok_bad) ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        return cmd_demo();
    }
    const std::string cmd = argv[1];
    if (cmd == "demo") {
        return cmd_demo();
    }

    if (cmd == "encrypt-block" || cmd == "decrypt-block") {
        if (argc != 4) {
            print_usage(argv[0]);
            return 1;
        }
        std::vector<std::uint8_t> key, block;
        if (!parse_hex(argv[2], key) || key.size() != 32 || !parse_hex(argv[3], block) || block.size() != 16) {
            std::cerr << "Ожидаются key=64 hex-символа, block=32 hex-символа\n";
            return 1;
        }
        kmzi::Belt belt;
        belt.set_key(key.data());
        std::uint8_t out[16]{};
        if (cmd == "encrypt-block") {
            belt.encrypt_block(block.data(), out);
        } else {
            belt.decrypt_block(block.data(), out);
        }
        std::cout << hex(out, 16) << "\n";
        return 0;
    }

    if (cmd == "gcm-encrypt") {
        if (argc != 6) {
            print_usage(argv[0]);
            return 1;
        }
        std::vector<std::uint8_t> key, iv, aad, pt;
        if (!parse_hex(argv[2], key) || key.size() != 32 || !parse_hex(argv[3], iv) ||
            !parse_hex(argv[4], aad) || !parse_hex(argv[5], pt)) {
            std::cerr << "Некорректный hex\n";
            return 1;
        }
        kmzi::Belt belt;
        belt.set_key(key.data());
        kmzi::BeltGcm gcm(belt);
        auto enc = gcm.encrypt(iv.data(), iv.size(), aad.data(), aad.size(), pt.data(), pt.size());
        std::cout << "CT=" << hex(enc.ciphertext.data(), enc.ciphertext.size()) << "\n";
        std::cout << "TAG=" << hex(enc.tag.data(), 16) << "\n";
        return 0;
    }

    if (cmd == "gcm-decrypt") {
        if (argc != 7) {
            print_usage(argv[0]);
            return 1;
        }
        std::vector<std::uint8_t> key, iv, aad, ct, tag;
        if (!parse_hex(argv[2], key) || key.size() != 32 || !parse_hex(argv[3], iv) ||
            !parse_hex(argv[4], aad) || !parse_hex(argv[5], ct) || !parse_hex(argv[6], tag) ||
            tag.size() != 16) {
            std::cerr << "Некорректный hex\n";
            return 1;
        }
        kmzi::Belt belt;
        belt.set_key(key.data());
        kmzi::BeltGcm gcm(belt);
        kmzi::Block128 t{};
        std::memcpy(t.data(), tag.data(), 16);
        std::vector<std::uint8_t> pt;
        if (!gcm.decrypt(iv.data(), iv.size(), aad.data(), aad.size(), ct.data(), ct.size(), t, pt)) {
            std::cerr << "TAG_INVALID\n";
            return 2;
        }
        std::cout << "PT=" << hex(pt.data(), pt.size()) << "\n";
        return 0;
    }

    print_usage(argv[0]);
    return 1;
}

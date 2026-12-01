#include "belt.hpp"
#include "ct_utils.hpp"
#include "galois.hpp"
#include "gcm.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

void expect(bool cond, const char* name) {
    if (cond) {
        std::cout << "[PASS] " << name << "\n";
    } else {
        std::cout << "[FAIL] " << name << "\n";
        ++g_failed;
    }
}

std::vector<std::uint8_t> unhex(const char* s) {
    std::vector<std::uint8_t> out;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; s[i] && s[i + 1]; i += 2) {
        out.push_back(static_cast<std::uint8_t>((val(s[i]) << 4) | val(s[i + 1])));
    }
    return out;
}

}  // namespace

int main() {
    using namespace kmzi;

    // --- GF(2^8) ---
    {
        GaloisField8 gf(0x11B);
        expect(gf.add(0x57, 0x83) == 0xD4, "GF8 add");
        expect(gf.multiply(0x57, 0x83) == 0xC1, "GF8 mul AES vector");
        expect(gf.multiply(0x53, gf.inverse(0x53)) == 0x01, "GF8 inverse");
        expect(gf.inverse(0x00) == 0x00, "GF8 inverse(0)=0");

        std::array<std::uint8_t, 256> sbox{};
        gf.generate_aes_like_sbox(sbox);
        expect(sbox[0x00] == 0x63, "AES S-box[0]");
        expect(sbox[0x53] == 0xED, "AES S-box[0x53]");
    }

    // --- masked H equals plain H ---
    {
        const auto& H = Belt::h_table();
        bool ok = true;
        for (int m_in = 1; m_in < 256; m_in += 37) {
            for (int m_out = 1; m_out < 256; m_out += 41) {
                for (int x = 0; x < 256; ++x) {
                    const std::uint8_t got = static_cast<std::uint8_t>(
                        Belt::masked_h(static_cast<std::uint8_t>(x ^ m_in),
                                       static_cast<std::uint8_t>(m_in),
                                       static_cast<std::uint8_t>(m_out)) ^
                        static_cast<std::uint8_t>(m_out));
                    if (got != H[static_cast<std::size_t>(x)]) {
                        ok = false;
                    }
                }
            }
        }
        expect(ok, "CT masked H recovers plain H");
        expect(H[0xA2] == 0x9B, "H(A2)=9B from STB");
    }

    // --- BelT A.1 ---
    {
        auto key = unhex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6");
        auto pt = unhex("B194BAC80A08F53B366D008E584A5DE4");
        auto ct_exp = unhex("69CCA1C93557C9E3D66BC3E0FA88FA6E");
        Belt belt;
        belt.set_key(key.data());
        std::uint8_t ct[16]{};
        belt.encrypt_block(pt.data(), ct);
        expect(std::memcmp(ct, ct_exp.data(), 16) == 0, "BelT encrypt A.1");
        std::uint8_t pt2[16]{};
        belt.decrypt_block(ct, pt2);
        expect(std::memcmp(pt2, pt.data(), 16) == 0, "BelT decrypt roundtrip A.1");
    }

    // --- BelT A.4 ---
    {
        auto key = unhex("92BD9B1CE5D141015445FBC95E4D0EF2682080AA227D642F2687F93490405511");
        auto ct = unhex("E12BDC1AE28257EC703FCCF095EE8DF1");
        auto pt_exp = unhex("0DC5300600CAB840B38448E5E993F421");
        Belt belt;
        belt.set_key(key.data());
        std::uint8_t pt[16]{};
        belt.decrypt_block(ct.data(), pt);
        expect(std::memcmp(pt, pt_exp.data(), 16) == 0, "BelT decrypt A.4");
    }

    // --- CT memeq ---
    {
        std::uint8_t a[16]{};
        std::uint8_t b[16]{};
        expect(ct::memeq(a, b, 16), "CT memeq equal");
        b[15] = 1;
        expect(!ct::memeq(a, b, 16), "CT memeq unequal");
    }

    // --- GCM roundtrip + tag reject ---
    {
        auto key = unhex("E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6");
        Belt belt;
        belt.set_key(key.data());
        BeltGcm gcm(belt);
        const std::uint8_t iv[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        const std::uint8_t aad[] = {0xAA, 0xBB, 0xCC};
        const std::uint8_t pt[] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                   0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x10};
        auto enc = gcm.encrypt(iv, 12, aad, sizeof(aad), pt, sizeof(pt));
        std::vector<std::uint8_t> dec;
        expect(gcm.decrypt(iv, 12, aad, sizeof(aad), enc.ciphertext.data(), enc.ciphertext.size(),
                           enc.tag, dec),
               "GCM decrypt accepts tag");
        expect(dec.size() == sizeof(pt) && std::memcmp(dec.data(), pt, sizeof(pt)) == 0,
               "GCM plaintext restored");
        Block128 bad = enc.tag;
        bad[7] ^= 0xFF;
        std::vector<std::uint8_t> dec2;
        expect(!gcm.decrypt(iv, 12, aad, sizeof(aad), enc.ciphertext.data(), enc.ciphertext.size(),
                            bad, dec2),
               "GCM rejects bad tag");
    }

    // GF(2^128): умножение на ноль
    {
        Block128 H{};
        H[0] = 0x80;
        Block128 z{};
        auto r = GaloisField128::multiply(H, z);
        bool zero = true;
        for (auto b : r) {
            if (b) zero = false;
        }
        expect(zero, "GF128 mul by 0");
    }

    if (g_failed == 0) {
        std::cout << "\nAll tests passed.\n";
        return 0;
    }
    std::cout << "\n" << g_failed << " test(s) failed.\n";
    return 1;
}

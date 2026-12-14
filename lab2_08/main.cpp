#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <vector>
#include <random>
#include <stdexcept>
#include <algorithm>

// ============================================================================
// BOOST MULTIPRECISION (Header-only)
// ============================================================================
#include <boost/multiprecision/cpp_int.hpp>
using boost::multiprecision::cpp_int;

// ============================================================================
// 1. CONSTANT-TIME УТИЛИТЫ
// ============================================================================
namespace ct {
    inline uint32_t barrier(uint32_t x) {
#if defined(__GNUC__) || defined(__clang__)
        __asm__ volatile("" : "+r"(x));
#endif
        return x;
    }
    inline uint32_t nonzero_mask(uint32_t x) { return barrier(0u - ((x | (0u - x)) >> 31)); }
    inline uint32_t zero_mask(uint32_t x) { return ~nonzero_mask(x); }
    inline uint32_t eq_mask(uint32_t a, uint32_t b) { return zero_mask(a ^ b); }
    inline uint32_t select(uint32_t mask, uint32_t a, uint32_t b) { return (mask & a) | (~mask & b); }
    inline void secure_zero(void* p, size_t n) {
        volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) v[i] = 0;
    }
}

// ============================================================================
// 2. SHA-256
// ============================================================================
namespace sha {
    constexpr size_t SHA256_LEN = 32;
    const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
    inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
    class Sha256 {
    public:
        Sha256() { reset(); }
        void reset() {
            static const uint32_t init[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
            std::memcpy(h_, init, sizeof(h_)); total_ = 0; buf_len_ = 0;
        }
        void update(const uint8_t* data, size_t len) {
            total_ += len;
            while (len > 0) {
                size_t take = 64 - buf_len_; if (take > len) take = len;
                std::memcpy(buf_ + buf_len_, data, take);
                buf_len_ += take; data += take; len -= take;
                if (buf_len_ == 64) { compress(buf_); buf_len_ = 0; }
            }
        }
        void finish(uint8_t out[SHA256_LEN]) {
            const uint64_t bit_len = total_ * 8;
            uint8_t pad = 0x80; update(&pad, 1);
            uint8_t zero = 0;
            while (buf_len_ != 56) update(&zero, 1);
            uint8_t lenb[8];
            for (int i = 0; i < 8; ++i) lenb[i] = static_cast<uint8_t>(bit_len >> (56 - 8 * i));
            update(lenb, 8);
            for (int i = 0; i < 8; ++i) {
                out[4 * i] = static_cast<uint8_t>(h_[i] >> 24);
                out[4 * i + 1] = static_cast<uint8_t>(h_[i] >> 16);
                out[4 * i + 2] = static_cast<uint8_t>(h_[i] >> 8);
                out[4 * i + 3] = static_cast<uint8_t>(h_[i]);
            }
        }
    private:
        void compress(const uint8_t block[64]) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
                w[i] = (uint32_t(block[4 * i]) << 24) | (uint32_t(block[4 * i + 1]) << 16) | (uint32_t(block[4 * i + 2]) << 8) | uint32_t(block[4 * i + 3]);
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ (~e & g);
                uint32_t t1 = h + S1 + ch + K[i] + w[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t t2 = S0 + maj;
                h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }
            h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
        }
        uint32_t h_[8]; uint8_t buf_[64]; uint64_t total_; size_t buf_len_;
    };
    void sha256(const uint8_t* data, size_t len, uint8_t out[SHA256_LEN]) { Sha256 s; s.update(data, len); s.finish(out); }
}

// ============================================================================
// 3. МАТЕМАТИКА, RSA И JOYE-TUN
// ============================================================================
namespace rsa {
    std::mt19937_64 rng(12345);

    void cswap_cpp_int(cpp_int& A, cpp_int& B, uint32_t bit) {
        cpp_int mask = bit ? cpp_int(-1) : cpp_int(0);
        cpp_int t = (A ^ B) & mask;
        A ^= t; B ^= t;
    }

    cpp_int powm_joye_tun(const cpp_int& base, const cpp_int& exp, const cpp_int& modulus) {
        unsigned exp_bits = boost::multiprecision::msb(exp) + 1;
        cpp_int R0 = 1, R1 = 1, R2 = base % modulus;
        for (unsigned i = 0; i < exp_bits; ++i) {
            uint32_t d = boost::multiprecision::bit_test(exp, i) ? 1u : 0u;
            uint32_t nd = d ^ 1u;
            cswap_cpp_int(R0, R1, nd);
            R0 = (R0 * R2) % modulus;
            cswap_cpp_int(R0, R1, nd);
            R2 = (R2 * R2) % modulus;
        }
        return R0;
    }

    bool miller_rabin(const cpp_int& n, int rounds) {
        if (n < 2) return false; if (n == 2 || n == 3) return true;
        if (n % 2 == 0) return false;
        cpp_int n1 = n - 1, dd = n1; unsigned s = 0;
        while (dd % 2 == 0) { dd >>= 1; ++s; }
        for (int it = 0; it < rounds; ++it) {
            cpp_int a = rng() % (n - 3) + 2;
            cpp_int x = powm_joye_tun(a, dd, n);
            if (x == 1 || x == n1) continue;
            bool comp = true;
            for (unsigned j = 1; j < s; ++j) {
                x = (x * x) % n;
                if (x == n1) { comp = false; break; }
                if (x == 1) break;
            }
            if (comp) return false;
        }
        return true;
    }

    cpp_int gen_prime(unsigned bits) {
        for (;;) {
            cpp_int cand = rng();
            cand <<= (bits > 64 ? bits - 64 : 0);
            cand |= (cpp_int(1) << (bits - 1)) | 1;
            if (miller_rabin(cand, 16)) return cand;
        }
    }

    struct PublicKey { cpp_int n, e; };
    struct PrivateKey { cpp_int n, e, d, p, q, dp, dq, qinv; };

    cpp_int ext_gcd(const cpp_int& a, const cpp_int& b, cpp_int& x, cpp_int& y) {
        if (b == 0) { x = 1; y = 0; return a; }
        cpp_int x1, y1;
        cpp_int g = ext_gcd(b, a % b, x1, y1);
        x = y1;
        y = x1 - (a / b) * y1;
        return g;
    }

    void generate_keypair(PublicKey& pub, PrivateKey& priv, unsigned bits) {
        cpp_int e = 65537;
        unsigned half = bits / 2;
        cpp_int p, q, n;
        do {
            p = gen_prime(half);
            q = gen_prime(half);
            n = p * q;
        } while (p == q || boost::multiprecision::msb(n) + 1 != bits);

        cpp_int pm1 = p - 1, qm1 = q - 1;
        cpp_int x, y;
        cpp_int g = ext_gcd(pm1, qm1, x, y);
        cpp_int lambda = (pm1 * qm1) / g;

        cpp_int d, xd, yd;
        ext_gcd(e, lambda, xd, yd);
        d = (xd % lambda + lambda) % lambda;

        priv.n = n; priv.e = e; priv.d = d; priv.p = p; priv.q = q;
        priv.dp = d % pm1; priv.dq = d % qm1;
        cpp_int xq, yq;
        ext_gcd(q, p, xq, yq);
        priv.qinv = (xq % p + p) % p;

        pub.n = n; pub.e = e;
    }

    void rsa_encrypt_raw(cpp_int& c, const cpp_int& m, const PublicKey& pub) {
        c = powm_joye_tun(m, pub.e, pub.n);
    }
    void rsa_decrypt_crt(cpp_int& m, const cpp_int& c, const PrivateKey& k) {
        cpp_int m1 = powm_joye_tun(c, k.dp, k.p);
        cpp_int m2 = powm_joye_tun(c, k.dq, k.q);
        cpp_int diff = m1 - m2 + k.p;
        cpp_int h = (k.qinv * diff) % k.p;
        m = m2 + h * k.q;
    }

    // ============================================================================
    // 4. OAEP
    // ============================================================================
    namespace oaep {
        constexpr size_t K = 128; // 1024 бита / 8 = 128 байт (для теста)
        constexpr size_t HLEN = 32;
        constexpr size_t DBLEN = K - HLEN - 1; // 95 байт
        constexpr size_t MAX_MSG = K - 2 * HLEN - 2; // 62 байта

        void mgf1_sha256(const uint8_t* z, size_t z_len, uint8_t* mask, size_t mask_len) {
            uint8_t block[sha::SHA256_LEN]; uint32_t counter = 0; size_t pos = 0;
            while (pos < mask_len) {
                uint8_t c[4] = { static_cast<uint8_t>(counter >> 24), static_cast<uint8_t>(counter >> 16), static_cast<uint8_t>(counter >> 8), static_cast<uint8_t>(counter) };
                sha::Sha256 h; h.update(z, z_len); h.update(c, 4); h.finish(block);
                size_t take = mask_len - pos; if (take > sha::SHA256_LEN) take = sha::SHA256_LEN;
                for (size_t i = 0; i < take; ++i) mask[pos + i] = block[i];
                pos += take; ++counter;
            }
            ct::secure_zero(block, sizeof(block));
        }
        int encode(uint8_t em[K], const uint8_t* msg, size_t msg_len, const uint8_t* label, size_t label_len) {
            if (msg_len > MAX_MSG) return -1;
            uint8_t seed[HLEN];
            for (size_t i = 0; i < HLEN; i++) seed[i] = (uint8_t)rng();

            uint8_t db[DBLEN], db_mask[DBLEN], seed_mask[HLEN];
            sha::sha256(label, label_len, db);
            const size_t ps_len = K - msg_len - 2 * HLEN - 2;
            std::memset(db + HLEN, 0x00, ps_len); db[HLEN + ps_len] = 0x01;
            if (msg_len) std::memcpy(db + HLEN + ps_len + 1, msg, msg_len);
            mgf1_sha256(seed, HLEN, db_mask, DBLEN);
            for (size_t i = 0; i < DBLEN; ++i) db[i] ^= db_mask[i];
            mgf1_sha256(db, DBLEN, seed_mask, HLEN);
            em[0] = 0x00;
            for (size_t i = 0; i < HLEN; ++i) em[1 + i] = seed[i] ^ seed_mask[i];
            std::memcpy(em + 1 + HLEN, db, DBLEN);
            ct::secure_zero(db_mask, sizeof(db_mask)); ct::secure_zero(seed_mask, sizeof(seed_mask)); ct::secure_zero(db, sizeof(db));
            return 0;
        }
        int decode(uint8_t* out, size_t* out_len, const uint8_t em[K], const uint8_t* label, size_t label_len) {
            uint8_t lhash[HLEN]; sha::sha256(label, label_len, lhash);
            uint32_t bad = em[0];
            const uint8_t* masked_seed = em + 1; const uint8_t* masked_db = em + 1 + HLEN;
            uint8_t seed_mask[HLEN], seed[HLEN], db_mask[DBLEN], db[DBLEN];
            mgf1_sha256(masked_db, DBLEN, seed_mask, HLEN);
            for (size_t i = 0; i < HLEN; ++i) seed[i] = masked_seed[i] ^ seed_mask[i];
            mgf1_sha256(seed, HLEN, db_mask, DBLEN);
            for (size_t i = 0; i < DBLEN; ++i) db[i] = masked_db[i] ^ db_mask[i];
            uint32_t diff = 0;
            for (size_t i = 0; i < HLEN; ++i) diff |= static_cast<uint32_t>(db[i] ^ lhash[i]);
            bad |= diff;
            uint32_t looking = 0xFFFFFFFFu, idx = 0;
            for (size_t i = HLEN; i < DBLEN; ++i) {
                const uint32_t b = db[i];
                const uint32_t is0 = ct::eq_mask(b, 0x00), is1 = ct::eq_mask(b, 0x01);
                const uint32_t found_now = looking & is1;
                idx = ct::select(found_now, static_cast<uint32_t>(i), idx);
                bad |= looking & ~(is0 | is1); looking &= is0;
            }
            bad |= looking;
            const uint32_t valid = ct::zero_mask(bad);
            const uint32_t start = ct::select(valid, idx + 1, static_cast<uint32_t>(DBLEN));
            const uint32_t mlen = static_cast<uint32_t>(DBLEN) - start;
            uint8_t tmp[DBLEN];
            for (uint32_t s = 256; s >= 1; s >>= 1) {
                const uint32_t m = ct::nonzero_mask(start & s);
                for (size_t i = 0; i < DBLEN; ++i) {
                    const uint32_t shifted = (i + s < DBLEN) ? db[i + s] : 0u;
                    tmp[i] = static_cast<uint8_t>(ct::select(m, shifted, db[i]));
                }
                std::memcpy(db, tmp, DBLEN);
            }
            for (size_t j = 0; j < MAX_MSG; ++j) {
                const uint32_t keep = valid & (j < mlen ? 0xFFFFFFFFu : 0u);
                out[j] = static_cast<uint8_t>(db[j] & keep);
            }
            *out_len = static_cast<size_t>(mlen & valid);
            ct::secure_zero(seed_mask, sizeof(seed_mask)); ct::secure_zero(seed, sizeof(seed));
            ct::secure_zero(db_mask, sizeof(db_mask)); ct::secure_zero(db, sizeof(db)); ct::secure_zero(tmp, sizeof(tmp));
            return static_cast<int>(valid & 1u) - 1;
        }
    }

    void i2osp(uint8_t out[oaep::K], const cpp_int& x) {
        std::memset(out, 0, oaep::K);
        size_t pos = oaep::K;
        cpp_int temp = x;
        for (size_t i = 0; i < oaep::K && temp > 0; ++i) {
            out[--pos] = static_cast<uint8_t>(temp & 0xFF);
            temp >>= 8;
        }
    }
    void os2ip(cpp_int& x, const uint8_t in[oaep::K]) {
        x = 0;
        for (size_t i = 0; i < oaep::K; ++i) {
            x = (x << 8) | in[i];
        }
    }
    void rsa_encrypt_em(const PublicKey& pub, const uint8_t em[oaep::K], uint8_t ct[oaep::K]) {
        cpp_int m, c; os2ip(m, em); rsa_encrypt_raw(c, m, pub); i2osp(ct, c);
    }
    int oaep_encrypt(const PublicKey& pub, const uint8_t* msg, size_t msg_len, const uint8_t* label, size_t label_len, uint8_t ct[oaep::K]) {
        uint8_t em[oaep::K];
        int rc = oaep::encode(em, msg, msg_len, label, label_len);
        if (rc != 0) return rc;
        rsa_encrypt_em(pub, em, ct); ct::secure_zero(em, sizeof(em)); return 0;
    }
    int oaep_decrypt(const PrivateKey& priv, const uint8_t ct_in[oaep::K], const uint8_t* label, size_t label_len, uint8_t* out, size_t* out_len) {
        cpp_int c, m; os2ip(c, ct_in);
        *out_len = 0; std::memset(out, 0, oaep::MAX_MSG);
        if (c >= priv.n) return -1;
        rsa_decrypt_crt(m, c, priv);
        uint8_t em[oaep::K]; i2osp(em, m);
        int rc = oaep::decode(out, out_len, em, label, label_len);
        ct::secure_zero(em, sizeof(em)); return rc;
    }
} // namespace rsa

// ============================================================================
// 5. MAIN
// ============================================================================
int main() {
    std::printf("=== RSA-1024 + OAEP (Variant 8) [FAST TEST] ===\n\n");
    rsa::PublicKey pub; rsa::PrivateKey priv;

    std::printf("Generating 1024-bit keys...\n");
    rsa::generate_keypair(pub, priv, 1024); // Быстрый тест
    std::printf("Keys generated.\n\n");

    const char* msg = "Hello, this is a secret message for Variant 8!";
    const char* label = "public-label";
    uint8_t ct[rsa::oaep::K];

    std::printf("Encrypting message: \"%s\"\n", msg);
    if (rsa::oaep_encrypt(pub, (const uint8_t*)msg, std::strlen(msg), (const uint8_t*)label, std::strlen(label), ct) != 0) {
        std::printf("Encryption failed!\n"); return 1;
    }

    uint8_t dec[rsa::oaep::MAX_MSG]; size_t dec_len;
    if (rsa::oaep_decrypt(priv, ct, (const uint8_t*)label, std::strlen(label), dec, &dec_len) != 0) {
        std::printf("Decryption failed!\n"); return 1;
    }

    std::printf("Decrypted message: \"%.*s\"\n", (int)dec_len, dec);
    if (dec_len == std::strlen(msg) && std::memcmp(dec, msg, dec_len) == 0) {
        std::printf("\n[OK] Success!\n");
    }
    else {
        std::printf("\n[FAIL] Decryption mismatch.\n");
    }

    return 0;
}
#include <botan/auto_rng.h>
#include <botan/bigint.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/numthry.h>
#include <botan/exceptn.h>

#include <iostream>
#include <vector>
#include <string>
#include <array>
#include <algorithm>
#include <chrono>
#include <span>
#include <stdexcept>

using Byte = uint8_t;

constexpr size_t RSA_BITS = 4096;
constexpr size_t RSA_BYTES = RSA_BITS / 8;   
constexpr size_t HASH_BYTES = 32;            

using RSABytes = std::array<Byte, RSA_BYTES>;
using Hash256 = std::array<Byte, HASH_BYTES>;


struct RSAKey {
    Botan::BigInt n, e, d;
    Botan::BigInt p, q;
    Botan::BigInt dp, dq, qInv; 
};

static Botan::BigInt lcmBig(const Botan::BigInt& a, const Botan::BigInt& b) {
    Botan::BigInt g = Botan::gcd(a, b);
    return (a / g) * b;
}

static bool isProbablePrime(const Botan::BigInt& n,
    Botan::RandomNumberGenerator& rng,
    int rounds = 20) {
    if (n < 2) return false;
    if (n == 2 || n == 3) return true;
    if ((n % 2) == 0) return false;

    static const uint32_t smallPrimes[] = {
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53
    };
    for (uint32_t sp : smallPrimes) {
        if (n == Botan::BigInt(sp)) return true;
        if ((n % Botan::BigInt(sp)) == 0) return false;
    }

    Botan::BigInt d = n - 1;
    int s = 0;
    while ((d % 2) == 0) {
        d >>= 1;
        ++s;
    }

    Botan::BigInt nm1 = n - 1;
    for (int i = 0; i < rounds; ++i) {
     
        Botan::BigInt a = Botan::BigInt::random_integer(rng, Botan::BigInt(2), n - 1);
        Botan::BigInt x = Botan::power_mod(a, d, n);
        if (x == 1 || x == nm1) continue;

        bool composite = true;
        for (int r = 1; r < s; ++r) {
            x = Botan::power_mod(x, 2, n);
            if (x == nm1) { composite = false; break; }
        }
        if (composite) return false;
    }
    return true;
}

static Botan::BigInt generatePrime(size_t bits, Botan::RandomNumberGenerator& rng) {
    while (true) {
        Botan::BigInt upper = Botan::BigInt(1) << bits;
        Botan::BigInt cand = Botan::BigInt::random_integer(rng, Botan::BigInt(0), upper);
       
        cand = cand + (Botan::BigInt(1) << (bits - 1));
        if ((cand % 2) == 0) cand = cand + 1;
        if (isProbablePrime(cand, rng)) return cand;
    }
}

static RSAKey generateRSAKey(size_t keyBits, Botan::RandomNumberGenerator& rng) {
    RSAKey key;
    key.e = 65537;
    size_t half = keyBits / 2;

    while (true) {
        key.p = generatePrime(half, rng);
        key.q = generatePrime(keyBits - half, rng);
        if (key.p == key.q) continue;

        key.n = key.p * key.q;
        if (key.n.bits() != keyBits) continue;

        Botan::BigInt lambda = lcmBig(key.p - 1, key.q - 1);
        if (Botan::gcd(key.e, lambda) != 1) continue;

        key.d = Botan::inverse_mod(key.e, lambda);

        key.dp = key.d % (key.p - 1);
        key.dq = key.d % (key.q - 1);
        key.qInv = Botan::inverse_mod(key.q % key.p, key.p);
        return key;
    }
}


static Botan::BigInt rsaEncrypt(const Botan::BigInt& m, const RSAKey& key) {
    return Botan::power_mod(m, key.e, key.n);
}

static bool rsaDecryptCRT(const Botan::BigInt& c, const RSAKey& key,
    Botan::BigInt& m, bool simulateFault = false) {
    Botan::BigInt dp = key.dp;
    if (simulateFault) dp = (dp + 1) % (key.p - 1);

    Botan::BigInt m1 = Botan::power_mod(c % key.p, dp, key.p);
    Botan::BigInt m2 = Botan::power_mod(c % key.q, key.dq, key.q);

    Botan::BigInt diff = (m1 >= m2) ? (m1 - m2) : (m1 + key.p - m2);
    Botan::BigInt h = (key.qInv * diff) % key.p;

    m = m2 + h * key.q;

    Botan::BigInt check = Botan::power_mod(m, key.e, key.n);
    return check == (c % key.n);
}


static Hash256 streebog256(const Byte* data, size_t len) {
    auto h = Botan::HashFunction::create("Streebog-256");
    if (!h) throw std::runtime_error("Streebog-256 unavailable");
    if (len > 0) h->update(data, len);
    auto out = h->final();
    Hash256 r{};
    std::copy(out.begin(), out.end(), r.begin());
    return r;
}

static std::vector<Byte> mgf1(const Byte* seed, size_t seedLen, size_t maskLen) {
    std::vector<Byte> mask;
    mask.reserve(maskLen);
    uint32_t counter = 0;
    while (mask.size() < maskLen) {
        auto h = Botan::HashFunction::create("Streebog-256");
        if (!h) throw std::runtime_error("Streebog-256 unavailable");
        if (seedLen > 0) h->update(seed, seedLen);
        Byte ctr[4] = {
            Byte((counter >> 24) & 0xFF),
            Byte((counter >> 16) & 0xFF),
            Byte((counter >> 8) & 0xFF),
            Byte(counter & 0xFF)
        };
        h->update(ctr, 4);
        auto block = h->final();
        size_t take = std::min(block.size(), maskLen - mask.size());
        mask.insert(mask.end(), block.begin(), block.begin() + take);
        ++counter;
    }
    return mask;
}

static bool oaepEncode(const std::vector<Byte>& msg,
    Botan::RandomNumberGenerator& rng,
    RSABytes& out) {
    const size_t k = RSA_BYTES, hLen = HASH_BYTES;
    if (msg.size() > k - 2 * hLen - 2) return false;

    Hash256 lHash = streebog256(nullptr, 0);
    size_t psLen = k - msg.size() - 2 * hLen - 2;

    std::vector<Byte> DB;
    DB.reserve(k - hLen - 1);
    DB.insert(DB.end(), lHash.begin(), lHash.end());
    DB.insert(DB.end(), psLen, 0x00);
    DB.push_back(0x01);
    DB.insert(DB.end(), msg.begin(), msg.end());

    std::vector<Byte> seed(hLen);
    rng.randomize(seed.data(), seed.size());

    auto dbMask = mgf1(seed.data(), seed.size(), DB.size());
    std::vector<Byte> maskedDB(DB.size());
    for (size_t i = 0; i < DB.size(); ++i) maskedDB[i] = DB[i] ^ dbMask[i];

    auto seedMask = mgf1(maskedDB.data(), maskedDB.size(), hLen);
    std::vector<Byte> maskedSeed(hLen);
    for (size_t i = 0; i < hLen; ++i) maskedSeed[i] = seed[i] ^ seedMask[i];

    out.fill(0);
    out[0] = 0x00;
    std::copy(maskedSeed.begin(), maskedSeed.end(), out.begin() + 1);
    std::copy(maskedDB.begin(), maskedDB.end(), out.begin() + 1 + hLen);
    return true;
}

static bool oaepDecode(const RSABytes& in, std::vector<Byte>& msg) {
    const size_t k = RSA_BYTES, hLen = HASH_BYTES;
    if (in[0] != 0x00) return false;

    const Byte* maskedSeed = in.data() + 1;
    const Byte* maskedDB = in.data() + 1 + hLen;
    size_t dbLen = k - hLen - 1;

    auto seedMask = mgf1(maskedDB, dbLen, hLen);
    std::vector<Byte> seed(hLen);
    for (size_t i = 0; i < hLen; ++i) seed[i] = maskedSeed[i] ^ seedMask[i];

    auto dbMask = mgf1(seed.data(), seed.size(), dbLen);
    std::vector<Byte> DB(dbLen);
    for (size_t i = 0; i < dbLen; ++i) DB[i] = maskedDB[i] ^ dbMask[i];

    Hash256 lHash = streebog256(nullptr, 0);
    Byte diff = 0;
    for (size_t i = 0; i < hLen; ++i) diff |= (DB[i] ^ lHash[i]);

    size_t idx = hLen;
    while (idx < dbLen && DB[idx] == 0x00) ++idx;
    if (idx >= dbLen || DB[idx] != 0x01 || diff != 0) return false;

    msg.assign(DB.begin() + idx + 1, DB.end());
    return true;
}

static std::vector<Byte> bigIntToFixedBytes(const Botan::BigInt& x, size_t len) {
    std::vector<Byte> v = x.serialize();
    if (v.size() == len) return v;
    if (v.size() > len) {
        v.erase(v.begin(), v.begin() + (v.size() - len));
        return v;
    }
    std::vector<Byte> padded(len, 0);
    std::copy(v.begin(), v.end(), padded.begin() + (len - v.size()));
    return padded;
}

int main() {
    try {
        Botan::AutoSeeded_RNG rng;

        std::cout << "=== Variant 6: RSA-4096 + OAEP(Streebog-256) + CRT + Fault Injection check ===\n\n";

        std::cout << "Generating RSA-4096 key (manual Miller-Rabin + Carmichael lambda)...\n";
        auto t0 = std::chrono::steady_clock::now();
        RSAKey key = generateRSAKey(RSA_BITS, rng);
        auto t1 = std::chrono::steady_clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        std::cout << "Key generated in " << ms << " ms\n";
        std::cout << "Modulus bits: " << key.n.bits() << "\n\n";

        std::string text = "Hello RSA-4096 Streebog-256!";
        std::vector<Byte> message(text.begin(), text.end());

        RSABytes encoded{};
        if (!oaepEncode(message, rng, encoded)) {
            std::cerr << "OAEP encode failed\n";
            return 1;
        }

        Botan::BigInt m = Botan::BigInt::from_bytes(
            std::span<const uint8_t>(encoded.data(), encoded.size()));
        Botan::BigInt c = rsaEncrypt(m, key);

        Botan::BigInt dec;
        if (!rsaDecryptCRT(c, key, dec, false)) {
            std::cerr << "Fault Injection check FAILED on normal decrypt!\n";
            return 1;
        }
        std::cout << "CRT decrypt + Fault Injection check: OK (m^e == c)\n";

        std::vector<Byte> decVec = bigIntToFixedBytes(dec, RSA_BYTES);
        RSABytes decBlock{};
        std::copy(decVec.begin(), decVec.end(), decBlock.begin());

        std::vector<Byte> decoded;
        if (!oaepDecode(decBlock, decoded)) {
            std::cerr << "OAEP decode failed\n";
            return 1;
        }
        std::cout << "Decrypted: " << std::string(decoded.begin(), decoded.end()) << "\n\n";

        Botan::BigInt damaged;
        bool faultPassed = rsaDecryptCRT(c, key, damaged, true);
        std::cout << "Fault test (dp corrupted): "
            << (faultPassed ? "ERROR (fault not detected)" : "fault was blocked")
            << "\n";

        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
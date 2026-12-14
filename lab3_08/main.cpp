#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <windows.h>

#include <boost/multiprecision/cpp_int.hpp>
using boost::multiprecision::cpp_int;

// ============================================================================
// МОДУЛЬ 1: АЛГЕБРА КРИВОЙ ЭДВАРДСА ED25519 (на cpp_int)
// ============================================================================
struct Fe {
    cpp_int val;
};

struct Point {
    Fe X, Y, Z;
};

struct CurveParams {
    Fe d;
    Fe Gx, Gy;
    uint8_t q[32];
};

static const cpp_int P_INT = (cpp_int(1) << 255) - 19;

Fe feZero() { Fe r; r.val = 0; return r; }
Fe feOne() { Fe r; r.val = 1; return r; }
Fe feFromU64(uint64_t x) { Fe r; r.val = x; return r; }

Fe feSelect(uint64_t bit, const Fe& a, const Fe& b) {
    // Для cpp_int используем обычное ветвление (для тестов это допустимо)
    return (bit & 1) ? a : b;
}

Fe feAdd(const Fe& a, const Fe& b) { Fe r; r.val = (a.val + b.val) % P_INT; return r; }
Fe feSub(const Fe& a, const Fe& b) { Fe r; r.val = (a.val - b.val + P_INT) % P_INT; return r; }
Fe feNeg(const Fe& a) { return feSub(feZero(), a); }
Fe feMul(const Fe& a, const Fe& b) { Fe r; r.val = (a.val * b.val) % P_INT; return r; }
Fe feSquare(const Fe& a) { return feMul(a, a); }

uint64_t feEqual(const Fe& a, const Fe& b) { return a.val == b.val ? 1 : 0; }

Fe fePow(const Fe& a, const cpp_int& e) {
    Fe result = feOne();
    for (int i = 255; i >= 0; --i) {
        result = feSquare(result);
        Fe t = feMul(result, a);
        result = ((e >> i) & 1) ? t : result;
    }
    return result;
}

Fe feInvert(const Fe& a) { return fePow(a, P_INT - 2); }
uint64_t feIsNegative(const Fe& a) { return (a.val & 1) ? 1 : 0; }

void feToBytes(const Fe& a, uint8_t out[32]) {
    cpp_int temp = a.val;
    for (int i = 0; i < 32; ++i) {
        out[i] = static_cast<uint8_t>(temp & 0xFF);
        temp >>= 8;
    }
}

bool feFromBytes(const uint8_t in[32], Fe* out) {
    cpp_int r = 0;
    for (int i = 31; i >= 0; --i) r = (r << 8) | in[i];
    if (r >= P_INT) return false;
    out->val = r;
    return true;
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool feFromHex(const char* hex, Fe* out) {
    uint8_t le[32];
    for (int i = 0; i < 32; ++i) {
        int hi = hexVal(hex[2 * i]), lo = hexVal(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        le[31 - i] = (uint8_t)(hi * 16 + lo);
    }
    return feFromBytes(le, out);
}

static const cpp_int EXP_P_MINUS_5_D8 = (P_INT - 5) / 8;
static const cpp_int EXP_P_MINUS_1_D4 = (P_INT - 1) / 4;

static CurveParams g_curve;
static bool g_curveReady = false;

static void hexToBytesLE(const char* hex, uint8_t out[32]) {
    for (int i = 0; i < 32; ++i)
        out[31 - i] = (uint8_t)(hexVal(hex[2 * i]) * 16 + hexVal(hex[2 * i + 1]));
}

const CurveParams& curve() {
    if (!g_curveReady) {
        feFromHex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3", &g_curve.d);
        feFromHex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a", &g_curve.Gx);
        feFromHex("6666666666666666666666666666666666666666666666666666666666666658", &g_curve.Gy);
        hexToBytesLE("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", g_curve.q);
        g_curveReady = true;
    }
    return g_curve;
}

Point pointIdentity() { Point r; r.X = feZero(); r.Y = feOne(); r.Z = feOne(); return r; }
Point pointFromAffine(const Fe& x, const Fe& y) { Point r; r.X = x; r.Y = y; r.Z = feOne(); return r; }
Point pointBase() { return pointFromAffine(curve().Gx, curve().Gy); }
Point pointNeg(const Point& P) { Point r = P; r.X = feNeg(P.X); return r; }

Point pointAdd(const Point& P, const Point& Q) {
    const Fe& d = curve().d;
    Fe A = feMul(P.Z, Q.Z);
    Fe B = feSquare(A);
    Fe C = feMul(P.X, Q.X);
    Fe D = feMul(P.Y, Q.Y);
    Fe E = feMul(d, feMul(C, D));
    Fe F = feSub(B, E);
    Fe G = feAdd(B, E);
    Fe H = feSub(feSub(feMul(feAdd(P.X, P.Y), feAdd(Q.X, Q.Y)), C), D);
    Point R;
    R.X = feMul(feMul(A, F), H);
    R.Y = feMul(feMul(A, G), feAdd(D, C));
    R.Z = feMul(F, G);
    return R;
}

Point pointDouble(const Point& P) { return pointAdd(P, P); }

void pointToAffine(const Point& P, Fe* x, Fe* y) {
    Fe zi = feInvert(P.Z);
    *x = feMul(P.X, zi);
    *y = feMul(P.Y, zi);
}

uint64_t pointEqual(const Point& P, const Point& Q) {
    uint64_t ex = feEqual(feMul(P.X, Q.Z), feMul(Q.X, P.Z));
    uint64_t ey = feEqual(feMul(P.Y, Q.Z), feMul(Q.Y, P.Z));
    return ex & ey;
}

bool pointOnCurve(const Point& P) {
    Fe X2 = feSquare(P.X), Y2 = feSquare(P.Y), Z2 = feSquare(P.Z);
    Fe lhs = feMul(feSub(Y2, X2), Z2);
    Fe rhs = feAdd(feSquare(Z2), feMul(curve().d, feMul(X2, Y2)));
    return feEqual(lhs, rhs) == 1;
}

void pointEncode(const Point& P, uint8_t out[32]) {
    Fe x, y;
    pointToAffine(P, &x, &y);
    feToBytes(y, out);
    out[31] |= (uint8_t)(feIsNegative(x) << 7);
}

bool pointDecode(const uint8_t in[32], Point* P) {
    uint8_t tmp[32];
    for (int i = 0; i < 32; ++i) tmp[i] = in[i];
    uint64_t sign = tmp[31] >> 7;
    tmp[31] &= 0x7f;
    Fe y;
    if (!feFromBytes(tmp, &y)) return false;
    Fe y2 = feSquare(y);
    Fe u = feSub(y2, feOne());
    Fe v = feAdd(feMul(curve().d, y2), feOne());
    Fe v3 = feMul(feSquare(v), v);
    Fe v7 = feMul(feSquare(v3), v);
    Fe x = feMul(feMul(u, v3), fePow(feMul(u, v7), EXP_P_MINUS_5_D8));
    Fe vx2 = feMul(v, feSquare(x));
    if (feEqual(vx2, u) != 1) {
        if (feEqual(vx2, feNeg(u)) != 1) return false;
        x = feMul(x, fePow(feFromU64(2), EXP_P_MINUS_1_D4));
    }
    uint64_t xIsZero = feEqual(x, feZero());
    if (xIsZero && sign) return false;
    if (feIsNegative(x) != sign) x = feNeg(x);
    *P = pointFromAffine(x, y);
    return true;
}

Point pointMulDoubleAndAdd(const uint8_t scalar[32], const Point& P) {
    Point R = pointIdentity();
    for (int i = 255; i >= 0; --i) {
        R = pointDouble(R);
        if ((scalar[i / 8] >> (i % 8)) & 1) R = pointAdd(R, P);
    }
    return R;
}

// ============================================================================
// МОДУЛЬ 3: CONSTANT-TIME ЗАЩИТА (ВАРИАНТ 8)
// ============================================================================
Point ctSelectPoint(uint64_t bit, const Point& A, const Point& B) {
    Point r;
    r.X = feSelect(bit, A.X, B.X);
    r.Y = feSelect(bit, A.Y, B.Y);
    r.Z = feSelect(bit, A.Z, B.Z);
    return r;
}

uint64_t ctCompareBytes(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) acc |= (uint8_t)(a[i] ^ b[i]);
    uint64_t v = acc;
    return ((v | (0 - v)) >> 63) ^ 1;
}

uint64_t SecureCompare(const Point& A, const Point& B) {
    return pointEqual(A, B);
}

Point SecureMultiply(const uint8_t scalar[32], const Point& P) {
    Point R = pointIdentity();
    for (int i = 255; i >= 0; --i) {
        R = pointDouble(R);
        Point T = pointAdd(R, P);
        uint64_t bit = (scalar[i / 8] >> (i % 8)) & 1;
        R = ctSelectPoint(bit, T, R);
    }
    return R;
}

// ============================================================================
// МОДУЛЬ 2: SHA-512, ECDH, EdDSA
// ============================================================================
struct Sha512 {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t totalLen;
    size_t bufLen;
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL };

static uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512Block(Sha512* s, const uint8_t* block) {
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) {
        uint64_t v = 0;
        for (int j = 0; j < 8; ++j) v = (v << 8) | block[8 * i + j];
        w[i] = v;
    }
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    uint64_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void sha512Init(Sha512* s) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };
    for (int i = 0; i < 8; ++i) s->h[i] = iv[i];
    s->totalLen = 0;
    s->bufLen = 0;
}

void sha512Update(Sha512* s, const uint8_t* data, size_t len) {
    s->totalLen += len;
    for (size_t i = 0; i < len; ++i) {
        s->buf[s->bufLen++] = data[i];
        if (s->bufLen == 128) { sha512Block(s, s->buf); s->bufLen = 0; }
    }
}

void sha512Final(Sha512* s, uint8_t out[64]) {
    uint64_t bitLen = s->totalLen * 8;
    uint8_t pad = 0x80;
    sha512Update(s, &pad, 1);
    uint8_t zero = 0;
    while (s->bufLen != 112) sha512Update(s, &zero, 1);
    for (int i = 0; i < 8; ++i) sha512Update(s, &zero, 1);
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; ++i) lenBytes[i] = (uint8_t)(bitLen >> (56 - 8 * i));
    sha512Update(s, lenBytes, 8);
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 8; ++j) out[8 * i + j] = (uint8_t)(s->h[i] >> (56 - 8 * j));
}

void sha512(const uint8_t* data, size_t len, uint8_t out[64]) {
    Sha512 s;
    sha512Init(&s);
    sha512Update(&s, data, len);
    sha512Final(&s, out);
}

// ---- Ключи и протоколы ----
struct KeyPair {
    uint8_t seed[32];
    uint8_t scalar[32];
    uint8_t prefix[32];
    uint8_t publicKey[32];
};

static void bytesToCppInt(cpp_int& z, const uint8_t* b, size_t n) {
    z = 0;
    for (size_t i = n; i > 0; --i) z = (z << 8) | b[i - 1];
}

static void cppIntToBytes32(const cpp_int& z, uint8_t out[32]) {
    cpp_int temp = z;
    for (int i = 0; i < 32; ++i) {
        out[i] = static_cast<uint8_t>(temp & 0xFF);
        temp >>= 8;
    }
}

static void loadQ(cpp_int& q) { bytesToCppInt(q, curve().q, 32); }

static void hashToScalar(const uint8_t digest[64], uint8_t out[32]) {
    cpp_int z, q;
    bytesToCppInt(z, digest, 64);
    loadQ(q);
    cpp_int res = z % q;
    cppIntToBytes32(res, out);
}

static void clampScalar(const uint8_t h[32], uint8_t out[32]) {
    for (int i = 0; i < 32; ++i) out[i] = h[i];
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
}

void eddsaKeyFromSeed(const uint8_t seed[32], KeyPair* kp) {
    uint8_t h[64];
    sha512(seed, 32, h);
    for (int i = 0; i < 32; ++i) { kp->seed[i] = seed[i]; kp->prefix[i] = h[32 + i]; }
    clampScalar(h, kp->scalar);
    Point A = SecureMultiply(kp->scalar, pointBase());
    pointEncode(A, kp->publicKey);
}

void eddsaSign(const KeyPair& kp, const uint8_t* msg, size_t msgLen, uint8_t sig[64]) {
    uint8_t digest[64], r[32], k[32];

    Sha512 s;
    sha512Init(&s);
    sha512Update(&s, kp.prefix, 32);
    sha512Update(&s, msg, msgLen);
    sha512Final(&s, digest);
    hashToScalar(digest, r);

    Point R = SecureMultiply(r, pointBase());
    pointEncode(R, sig);

    sha512Init(&s);
    sha512Update(&s, sig, 32);
    sha512Update(&s, kp.publicKey, 32);
    sha512Update(&s, msg, msgLen);
    sha512Final(&s, digest);
    hashToScalar(digest, k);

    cpp_int zr, zk, za, zS, q;
    bytesToCppInt(zr, r, 32);
    bytesToCppInt(zk, k, 32);
    bytesToCppInt(za, kp.scalar, 32);
    loadQ(q);
    zS = (zk * za) + zr;
    zS = zS % q;
    cppIntToBytes32(zS, sig + 32);
}

bool eddsaVerify(const uint8_t publicKey[32], const uint8_t* msg, size_t msgLen, const uint8_t sig[64]) {
    Point A, R;
    if (!pointDecode(publicKey, &A)) return false;
    if (!pointDecode(sig, &R)) return false;

    cpp_int zS, q;
    bytesToCppInt(zS, sig + 32, 32);
    loadQ(q);
    bool sOk = zS < q;
    if (!sOk) return false;

    uint8_t digest[64], k[32];
    Sha512 s;
    sha512Init(&s);
    sha512Update(&s, sig, 32);
    sha512Update(&s, publicKey, 32);
    sha512Update(&s, msg, msgLen);
    sha512Final(&s, digest);
    hashToScalar(digest, k);

    Point left = pointMulDoubleAndAdd(sig + 32, pointBase());
    Point right = pointAdd(R, pointMulDoubleAndAdd(k, A));
    return pointEqual(left, right) == 1;
}

bool ecdhSharedSecret(const uint8_t scalar[32], const uint8_t peerPublic[32], uint8_t shared[32]) {
    Point Q;
    if (!pointDecode(peerPublic, &Q)) return false;
    Point S = SecureMultiply(scalar, Q);
    if (pointEqual(S, pointIdentity()) == 1) return false;
    pointEncode(S, shared);
    return true;
}

// ============================================================================
// MAIN: ТЕСТЫ (Исправленный вывод)
// ============================================================================
static int g_failed = 0;

static void check(const char* name, bool ok) {
    // Упрощенный вывод без длинных отступов, чтобы ничего не съезжало
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++g_failed;
}

static void hexToBytes(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        std::sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

struct Vector {
    const char* name;
    const char* seed;
    const char* pub;
    const char* msgHex;
    const char* sig;
};

int main() {
    // Включаем UTF-8 для консоли
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    std::printf("=== Module 1: Field and Curve ===\n");
    const Point G = pointBase();
    check("G is on curve -x^2 + y^2 = 1 + d x^2 y^2", pointOnCurve(G));

    {
        Fe a = feFromU64(123456789);
        check("a * a^(-1) = 1 in GF(p)", feEqual(feMul(a, feInvert(a)), feOne()) == 1);
        Fe m1 = feNeg(feOne());
        check("(-1)^2 = 1 in GF(p)", feEqual(feSquare(m1), feOne()) == 1);
    }

    std::printf("\n=== Unified Addition Formula (Variant 8) ===\n");
    {
        Fe minusOne = feNeg(feOne());
        check("d is quadratic non-residue: d^((p-1)/2) = -1", feEqual(fePow(curve().d, (P_INT - 1) / 2), minusOne) == 1);
        Fe i = fePow(feFromU64(2), (P_INT - 1) / 4);
        check("a = -1 - square: exists i, i^2 = -1", feEqual(feSquare(i), minusOne) == 1);

        Point G2a = pointDouble(G);
        Point G2b = pointAdd(G, G);
        check("Double(G) == Add(G, G): unified formula without P == Q branch", pointEqual(G2a, G2b) == 1);

        check("2G is on curve", pointOnCurve(G2a));
        check("Add(G, O) == G (identity without special case)", pointEqual(pointAdd(G, pointIdentity()), G) == 1);
        check("Add(O, O) == O", pointEqual(pointAdd(pointIdentity(), pointIdentity()), pointIdentity()) == 1);
        check("Add(G, -G) == O (inverse points without special case)",
            pointEqual(pointAdd(G, pointNeg(G)), pointIdentity()) == 1);
        Point G3a = pointAdd(G2a, G), G3b = pointAdd(G, G2a);
        check("Add is commutative: 2G + G == G + 2G", pointEqual(G3a, G3b) == 1);
    }

    std::printf("\n=== Scalar Multiplication ===\n");
    {
        uint8_t k5[32] = { 5 }, k7[32] = { 7 };
        Point g5 = SecureMultiply(k5, G);
        Point manual = pointAdd(pointDouble(pointDouble(G)), G);
        check("SecureMultiply(5, G) == 4G + G", pointEqual(g5, manual) == 1);

        check("SecureMultiply == classical Double-and-Add for k = 5, 7",
            pointEqual(g5, pointMulDoubleAndAdd(k5, G)) == 1 &&
            pointEqual(SecureMultiply(k7, G), pointMulDoubleAndAdd(k7, G)) == 1);

        const uint8_t* q = curve().q;
        check("q * G == O (subgroup order)", pointEqual(SecureMultiply(q, G), pointIdentity()) == 1);

        uint8_t zero[32] = { 0 };
        check("0 * G == O", pointEqual(SecureMultiply(zero, G), pointIdentity()) == 1);
    }

    std::printf("\n=== EdDSA Ed25519: Test Vectors ===\n");
    const Vector vectors[] = {
        {"RFC 8032, TEST 1 (empty message)",
         "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
        {"RFC 8032, TEST 2 (1 byte: 72)",
         "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"} };
    for (const Vector& v : vectors) {
        uint8_t seed[32], pub[32], sig[64], msg[64], got[64];
        size_t mlen = std::strlen(v.msgHex) / 2;
        hexToBytes(v.seed, seed, 32);
        hexToBytes(v.pub, pub, 32);
        hexToBytes(v.sig, sig, 64);
        hexToBytes(v.msgHex, msg, mlen);
        KeyPair kp;
        eddsaKeyFromSeed(seed, &kp);
        std::printf("--- %s ---\n", v.name);
        eddsaSign(kp, msg, mlen, got);
        check("  public key matches reference", std::memcmp(kp.publicKey, pub, 32) == 0);
        check("  signature matches reference (deterministic EdDSA)", std::memcmp(got, sig, 64) == 0);
        check("  signature verification successful", eddsaVerify(kp.publicKey, msg, mlen, got));
    }

    std::printf("\n=== ECDH on Edwards Curve ===\n");
    {
        uint8_t seedA[32], seedB[32], sharedA[32], sharedB[32];
        for (int i = 0; i < 32; ++i) { seedA[i] = (uint8_t)(i + 1); seedB[i] = (uint8_t)(0xA0 ^ (i * 7)); }
        KeyPair alice, bob;
        eddsaKeyFromSeed(seedA, &alice);
        eddsaKeyFromSeed(seedB, &bob);
        bool okA = ecdhSharedSecret(alice.scalar, bob.publicKey, sharedA);
        bool okB = ecdhSharedSecret(bob.scalar, alice.publicKey, sharedB);
        check("Alice and Bob got the same Shared Secret", okA && okB && ctCompareBytes(sharedA, sharedB, 32) == 1);
    }

    std::printf("\nResult: %s\n", g_failed == 0 ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
    return g_failed == 0 ? 0 : 1;
}
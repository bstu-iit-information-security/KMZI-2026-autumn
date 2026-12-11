#include <boost/multiprecision/cpp_int.hpp>

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <random>
#include <string>

using boost::multiprecision::cpp_int;

namespace {

const char* HEX_P = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
const char* HEX_A = "0";
const char* HEX_B = "7";
const char* HEX_Q = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const char* HEX_GX = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const char* HEX_GY = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

cpp_int from_hex(const char* s) {
    cpp_int value = 0;
    for (const char* p = s; *p; ++p) {
        char c = *p;
        unsigned digit = (c >= '0' && c <= '9') ? unsigned(c - '0')
                       : (c >= 'a' && c <= 'f') ? unsigned(c - 'a' + 10)
                       : unsigned(c - 'A' + 10);
        value <<= 4;
        value |= digit;
    }
    return value;
}

std::string to_hex(const cpp_int& value, std::size_t bytes = 32) {
    cpp_int x = value;
    std::string out;
    for (std::size_t i = 0; i < bytes; ++i) {
        unsigned byte = unsigned((x & 0xFF).convert_to<unsigned>());
        static const char* digits = "0123456789abcdef";
        out.insert(out.begin(), digits[byte >> 4]);
        out.insert(out.begin() + 1, digits[byte & 0x0F]);
        x >>= 8;
    }
    return out;
}

class Field {
public:
    Field(cpp_int p, cpp_int a) : p_(std::move(p)), a_(std::move(a)) {}

    cpp_int add(const cpp_int& x, const cpp_int& y) const {
        cpp_int r = x + y;
        return r >= p_ ? r - p_ : r;
    }

    cpp_int sub(const cpp_int& x, const cpp_int& y) const {
        if (x >= y) {
            return cpp_int(x - y);
        }
        return cpp_int(x + p_ - y);
    }

    cpp_int mul(const cpp_int& x, const cpp_int& y) const {
        return (x * y) % p_;
    }

    cpp_int inverse(const cpp_int& x) const {
        return pow_mod(x, p_ - 2);
    }

    cpp_int pow_mod(const cpp_int& base, cpp_int exp) const {
        cpp_int result = 1;
        cpp_int b = base % p_;
        for (int i = int(boost::multiprecision::msb(exp)); i >= 0; --i) {
            result = mul(result, result);
            if (boost::multiprecision::bit_test(exp, unsigned(i))) {
                result = mul(result, b);
            }
        }
        return result;
    }

    cpp_int select(const cpp_int& mask, const cpp_int& when_true, const cpp_int& when_false) const {
        return (when_true & mask) | (when_false & ~mask);
    }

    cpp_int mask_of(unsigned flag) const {
        return cpp_int(0) - cpp_int(flag & 1u);
    }

    unsigned is_zero(const cpp_int& x) const {
        cpp_int v = x;
        std::uint64_t acc = 0;
        for (int i = 0; i < 32; ++i) {
            acc |= (v & 0xFF).convert_to<std::uint64_t>();
            v >>= 8;
        }
        std::uint64_t nonzero = ((acc | (0ULL - acc)) >> 63) & 1ULL;
        return unsigned(1ULL - nonzero);
    }

    const cpp_int& p() const { return p_; }
    const cpp_int& a() const { return a_; }

private:
    cpp_int p_;
    cpp_int a_;
};

struct Point {
    cpp_int x = 0;
    cpp_int y = 0;
    unsigned infinity = 1;
};

class Curve {
public:
    Curve() : field_(from_hex(HEX_P), from_hex(HEX_A)), p_(from_hex(HEX_P)),
              a_(from_hex(HEX_A)), b_(from_hex(HEX_B)), q_(from_hex(HEX_Q)),
              g_{from_hex(HEX_GX), from_hex(HEX_GY), 0} {}

    Point add(const Point& P, const Point& Q) const {
        const cpp_int dx = field_.sub(Q.x, P.x);
        const cpp_int dy = field_.sub(Q.y, P.y);
        const unsigned dx_zero = field_.is_zero(dx);
        const unsigned dy_zero = field_.is_zero(dy);

        const cpp_int s_add = field_.mul(dy, field_.inverse(dx));
        const cpp_int s_dbl = field_.mul(
            field_.add(field_.mul(3, field_.mul(P.x, P.x)), a_),
            field_.inverse(field_.mul(2, P.y)));
        const cpp_int s = field_.select(field_.mask_of(dx_zero), s_dbl, s_add);

        const cpp_int x3 = field_.sub(field_.sub(field_.mul(s, s), P.x), Q.x);
        const cpp_int y3 = field_.sub(field_.mul(s, field_.sub(P.x, x3)), P.y);

        const unsigned opposite = dx_zero & (1u - dy_zero);
        const unsigned mask_p = P.infinity & 1u;
        const unsigned mask_q = Q.infinity & 1u;

        Point R;
        R.x = field_.select(field_.mask_of(mask_p), Q.x, x3);
        R.y = field_.select(field_.mask_of(mask_p), Q.y, y3);
        R.x = field_.select(field_.mask_of(mask_q), P.x, R.x);
        R.y = field_.select(field_.mask_of(mask_q), P.y, R.y);
        R.infinity = (mask_p & mask_q) |
                     (opposite & (1u - mask_p) & (1u - mask_q));
        return R;
    }

    Point dbl(const Point& P) const {
        const unsigned inf = (P.infinity & 1u) | field_.is_zero(P.y);
        const cpp_int s = field_.mul(
            field_.add(field_.mul(3, field_.mul(P.x, P.x)), a_),
            field_.inverse(field_.mul(2, P.y)));
        const cpp_int x3 = field_.sub(field_.mul(s, s), field_.mul(2, P.x));
        const cpp_int y3 = field_.sub(field_.mul(s, field_.sub(P.x, x3)), P.y);

        const cpp_int mask = field_.mask_of(inf);
        Point R;
        R.x = x3 & ~mask;
        R.y = y3 & ~mask;
        R.infinity = inf;
        return R;
    }

    static void cswap(Point& P, Point& Q, unsigned bit) {
        cpp_int mask = cpp_int(0) - cpp_int(bit & 1u);
        cpp_int dx = (P.x ^ Q.x) & mask;
        cpp_int dy = (P.y ^ Q.y) & mask;
        P.x ^= dx;
        Q.x ^= dx;
        P.y ^= dy;
        Q.y ^= dy;
        unsigned inf = ((P.infinity ^ Q.infinity) & (bit & 1u));
        P.infinity ^= inf;
        Q.infinity ^= inf;
    }

    Point mul(const cpp_int& k, const Point& P) const {
        Point r0;
        Point r1 = P;
        for (int i = 255; i >= 0; --i) {
            const unsigned b = unsigned((k >> i) & 1);
            cswap(r0, r1, b);
            r1 = add(r0, r1);
            r0 = dbl(r0);
            cswap(r0, r1, b);
        }
        return r0;
    }

    bool on_curve(const Point& P) const {
        if (P.infinity) {
            return true;
        }
        const cpp_int left = field_.mul(P.y, P.y);
        const cpp_int right = field_.add(field_.add(field_.mul(P.x, field_.mul(P.x, P.x)),
                                                     field_.mul(a_, P.x)), b_);
        return left == right;
    }

    const Point& generator() const { return g_; }
    const cpp_int& order() const { return q_; }
    const cpp_int& modulus() const { return p_; }
    const cpp_int& coeff_a() const { return a_; }

private:
    Field field_;
    cpp_int p_;
    cpp_int a_;
    cpp_int b_;
    cpp_int q_;
    Point g_;
};

cpp_int random_scalar(const cpp_int& q, std::mt19937_64& rng) {
    cpp_int x = 0;
    for (int i = 0; i < 4; ++i) {
        x <<= 64;
        x |= rng();
    }
    return (x % (q - 1)) + 1;
}

struct Signature {
    cpp_int r;
    cpp_int s;
};

Signature sign(const Curve& curve, const cpp_int& d, const cpp_int& e_in,
               std::mt19937_64& rng) {
    const cpp_int& q = curve.order();
    const cpp_int e = e_in % q;
    for (;;) {
        const cpp_int k = random_scalar(q, rng);
        const Point C = curve.mul(k, curve.generator());
        const cpp_int r = C.x % q;
        if (r == 0) {
            continue;
        }
        const cpp_int s = (r * d + k * e) % q;
        if (s != 0) {
            return {r, s};
        }
    }
}

bool verify(const Curve& curve, const Point& Q, const cpp_int& e_in,
            const Signature& sig) {
    const cpp_int& q = curve.order();
    if (sig.r <= 0 || sig.r >= q || sig.s <= 0 || sig.s >= q) {
        return false;
    }
    const cpp_int e = e_in % q;
    if (e == 0) {
        return false;
    }
    const cpp_int e_inv = [&] {
        cpp_int base = e;
        cpp_int result = 1;
        cpp_int exp = q - 2;
        while (exp > 0) {
            if ((exp & 1) != 0) {
                result = (result * base) % q;
            }
            base = (base * base) % q;
            exp >>= 1;
        }
        return result;
    }();

    const cpp_int z1 = (sig.s * e_inv) % q;
    const cpp_int z2 = (q - (sig.r * e_inv) % q) % q;

    const Point C = curve.add(curve.mul(z1, curve.generator()), curve.mul(z2, Q));
    if (C.infinity) {
        return false;
    }
    return (C.x % q) == sig.r;
}

}  // namespace

int main() {
    Curve curve;
    const cpp_int& q = curve.order();
    Point G = curve.generator();

    std::cout << "Variant 1: STB 34.101.45, affine, Montgomery ladder\n";
    std::cout << "Curve: secp256k1\n";
    std::cout << "G on curve: " << (curve.on_curve(G) ? "yes" : "no") << "\n\n";
    if (!curve.on_curve(G)) {
        return 1;
    }

    std::mt19937_64 rng(0x4B4D5A4933u);
    const cpp_int dA = random_scalar(q, rng);
    const cpp_int dB = random_scalar(q, rng);
    const Point QA = curve.mul(dA, G);
    const Point QB = curve.mul(dB, G);

    const cpp_int sharedA = curve.mul(dA, QB).x;
    const cpp_int sharedB = curve.mul(dB, QA).x;

    std::cout << "=== ECDH ===\n";
    std::cout << "dA  = " << to_hex(dA) << "\n";
    std::cout << "QAx = " << to_hex(QA.x) << "\n";
    std::cout << "QAy = " << to_hex(QA.y) << "\n";
    std::cout << "dB  = " << to_hex(dB) << "\n";
    std::cout << "QBx = " << to_hex(QB.x) << "\n";
    std::cout << "QBy = " << to_hex(QB.y) << "\n";
    std::cout << "KA  = " << to_hex(sharedA) << "\n";
    std::cout << "KB  = " << to_hex(sharedB) << "\n";
    std::cout << "match: " << (sharedA == sharedB ? "yes" : "NO") << "\n\n";

    const cpp_int e = from_hex(
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89") % q;
    const Signature sig = sign(curve, dA, e, rng);
    const bool ok = verify(curve, QA, e, sig);
    Signature bad = sig;
    bad.s = (bad.s + 1) % q;
    const bool bad_ok = verify(curve, QA, e, bad);

    std::cout << "=== STB 34.101.45 signature ===\n";
    std::cout << "e   = " << to_hex(e) << "\n";
    std::cout << "r   = " << to_hex(sig.r) << "\n";
    std::cout << "s   = " << to_hex(sig.s) << "\n";
    std::cout << "verify: " << (ok ? "OK" : "FAIL") << "\n";
    std::cout << "tampered s: " << (bad_ok ? "OK (bad)" : "REJECTED") << "\n";

    return (sharedA == sharedB && ok && !bad_ok) ? 0 : 1;
}

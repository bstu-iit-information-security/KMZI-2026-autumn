#include "curve.hpp"
#include <stdexcept>

namespace lab {
Word nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    throw std::invalid_argument("Допускаются только символы Hex");
}

UInt hex(std::string_view text) {
    if (text.empty() || text.size() > 64)
        throw std::invalid_argument("Для целого нужно от 1 до 64 цифр Hex");
    UInt x{};
    for (unsigned i = 0; i < text.size(); ++i)
        x[i / 8] |= nibble(text[text.size() - 1 - i]) << (4 * (i % 8));
    return x;
}

Word bit(const UInt& x, unsigned pos) {
    return (x[pos / 32] >> (pos % 32)) & 1u;
}

Word zero(const UInt& x) {
    Word acc = 0;
    for (Word w : x) acc |= w;
    return 1u ^ ((acc | (0u - acc)) >> 31);
}

Word equal(const UInt& a, const UInt& b) {
    UInt diff{};
    for (unsigned i = 0; i < 8; ++i) diff[i] = a[i] ^ b[i];
    return zero(diff);
}

UInt choose(const UInt& a, const UInt& b, Word take_b) {
    const Word mask = 0u - take_b;
    UInt out{};
    for (unsigned i = 0; i < 8; ++i) out[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
    return out;
}

// Старший бит разности в 64-битном слове равен заёму из следующего слова.
static Word subtract(const UInt& a, const UInt& b, UInt& out) {
    Word borrow = 0;
    for (unsigned i = 0; i < 8; ++i) {
        const Wide d = Wide(a[i]) - b[i] - borrow;
        out[i] = Word(d);
        borrow = Word(d >> 63);
    }
    return borrow;
}

Word less(const UInt& a, const UInt& b) {
    UInt out{};
    return subtract(a, b, out);
}

Modulus::Modulus(UInt modulus) : n(modulus), factor_(1), rr_{1} {
    // Пять уточнений Ньютона дают n[0]^(-1) по модулю 2^32.
    for (unsigned i = 0; i < 5; ++i) factor_ *= 2u - n[0] * factor_;
    factor_ = 0u - factor_;
    for (unsigned i = 0; i < 512; ++i) rr_ = add(rr_, rr_);
}

UInt Modulus::finish(const UInt& low, Word high) const {
    // Вход меньше 2n. Достаточно одного пробного вычитания.
    UInt diff{};
    Word borrow = subtract(low, n, diff);
    return choose(low, diff, high | (borrow ^ 1u));
}

UInt Modulus::reduce(const UInt& a) const { return finish(a, 0); }

UInt Modulus::add(const UInt& a, const UInt& b) const {
    Wide carry = 0;
    UInt out{};
    for (unsigned i = 0; i < 8; ++i) {
        carry += Wide(a[i]) + b[i];
        out[i] = Word(carry);
        carry >>= 32;
    }
    return finish(out, Word(carry));
}

UInt Modulus::sub(const UInt& a, const UInt& b) const {
    UInt diff{};
    const Word mask = 0u - subtract(a, b, diff);
    Wide carry = 0;
    for (unsigned i = 0; i < 8; ++i) {
        carry += Wide(diff[i]) + (n[i] & mask);
        diff[i] = Word(carry);
        carry >>= 32;
    }
    return diff;
}

UInt Modulus::mul(const UInt& a, const UInt& b) const {
    std::array<Word, 17> t{};
    for (unsigned i = 0; i < 8; ++i) {
        Wide carry = 0;
        for (unsigned j = 0; j < 8; ++j) {
            carry += Wide(a[i]) * b[j] + t[i + j];
            t[i + j] = Word(carry);
            carry >>= 32;
        }
        t[i + 8] = Word(carry);
    }
    // REDC. На шаге i добавляем такое кратное n, что слово t[i] обнуляется.
    for (unsigned i = 0; i < 8; ++i) {
        const Word m = t[i] * factor_;
        Wide carry = 0;
        for (unsigned j = 0; j < 8; ++j) {
            carry += Wide(m) * n[j] + t[i + j];
            t[i + j] = Word(carry);
            carry >>= 32;
        }
        for (unsigned j = i + 8; j < t.size(); ++j) {
            carry += t[j];
            t[j] = Word(carry);
            carry >>= 32;
        }
    }
    UInt low{};
    for (unsigned i = 0; i < 8; ++i) low[i] = t[i + 8];
    return finish(low, t[16]);
}

UInt Modulus::encode(const UInt& x) const { return mul(x, rr_); }
UInt Modulus::decode(const UInt& x) const { return mul(x, UInt{1}); }

UInt Modulus::inverse(const UInt& a) const {
    UInt exp = sub(n, UInt{2});
    UInt result = encode(UInt{1});
    for (int i = 255; i >= 0; --i) {
        result = mul(result, result);
        result = choose(result, mul(result, a), bit(exp, i));
    }
    return result;
}

// ГОСТ Р 34.10-2012, контрольный пример, RFC 7091, раздел 7.1.
const Modulus field(hex("8000000000000000000000000000000000000000000000000000000000000431"));
const Modulus order(hex("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3"));
static const UInt one = field.encode(UInt{1});
static const UInt a = field.encode(hex("7"));
static const UInt b = field.encode(hex("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E"));
static const Point base{
    field.encode(hex("2")),
    field.encode(hex("08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8")),
    one
};

Point generator() { return base; }
Point infinity() { return {one, one, UInt{}}; }

static Point select_point(const Point& p, const Point& q, Word flag) {
    return {choose(p.x, q.x, flag), choose(p.y, q.y, flag), choose(p.z, q.z, flag)};
}

Point project(const Affine& p) {
    return select_point({field.encode(p.x), field.encode(p.y), one}, infinity(), p.infinity);
}

Affine affine(const Point& p) {
    const Word inf = zero(p.z);
    const UInt iz = field.inverse(choose(p.z, one, inf));
    const UInt iz2 = field.mul(iz, iz);
    const UInt x = field.decode(field.mul(p.x, iz2));
    const UInt y = field.decode(field.mul(p.y, field.mul(iz2, iz)));
    return {choose(x, UInt{}, inf), choose(y, UInt{}, inf), inf};
}

static UInt sq(const UInt& x) { return field.mul(x, x); }
static UInt twice_field(const UInt& x) { return field.add(x, x); }

Point twice(const Point& p) {
    const UInt y2 = sq(p.y), x2 = sq(p.x);
    const UInt s = twice_field(twice_field(field.mul(p.x, y2)));
    const UInt m = field.add(field.add(x2, twice_field(x2)), field.mul(a, sq(sq(p.z))));
    const UInt x = field.sub(sq(m), twice_field(s));
    const UInt y = field.sub(field.mul(m, field.sub(s, x)),
                             twice_field(twice_field(twice_field(sq(y2)))));
    const UInt z = twice_field(field.mul(p.y, p.z));
    return select_point({x, y, z}, infinity(), zero(z));
}

Step twice_and_sum(const Point& p, const Point& q) {
    const Point dbl = twice(p);
    const UInt z1 = sq(p.z), z2 = sq(q.z);
    const UInt u1 = field.mul(p.x, z2), u2 = field.mul(q.x, z1);
    const UInt s1 = field.mul(p.y, field.mul(q.z, z2));
    const UInt s2 = field.mul(q.y, field.mul(p.z, z1));
    const UInt h = field.sub(u2, u1), r = field.sub(s2, s1);
    const UInt h2 = sq(h), h3 = field.mul(h, h2), v = field.mul(u1, h2);
    const UInt x = field.sub(field.sub(sq(r), h3), twice_field(v));
    const UInt y = field.sub(field.mul(r, field.sub(v, x)), field.mul(s1, h3));
    const UInt z = field.mul(h, field.mul(p.z, q.z));
    // H = 0: у равных точек R = 0, у противоположных R != 0.
    Point sum = select_point({x, y, z}, select_point(infinity(), dbl, zero(r)), zero(h));
    sum = select_point(sum, q, zero(p.z));
    sum = select_point(sum, p, zero(q.z));
    return {dbl, sum};
}

Point add(const Point& p, const Point& q) { return twice_and_sum(p, q).sum; }

Point multiply(const UInt& scalar, const Point& p) {
    Point result = infinity();
    for (int i = 255; i >= 0; --i) {
        result = twice(result);
        if (bit(scalar, i)) result = add(result, p);
    }
    return result;
}

bool valid_public(const Affine& p) {
    if (p.infinity || !less(p.x, field.n) || !less(p.y, field.n)) return false;
    const Point q = project(p);
    const UInt rhs = field.add(field.mul(field.add(sq(q.x), a), q.x), b);
    return equal(sq(q.y), rhs) && zero(multiply(order.n, q).z);
}

bool nonsingular() {
    const UInt a3 = field.mul(a, sq(a));
    return !zero(field.add(twice_field(twice_field(a3)), field.mul(field.encode(UInt{27}), sq(b))));
}
} // namespace lab

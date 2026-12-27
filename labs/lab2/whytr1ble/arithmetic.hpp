#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace lab {
using Word = std::uint64_t;
using Double = __uint128_t;

// Младшее слово идёт первым. Длина задаётся во время компиляции.
template<std::size_t W>
using UInt = std::array<Word, W>;

using Half = UInt<16>;
using Full = UInt<32>;

template<std::size_t W>
UInt<W> from_bytes(const std::array<std::uint8_t, 8 * W>& in) noexcept {
    UInt<W> x{};
    for (std::size_t i = 0; i < in.size(); ++i)
        x[i / 8] |= Word(in[in.size() - 1 - i]) << (8 * (i % 8));
    return x;
}

template<std::size_t W>
std::array<std::uint8_t, 8 * W> to_bytes(const UInt<W>& x) noexcept {
    std::array<std::uint8_t, 8 * W> out{};
    for (std::size_t i = 0; i < out.size(); ++i)
        out[out.size() - 1 - i] = std::uint8_t(x[i / 8] >> (8 * (i % 8)));
    return out;
}

// Результат по модулю 2^(64W). Возвращается перенос или заём.
// Допускается совпадение out с одним из аргументов.
template<std::size_t W>
Word add(const UInt<W>& a, const UInt<W>& b, UInt<W>& out) noexcept {
    Word carry = 0;
    for (std::size_t i = 0; i < W; ++i) {
        const Double v = Double(a[i]) + b[i] + carry;
        out[i] = Word(v);
        carry = Word(v >> 64);
    }
    return carry;
}

template<std::size_t W>
Word sub(const UInt<W>& a, const UInt<W>& b, UInt<W>& out) noexcept {
    Word borrow = 0;
    for (std::size_t i = 0; i < W; ++i) {
        const Double v = Double(a[i]) - b[i] - borrow;
        out[i] = Word(v);
        borrow = Word(v >> 127);
    }
    return borrow;
}

template<std::size_t W>
UInt<W> select_words(const UInt<W>& a, const UInt<W>& b, Word choose_b) noexcept {
    const Word mask = Word(0) - choose_b;
    UInt<W> out{};
    for (std::size_t i = 0; i < W; ++i)
        out[i] = a[i] ^ ((a[i] ^ b[i]) & mask);
    return out;
}

// 0 <= (high * R + low) < 2m, R = 2^(64W).
template<std::size_t W>
UInt<W> reduce_once(const UInt<W>& low, Word high, const UInt<W>& m) noexcept {
    UInt<W> diff{};
    const Word borrow = sub(low, m, diff);
    return select_words(low, diff, high | (borrow ^ 1));
}

// Один шаг двоичного деления. Начальное условие: x < m.
template<std::size_t W>
UInt<W> append_bit(UInt<W> x, Word bit, const UInt<W>& m) noexcept {
    for (std::size_t i = 0; i < W; ++i) {
        const Word carry = x[i] >> 63;
        x[i] = (x[i] << 1) | bit;
        bit = carry;
    }
    return reduce_once(x, bit, m);
}

template<std::size_t A, std::size_t W>
UInt<W> remainder(const UInt<A>& a, const UInt<W>& m) noexcept {
    UInt<W> r{};
    for (std::size_t i = 64 * A; i-- > 0;)
        r = append_bit(r, (a[i / 64] >> (i % 64)) & 1, m);
    return r;
}

template<std::size_t W>
UInt<2 * W> product(const UInt<W>& a, const UInt<W>& b) noexcept {
    UInt<2 * W> t{};
    for (std::size_t i = 0; i < W; ++i) {
        Word carry = 0;
        for (std::size_t j = 0; j < W; ++j) {
            const Double v = Double(a[i]) * b[j] + t[i + j] + carry;
            t[i + j] = Word(v);
            carry = Word(v >> 64);
        }
        t[i + W] = carry;
    }
    return t;
}

template<std::size_t W>
void cswap(UInt<W>& a, UInt<W>& b, Word bit) noexcept {
    const Word mask = Word(0) - bit;
    for (std::size_t i = 0; i < W; ++i) {
        const Word delta = (a[i] ^ b[i]) & mask;
        a[i] ^= delta;
        b[i] ^= delta;
    }
}

// Контекст REDC для нечётного модуля m > 1. Внутреннее представление xR mod m.
template<std::size_t W>
class Montgomery {
    using Int = UInt<W>;
    Int m_, one_{1}, rr_{};
    Word neg_inv_{};

public:
    explicit Montgomery(const Int& m) : m_(m) {
        if ((m[0] & 1) == 0 || m == Int{1})
            throw std::invalid_argument("Нужен нечётный модуль больше единицы");
        // Шесть шагов Ньютона удваивают точность с 1 до 64 бит.
        Word inv = 1;
        for (unsigned i = 0; i < 6; ++i) inv *= 2 - m[0] * inv;
        neg_inv_ = Word(0) - inv;
        for (std::size_t i = 0; i < 64 * W; ++i)
            one_ = append_bit(one_, 0, m_);
        rr_ = one_;
        for (std::size_t i = 0; i < 64 * W; ++i)
            rr_ = append_bit(rr_, 0, m_);
    }

    // a,b < m. На каждом шаге добавляем кратное m так, что t[i] обнуляется.
    // Бит за верхней границей текущей строки учитывается в следующей строке.
    Int mul(const Int& a, const Int& b) const noexcept {
        auto t = product(a, b);
        Word high = 0;
        for (std::size_t i = 0; i < W; ++i) {
            const Word factor = t[i] * neg_inv_;
            Word carry = 0;
            for (std::size_t j = 0; j < W; ++j) {
                const Double v = Double(factor) * m_[j] + t[i + j] + carry;
                t[i + j] = Word(v);
                carry = Word(v >> 64);
            }
            const Double v = Double(t[i + W]) + carry + high;
            t[i + W] = Word(v);
            high = Word(v >> 64);
        }
        Int low{};
        for (std::size_t i = 0; i < W; ++i) low[i] = t[i + W];
        return reduce_once(low, high, m_);
    }

    Int times(const Int& a, const Int& b) const noexcept {
        return mul(mul(a, rr_), b);
    }

    // Вход: base < m. Bits задаётся при компиляции; секретные показатели
    // обрабатываются на всей ширине, включая нули слева.
    template<std::size_t Bits = 64 * W>
    Int ladder(const Int& base, const Int& exponent) const noexcept {
        static_assert(Bits > 0 && Bits <= 64 * W);
        Int r0 = one_, r1 = mul(base, rr_);
        for (std::size_t i = Bits; i-- > 0;) {
            const Word bit = (exponent[i / 64] >> (i % 64)) & 1;
            cswap(r0, r1, bit);
            r1 = mul(r0, r1);
            r0 = mul(r0, r0);
            cswap(r0, r1, bit);
        }
        return mul(r0, Int{1});
    }
};

// Ниже — только генерация ключей, переменное время допустимо для этого модуля.
template<std::size_t W>
std::size_t bit_length(const UInt<W>& x) noexcept {
    for (std::size_t i = W; i-- > 0;)
        if (x[i]) return 64 * (i + 1) - std::size_t(__builtin_clzll(x[i]));
    return 0;
}

template<std::size_t W>
void shift_right(UInt<W>& a) noexcept {
    Word carry = 0;
    for (std::size_t i = W; i-- > 0;) {
        const Word high = a[i] << 63;
        a[i] = (a[i] >> 1) | carry;
        carry = high;
    }
}

// Деление с остатком для Евклида. Остаток возвращается в a.
template<std::size_t W>
UInt<W> divide(UInt<W>& a, UInt<W> b) {
    const auto na = bit_length(a), nb = bit_length(b);
    if (!nb) throw std::domain_error("Деление на ноль");
    UInt<W> q{}, diff{};
    if (na < nb) return q;
    for (std::size_t i = 0; i < na - nb; ++i) add(b, b, b);
    for (std::size_t i = na - nb + 1; i-- > 0;) {
        if (!sub(a, b, diff)) {
            a = diff;
            q[i / 64] |= Word(1) << (i % 64);
        }
        shift_right(b);
    }
    return q;
}

template<std::size_t W>
struct Bezout {
    UInt<W> gcd, coefficient; // a * coefficient = gcd(a,m) mod m
};

// Расширенный Евклид. Для 0 < a < m коэффициенты при a чередуют знаки,
// их абсолютные значения не больше m/gcd. Нужен только один столбец.
template<std::size_t W>
Bezout<W> extended_gcd(UInt<W> a, const UInt<W>& m) {
    UInt<W> r = m, prev{}, cur{1}, tmp{};
    if (a == UInt<W>{} || !sub(a, m, tmp))
        throw std::invalid_argument("Для Евклида нужно 0 < a < m");
    bool negative = true; // условный знак нулевого начального коэффициента
    while (a != UInt<W>{}) {
        const auto quotient = divide(r, a);
        const auto wide = product(quotient, cur);
        for (std::size_t i = 0; i < W; ++i) tmp[i] = wide[i];
        add(tmp, prev, tmp);
        prev = cur;
        cur = tmp;
        negative = !negative;
        const auto rem = r;
        r = a;
        a = rem;
    }
    if (negative) sub(m, prev, prev);
    return {r, prev};
}

template<std::size_t W>
UInt<W> inverse(const UInt<W>& a, const UInt<W>& m) {
    const auto t = extended_gcd(a, m);
    if (t.gcd != UInt<W>{1}) throw std::domain_error("Нет обратного элемента");
    return t.coefficient;
}
} // namespace lab

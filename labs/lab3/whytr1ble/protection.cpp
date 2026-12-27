#include "protection.hpp"
#include <cerrno>
#include <stdexcept>
#include <sys/random.h>

namespace lab {
namespace {
template<class T> void clear(T& object) {
    auto* bytes = reinterpret_cast<volatile unsigned char*>(&object);
    for (std::size_t i = 0; i < sizeof object; ++i) bytes[i] = 0;
}

template<class T> struct Scratch {
    T data{};
    ~Scratch() { clear(data); }
};

void random_bytes(void* dest, std::size_t left) {
    auto* out = static_cast<unsigned char*>(dest);
    while (left != 0) {
        const auto count = getrandom(out, left, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::runtime_error("Ошибка Linux getrandom");
        left -= static_cast<std::size_t>(count);
        out += count;
    }
}

using Blind = std::array<Word, 4>;
using Extended = std::array<Word, 12>;

// Сумма вычисляется целиком, без приведения по q и без потери старших битов.
void blind(Extended& out, const UInt& d, const Blind& rho) {
    for (unsigned j = 0; j < 8; ++j) out[j] = d[j];
    for (unsigned i = 0; i < 4; ++i) {
        Wide carry = 0;
        for (unsigned j = 0; j < 8; ++j) {
            carry += Wide(rho[i]) * order.n[j] + out[i + j];
            out[i + j] = Word(carry);
            carry >>= 32;
        }
        out[i + 8] = Word(carry);
    }
}

void cswap(Point& a, Point& b, Word flag) {
    const Word mask = 0u - flag;
    auto exchange = [mask](UInt& x, UInt& y) {
        for (unsigned i = 0; i < 8; ++i) {
            const Word delta = (x[i] ^ y[i]) & mask;
            x[i] ^= delta;
            y[i] ^= delta;
        }
    };
    exchange(a.x, b.x);
    exchange(a.y, b.y);
    exchange(a.z, b.z);
}
} // namespace

Word scalar_ok(const UInt& x) {
    return (zero(x) ^ 1u) & less(x, order.n);
}

Secret::Secret() {
    // Выбор первого допустимого значения из 128 независимых кандидатов.
    Scratch<std::array<Word, 128 * 8>> pool;
    random_bytes(pool.data.data(), pool.data.size() * sizeof(Word));
    Scratch<UInt> candidate;
    Word found = 0;
    for (unsigned i = 0; i < 128; ++i) {
        for (unsigned j = 0; j < 8; ++j) candidate.data[j] = pool.data[i * 8 + j];
        const Word take = scalar_ok(candidate.data) & (found ^ 1u);
        value_ = choose(value_, candidate.data, take);
        found |= take;
    }
    if (!found) throw std::runtime_error("Не удалось получить скаляр");
}
Secret::~Secret() { clear(value_); }

Point secure_multiply(const UInt& d, const Point& p) {
    Scratch<Blind> rho;
    random_bytes(rho.data.data(), rho.data.size() * sizeof(Word));
    rho.data[3] |= 0x80000000u;  // 127 независимых битов, множитель точно ненулевой.
    Scratch<Extended> scalar;
    blind(scalar.data, d, rho.data);
    Point r0 = infinity(), r1 = p;
    for (int i = 383; i >= 0; --i) {
        const Word b = (scalar.data[i / 32] >> (i % 32)) & 1u;
        cswap(r0, r1, b);
        const Step next = twice_and_sum(r0, r1);
        r0 = next.twice;
        r1 = next.sum;
        cswap(r0, r1, b);
    }
    clear(r1);
    return r0;
}
} // namespace lab

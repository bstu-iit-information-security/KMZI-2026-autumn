#include "ct.hpp"

namespace ct {

uint64_t ct_is_zero_u64(uint64_t x) {
    x |= x >> 32;
    x |= x >> 16;
    x |= x >> 8;
    x |= x >> 4;
    x |= x >> 2;
    x |= x >> 1;
    return (x & 1u) ^ 1u;
}

uint64_t ct_eq_u64(uint64_t a, uint64_t b) { return ct_is_zero_u64(a ^ b); }

uint64_t ct_lt_u256(const U256& a, const U256& b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        const unsigned __int128 s =
            static_cast<unsigned __int128>(a.w[i]) - b.w[i] - borrow;
        borrow = static_cast<uint64_t>(s >> 64) & 1u;
    }
    return borrow;
}

uint64_t ct_equal_u256(const U256& a, const U256& b) {
    const uint64_t diff = (a.w[0] ^ b.w[0]) | (a.w[1] ^ b.w[1]) | (a.w[2] ^ b.w[2]) |
                          (a.w[3] ^ b.w[3]);
    return ct_is_zero_u64(diff);
}

bool ct_equal_bytes(const uint8_t* a, const uint8_t* b, std::size_t n) {
    uint32_t diff = 0;
    for (std::size_t i = 0; i < n; ++i) {
        diff |= static_cast<uint32_t>(a[i] ^ b[i]);
    }
    return ct_is_zero_u64(diff) != 0;
}

U256 ct_select_u256(const U256& a, const U256& b, uint64_t bit) {
    return u256::select(a, b, bit);
}

PointJac ct_select_point(const PointJac& a, const PointJac& b, uint64_t bit) {
    return PointJac{ct_select_u256(a.x, b.x, bit), ct_select_u256(a.y, b.y, bit),
                    ct_select_u256(a.z, b.z, bit)};
}

void build_window_table(const Curve& curve, const PointJac& p, PointJac table[kTableSize]) {
    table[0] = ec_infinity(curve);
    table[1] = p;
    for (int i = 2; i < kTableSize; ++i) {
        table[i] = ec_add(curve, table[i - 1], p);
    }
}

PointJac ct_lookup(const PointJac table[kTableSize], unsigned index) {
    PointJac out;
    u256::zero(out.x);
    u256::zero(out.y);
    u256::zero(out.z);

    // Просматриваются ВСЕ элементы таблицы. Индекс не используется как
    // адрес памяти, поэтому кэш-линии загружаются одинаково при любом digit.
    for (int i = 0; i < kTableSize; ++i) {
        const uint64_t mask = 0 - ct_eq_u64(static_cast<uint64_t>(i), index);
        for (int j = 0; j < 4; ++j) {
            out.x.w[j] |= table[i].x.w[j] & mask;
            out.y.w[j] |= table[i].y.w[j] & mask;
            out.z.w[j] |= table[i].z.w[j] & mask;
        }
    }
    return out;
}

PointJac fixed_window_mul(const Curve& curve, const PointJac& p, const U256& d) {
    PointJac table[kTableSize];
    build_window_table(curve, p, table);

    PointJac r = ec_infinity(curve);
    // Обрабатываем ровно kWindowCount окон, включая ведущие нули. Число
    // удвоений (kWindowBits на окно) и сложений (одно на окно) постоянно.
    for (int window = kWindowCount - 1; window >= 0; --window) {
        for (int i = 0; i < kWindowBits; ++i) {
            r = ec_double(curve, r);
        }
        const unsigned digit =
            static_cast<unsigned>((d.w[window / 16] >> ((window % 16) * 4)) & 0xFu);
        const PointJac addend = ct_lookup(table, digit);
        r = ec_add(curve, r, addend);
    }
    return r;
}

PointJac secure_mul(const Curve& curve, const PointJac& p, const U256& d) {
    return fixed_window_mul(curve, p, d);
}

}  // namespace ct

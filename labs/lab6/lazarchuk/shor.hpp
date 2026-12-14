// Схема определения порядка (оценка фазы) и постобработка
#pragma once
#include "qsim.hpp"

inline int powmod(long long a, long long e, int N) {
    long long r = 1;
    for (a %= N; e; e >>= 1, a = a * a % N) if (e & 1) r = r * a % N;
    return r;
}
inline int bit_len(int N) {                            // n = ceil(log2 N)
    int n = 0;
    while ((1 << n) < N) ++n;
    return n;
}
inline void inverse_qft(Circuit& c, int m) {
    for (int i = 0; i < m / 2; ++i) { c.cx(i, m - 1 - i); c.cx(m - 1 - i, i); c.cx(i, m - 1 - i); }
    for (int j = 0; j < m; ++j) {
        for (int k = 0; k < j; ++k) c.cp(-PI / (1 << (j - k)), k, j);
        c.h(j);
    }
}
// управляющие кубиты 0..m-1, целевой регистр m..m+n-1
inline Circuit order_circuit(int N, int a, int m) {
    const int n = bit_len(N);
    Circuit c(m + n);
    std::vector<int> reg(n);
    std::iota(reg.begin(), reg.end(), m);
    c.x(m);                                            // целевой регистр = |1>
    for (int k = 0; k < m; ++k) c.h(k);
    long long b = a % N;
    for (int k = 0; k < m; ++k, b = b * b % N)
        if (b != 1) c.mul(k, reg, b, N);
    inverse_qft(c, m);
    return c;
}
// Знаменатель Fraction(y, 2^m).limit_denominator(N)
inline long long limit_denominator(long long num, long long den, long long mx) {
    long long g = std::gcd(num, den);
    num /= g; den /= g;
    if (den <= mx) return den;
    long long p0 = 0, q0 = 1, p1 = 1, q1 = 0, n = num, d = den;
    while (true) {
        long long a = n / d, q2 = q0 + a * q1;
        if (q2 > mx) break;
        long long p2 = p0 + a * p1;
        p0 = p1; q0 = q1; p1 = p2; q1 = q2;
        long long r = n - a * d; n = d; d = r;
    }
    long long k = (mx - q0) / q1;
    return 2 * d * (q0 + k * q1) <= den ? q1 : q0 + k * q1;
}
// Кандидат r из измерения y; 0 - измерение не засчитано
inline int candidate(int y, int m, int N, int a) {
    long long r = limit_denominator(y, 1LL << m, N);
    return r > 1 && powmod(a, r, N) == 1 ? r : 0;
}
inline double accepted(const std::vector<int>& ys, int m, int N, int a) {
    return std::count_if(ys.begin(), ys.end(), [&](int y) { return candidate(y, m, N, a) > 0; }) / double(ys.size());
}
inline int order_classic(int a, int N) {
    int r = 1;
    for (long long x = a % N; x != 1; x = x * a % N) ++r;
    return r;
}
inline double phi_ratio(int r) {
    int c = 0;
    for (int k = 1; k <= r; ++k) c += std::gcd(k, r) == 1;
    return double(c) / r;
}

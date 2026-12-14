// Задание 6: shor_factor
#include "shor.hpp"
#include <array>

struct Result { int p, q, a, attempts; };

// Множители получаются только из порядка r, найденного квантовой схемой
static Result shor_factor(int N, const std::vector<int>& bases) {
    int attempts = 0;
    for (int a : bases) {
        ++attempts;
        if (std::gcd(a, N) != 1) { std::printf("  a=%d: gcd != 1, пропуск\n", a); continue; }
        const int m = 2 * bit_len(N);
        auto prob = marginal(run(order_circuit(N, a, m)), m);
        int r = 0;
        for (int y : sample(prob, 64, a))              // берём первое засчитанное измерение
            if ((r = candidate(y, m, N, a))) break;
        for (int d = 2; r && d <= r; ++d)              // сокращаем кратное до порядка
            while (r % d == 0 && powmod(a, r / d, N) == 1) r /= d;
        if (!r) { std::printf("  a=%d: порядок не найден\n", a); continue; }
        if (r % 2) { std::printf("  a=%d: r=%d нечётный\n", a, r); continue; }
        int x = powmod(a, r / 2, N);
        if (x == N - 1) { std::printf("  a=%d: r=%d, a^(r/2) = -1 mod N\n", a, r); continue; }
        int d = std::gcd(x - 1, N);
        if (d == 1 || d == N) d = std::gcd(x + 1, N);
        if (d == 1 || d == N) continue;
        std::printf("  a=%d: r=%d, a^(r/2)=%d, N = %d * %d\n", a, r, x, d, N / d);
        return {d, N / d, a, attempts};
    }
    return {0, 0, 0, attempts};
}

int main() {
    std::ofstream out("factors.txt");
    for (auto bases : {std::vector<int>{5}, std::vector<int>{2, 5}}) {
        std::printf("shor_factor(33, {%s})\n", bases.size() == 1 ? "5" : "2, 5");
        Result r = shor_factor(33, bases);
        std::printf("  -> (%d, %d), основание %d, попыток %d\n", r.p, r.q, r.a, r.attempts);
        assert(r.p * r.q == 33 && r.p > 1 && r.p < 33 && r.q > 1 && r.q < 33);
        int small = 2;                                 // независимая проверка пробным делением
        while (33 % small) ++small;
        assert(std::min(r.p, r.q) == small);
        out << 33 << ' ' << r.p << ' ' << r.q << '\n';
    }
    std::printf("\nПростое N = 1009: порядки всех оснований a = 2..1007\n");
    int odd = 0, minus = 0, other = 0;
    for (int a = 2; a < 1008; ++a) {
        int r = order_classic(a, 1009);
        if (r % 2) ++odd;
        else if (powmod(a, r / 2, 1009) == 1008) ++minus;
        else ++other;
    }
    std::printf("r нечётный: %d, a^(r/2) = -1: %d, нетривиальный корень: %d\n", odd, minus, other);
    assert(other == 0);
}

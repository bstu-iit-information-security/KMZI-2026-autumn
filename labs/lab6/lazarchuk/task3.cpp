// Задание 3. Вариант 5: N = 33, a = 5
#include "shor.hpp"
#include <map>

int main() {
    const int N = 33, a = 5, n = bit_len(N), m = 2 * n;
    assert(std::gcd(a, N) == 1);
    std::printf("=== Пункт 1\ngcd(%d, %d) = 1\nN = 3 * 11\n", a, N);
    std::printf("степени a mod N:");
    int r = order_classic(a, N);
    for (int i = 1; i <= r; ++i) std::printf(" %d", powmod(a, i, N));
    std::printf("\nпорядок r = %d, n = %d, m = %d, всего кубитов %d\n", r, n, m, m + n);

    std::printf("\n=== Пункт 2: проверка M_b\n");
    long long b = a;
    for (int k = 0; k < m; ++k, b = b * b % N) {
        Circuit c(1 + n);
        std::vector<int> reg(n);
        std::iota(reg.begin(), reg.end(), 1);
        c.mul(0, reg, b, N);
        for (int x = 0; x < N; ++x)                    // управляющий = 1
            assert(std::norm(run(c, 1 | x << 1)[1 | (b * x % N) << 1]) > 0.999);
        std::printf("k=%2d: b = %2lld  %s\n", k, b, b == 1 ? "вентиль не нужен" : "M_b проверен для всех x < 33");
    }
    Circuit q(5);                                      // проверка обратного QFT по определению
    inverse_qft(q, 5);
    for (int x = 0; x < 32; ++x) {
        State s = run(q, x);
        for (int y = 0; y < 32; ++y) assert(std::abs(s[y] - std::polar(1 / std::sqrt(32.0), -2 * PI * x * y / 32)) < 1e-9);
    }
    order_circuit(N, a, 4).save("shor_small.txt", 4);

    std::printf("\n=== Пункт 3 (shots=2000)\n");
    Circuit c = order_circuit(N, a, m);
    auto p = marginal(run(c), m);
    auto ys = sample(p, 2000, 5);
    std::map<int, int> counts;
    for (int y : ys) ++counts[y];
    std::vector<std::pair<int, int>> top;
    for (auto [y, v] : counts) top.push_back({v, y});
    std::sort(top.rbegin(), top.rend());
    std::printf("   y | число |  theta  | знаменатель | засчитан\n");
    for (int i = 0; i < 12; ++i) {
        int y = top[i].second;
        std::printf("%4d | %5d | %.4f | %11lld | %s\n", y, top[i].first, y / 4096.0,
                    limit_denominator(y, 1 << m, N), candidate(y, m, N, a) ? "да" : "нет");
    }
    std::ofstream h("hist.csv");
    h << "y,p\n";
    for (size_t y = 0; y < p.size(); ++y) h << y << ',' << p[y] << '\n';
    std::printf("доля засчитанных: %.4f, phi(r)/r = %.4f\n", accepted(ys, m, N, a), phi_ratio(r));

    std::printf("\n=== Пункт 4\n");
    int x = powmod(a, r / 2, N), d1 = std::gcd(x - 1, N), d2 = std::gcd(x + 1, N);
    std::printf("x = a^(r/2) mod N = %d, d1 = gcd(x-1,N) = %d, d2 = gcd(x+1,N) = %d\n", x, d1, d2);
    assert(r % 2 == 0 && x != N - 1 && d1 * d2 == N);

    std::printf("\n=== Пункт 5 (shots=2000, phi(r)/r = 0.4, 3 sigma = %.4f)\n", 3 * std::sqrt(.4 * .6 / 2000));
    std::printf(" m | доля (выборка) | доля (точная) | отклонение от phi/r | в пределах 3 sigma\n");
    std::ofstream mc("m.csv");
    mc << "m,sample,exact\n";
    for (int mm = n; mm <= 2 * n; ++mm) {
        auto pp = marginal(run(order_circuit(N, a, mm)), mm);
        double exact = 0;
        for (size_t y = 0; y < pp.size(); ++y) if (candidate(y, mm, N, a)) exact += pp[y];
        double f = accepted(sample(pp, 2000, 50 + mm), mm, N, a);
        std::printf("%2d | %14.4f | %13.4f | %19.4f | %s\n", mm, f, exact, f - .4,
                    std::abs(f - .4) <= 3 * std::sqrt(.4 * .6 / 2000) ? "да" : "нет");
        mc << mm << ',' << f << ',' << exact << '\n';
    }
}

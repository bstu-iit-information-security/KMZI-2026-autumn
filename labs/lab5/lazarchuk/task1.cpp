#include "qsim.hpp"

// кубиты: A=0 B=1 X=2 S=3 C=4
static Circuit direct() {
    Circuit c(5);
    c.cx(0, 3); c.cx(1, 3); c.cx(2, 3);                    // S = A^B^X
    c.ccx(0, 1, 4); c.ccx(0, 2, 4); c.ccx(1, 2, 4);        // C = AB ^ AX ^ BX
    return c;
}
// кубиты: A=0 B=1 X=2 s1=3 c1=4 S=5 c2=6 C=7
static void half(Circuit& c, int a, int b, int s, int cr) { c.cx(a, s); c.cx(b, s); c.ccx(a, b, cr); }
static Circuit two_half() {
    Circuit c(8);
    half(c, 0, 1, 3, 4);
    half(c, 3, 2, 5, 6);
    c.cx(4, 7); c.cx(6, 7); c.ccx(4, 6, 7);                // C = c1 OR c2
    return c;
}
static size_t outcome(const State& s) {                    // результат для базисной схемы
    for (size_t i = 0; i < s.size(); ++i) if (std::norm(s[i]) > 0.5) return i;
    assert(false); return 0;
}
static void test(const char* name, const Circuit& fa, int sq, int cq) {
    std::printf("\n%s: кубитов %d, CX %d, CCX %d, глубина %d\n", name, fa.n, fa.count(CX), fa.count(CCX), fa.depth());
    std::printf("A B X | ожид. S C | получ. S C\n");
    for (int v = 0; v < 8; ++v) {
        int a = v >> 2 & 1, b = v >> 1 & 1, x = v & 1;
        size_t r = outcome(run(fa, a | b << 1 | x << 2));
        int s = r >> sq & 1, c = r >> cq & 1;
        std::printf("%d %d %d |      %d %d |      %d %d\n", a, b, x, (a + b + x) & 1, (a + b + x) >> 1, s, c);
        assert(s == ((a + b + x) & 1) && c == (a + b + x) >> 1);
    }
    std::printf("Все 8 проверок (assert) пройдены\n");
}
// n-разрядный сумматор: a[0..n), b[n..2n), s[2n..3n], переносы c1..c(n-1) после s
static Circuit ripple(int n) {
    Circuit c(4 * n);
    auto A = [&](int i) { return i; };
    auto B = [&](int i) { return n + i; };
    auto S = [&](int i) { return 2 * n + i; };
    auto C = [&](int i) { return i == n ? S(n) : 3 * n + i; };   // перенос в разряд i
    half(c, A(0), B(0), S(0), C(1));
    for (int i = 1; i < n; ++i) {
        c.cx(A(i), S(i)); c.cx(B(i), S(i)); c.cx(C(i), S(i));
        c.ccx(A(i), B(i), C(i + 1)); c.ccx(A(i), C(i), C(i + 1)); c.ccx(B(i), C(i), C(i + 1));
    }
    return c;
}

int main() {
    direct().save("fa_direct.txt");
    two_half().save("fa_half.txt");
    ripple(2).save("ripple2.txt");

    // 1) A=1, B=0, X=1
    Circuit fa = direct(), in(5);
    in.x(0); in.x(2); in.append(fa);
    State s = run(in);
    std::printf("Вектор состояния (ненулевые амплитуды, порядок |C S X B A>):\n");
    for (size_t i = 0; i < s.size(); ++i)
        if (std::norm(s[i]) > 1e-12) std::printf("  |%s> : %.1f%+.1fi\n", bits(i, 5).c_str(), s[i].real(), s[i].imag());
    std::mt19937_64 rng(5);
    std::vector<double> pr;
    for (auto a : s) pr.push_back(std::norm(a));
    std::discrete_distribution<int> d(pr.begin(), pr.end());
    std::vector<int> cnt(32);
    for (int i = 0; i < 1024; ++i) ++cnt[d(rng)];
    for (int i = 0; i < 32; ++i)
        if (cnt[i]) std::printf("shots=1024, измерено CS = %d%d : %d\n", i >> 4 & 1, i >> 3 & 1, cnt[i]);

    // 2), 3)
    test("Прямой сумматор (X, CX, CCX)", direct(), 3, 4);
    test("Два полусумматора + ИЛИ", two_half(), 5, 7);

    // 4) многоразрядные
    std::printf("\nразрядов | пар проверено | кубитов | CX | CCX | глубина\n");
    for (int n = 2; n <= 4; ++n) {
        Circuit add = ripple(n);
        int pairs = 0;
        for (int a = 0; a < 1 << n; ++a)
            for (int b = 0; b < 1 << n; ++b, ++pairs) {
                size_t r = outcome(run(add, a | b << n));
                int sum = r >> (2 * n) & ((1 << (n + 1)) - 1);
                assert(sum == a + b);
            }
        std::printf("%8d | %13d | %7d | %2d | %3d | %7d\n", n, pairs, add.n, add.count(CX), add.count(CCX), add.depth());
    }
}

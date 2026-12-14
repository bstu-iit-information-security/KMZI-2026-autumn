// Оракулы и алгоритм Дойча-Йожи
#pragma once
#include "qsim.hpp"

// U_f |x>|y> = |x>|y ^ f(x)> по таблице значений; выходной кубит n
inline Circuit dj_from_truth_table(const std::vector<int>& f) {
    int n = 0;
    while ((size_t(1) << n) < f.size()) ++n;
    Circuit c(n + 1);
    std::vector<int> in(n);
    std::iota(in.begin(), in.end(), 0);
    for (size_t v = 0; v < f.size(); ++v) {
        if (!f[v]) continue;
        auto flip = [&] { for (int q = 0; q < n; ++q) if (!(v >> q & 1)) c.x(q); };
        flip(); c.mcx(in, n); flip();
    }
    return c;
}
// Алгоритм Дойча-Йожи (n=1 - алгоритм Дойча); оракул вызывается один раз
inline Circuit dj_circuit(const Circuit& oracle) {
    const int n = oracle.n - 1;
    Circuit c(n + 1);
    c.x(n);
    for (int q = 0; q <= n; ++q) c.h(q);
    c.box(oracle);
    for (int q = 0; q < n; ++q) c.h(q);
    return c;
}
// Истинные значения f: подаём |x>|0> и читаем выходной кубит
inline std::vector<int> probe(const Circuit& oracle) {
    const int n = oracle.n - 1;
    std::vector<int> f;
    for (size_t v = 0; v < (size_t(1) << n); ++v) {
        State s = run(oracle, v);
        double p1 = 0;
        for (size_t i = 0; i < s.size(); ++i) if (i >> n & 1) p1 += std::norm(s[i]);
        f.push_back(p1 > 0.5);
    }
    return f;
}
inline std::string kind_of(const std::vector<int>& f) {
    size_t ones = std::count(f.begin(), f.end(), 1);
    if (ones == 0 || ones == f.size()) return "постоянная";
    return ones * 2 == f.size() ? "сбалансированная" : "ни то ни другое";
}

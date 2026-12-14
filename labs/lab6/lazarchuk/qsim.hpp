// Мини-симулятор вектора состояния. Кубит 0 - младший бит (как в Qiskit).
#pragma once
#include <algorithm>
#include <cassert>
#include <cmath>
#include <complex>
#include <cstdio>
#include <fstream>
#include <memory>
#include <numeric>
#include <random>
#include <string>
#include <vector>

using cd = std::complex<double>;
using State = std::vector<cd>;
const double PI = std::acos(-1.0);

struct Circuit;
// MCX: управляющие..., цель. CP, MCZ: фаза, когда все кубиты = 1.
// MUL: управляющий, регистр...: |y> -> |b*y mod N>. BOX: оракул как чёрный ящик.
enum Kind { X, H, P, CP, MCZ, MCX, MUL, BOX };
struct Gate {
    Kind kind;
    std::vector<int> q;
    double a = 0;
    int b = 0, N = 0;
    std::shared_ptr<const Circuit> sub = nullptr;
};

struct Circuit {
    int n;
    std::vector<Gate> g;
    explicit Circuit(int n_) : n(n_) {}
    void x(int q) { g.push_back({X, {q}}); }
    void h(int q) { g.push_back({H, {q}}); }
    void p(double a, int q) { g.push_back({P, {q}, a}); }
    void cp(double a, int c, int t) { g.push_back({CP, {c, t}, a}); }
    void cx(int c, int t) { g.push_back({MCX, {c, t}}); }
    void ccx(int a, int b, int t) { g.push_back({MCX, {a, b, t}}); }
    void mcz(std::vector<int> q) { g.push_back({MCZ, std::move(q)}); }
    void mcx(std::vector<int> c, int t) { c.push_back(t); g.push_back({MCX, std::move(c)}); }
    void mul(int ctrl, std::vector<int> reg, int b, int N) {
        reg.insert(reg.begin(), ctrl);
        g.push_back({MUL, std::move(reg), 0, b, N});
    }
    void box(const Circuit& o) {                       // аналог oracle.to_gate()
        std::vector<int> q(o.n);
        std::iota(q.begin(), q.end(), 0);
        g.push_back({BOX, q, 0, 0, 0, std::make_shared<const Circuit>(o)});
    }
    void append(const Circuit& o) { g.insert(g.end(), o.g.begin(), o.g.end()); }
    int count(Kind k) const { return std::count_if(g.begin(), g.end(), [&](const Gate& x) { return x.kind == k; }); }
    int depth() const {
        std::vector<int> d(n, 0);
        int res = 0;
        for (auto& x : g) {
            int m = 0;
            for (int q : x.q) m = std::max(m, d[q]);
            for (int q : x.q) d[q] = m + 1;
            res = std::max(res, m + 1);
        }
        return res;
    }
    // Описание схемы для рисунка: подпись | управляющие | цели
    void save(const std::string& file, int measured = 0) const {
        std::ofstream f(file);
        f << n << '\n';
        auto list = [&](size_t from, size_t to, const std::vector<int>& q) {
            for (size_t i = from; i < to; ++i) f << q[i] << ' ';
        };
        for (auto& x : g) {
            size_t nc = 0;
            std::string label;
            if (x.kind == X) label = "X";
            else if (x.kind == H) label = "H";
            else if (x.kind == P) label = "P";
            else if (x.kind == CP) label = "P", nc = 1;
            else if (x.kind == MCX) label = "+", nc = x.q.size() - 1;
            else if (x.kind == MCZ) label = "Z", nc = x.q.size() - 1;
            else if (x.kind == MUL) label = "M" + std::to_string(x.b), nc = 1;
            else label = "Uf";
            f << label << '|'; list(0, nc, x.q); f << '|'; list(nc, x.q.size(), x.q); f << '\n';
        }
        for (int q = 0; q < measured; ++q) f << "meas||" << q << '\n';
    }
};

inline void apply(State& s, const Gate& g) {
    if (g.kind == BOX) { for (auto& x : g.sub->g) apply(s, x); return; }
    if (g.kind == MUL) {
        const size_t ctrl = size_t(1) << g.q[0];
        const int lo = g.q[1], w = g.q.size() - 1;     // регистр идёт подряд с кубита lo
        State r = s;
        for (size_t i = 0; i < s.size(); ++i) {
            if (!(i & ctrl)) continue;
            size_t y = i >> lo & ((1u << w) - 1);
            size_t z = y < (size_t)g.N ? g.b * y % g.N : y;
            r[(i & ~(((size_t(1) << w) - 1) << lo)) | z << lo] = s[i];
        }
        s.swap(r);
        return;
    }
    size_t mask = 0;
    for (int q : g.q) mask |= size_t(1) << q;
    const size_t t = size_t(1) << g.q.back();
    const cd ph = std::polar(1.0, g.a);
    const double h = 1 / std::sqrt(2.0);
    for (size_t i = 0; i < s.size(); ++i) {
        if (g.kind == P || g.kind == CP) { if ((i & mask) == mask) s[i] *= ph; continue; }
        if (g.kind == MCZ) { if ((i & mask) == mask) s[i] = -s[i]; continue; }
        if ((i & t) || (i & (mask ^ t)) != (mask ^ t)) continue;
        cd a = s[i], b = s[i | t];
        if (g.kind == H) { s[i] = h * (a + b); s[i | t] = h * (a - b); }
        else { s[i] = b; s[i | t] = a; }
    }
}
inline State run(const Circuit& c, size_t basis = 0) {
    State s(size_t(1) << c.n);
    s[basis] = 1;
    for (auto& g : c.g) apply(s, g);
    return s;
}
// Распределение младших m кубитов (измеряемый регистр)
inline std::vector<double> marginal(const State& s, int m) {
    std::vector<double> p(size_t(1) << m);
    for (size_t i = 0; i < s.size(); ++i) p[i & (p.size() - 1)] += std::norm(s[i]);
    return p;
}
inline std::vector<int> sample(const std::vector<double>& p, int shots, unsigned seed) {
    std::mt19937_64 rng(seed);
    std::discrete_distribution<int> d(p.begin(), p.end());
    std::vector<int> r(shots);
    for (int& v : r) v = d(rng);
    return r;
}
inline std::string bits(size_t v, int n) {
    std::string s(n, '0');
    for (int q = 0; q < n; ++q) if (v >> q & 1) s[n - 1 - q] = '1';
    return s;
}

// Разложение в базис {X, H, P, CX} (для глубины "после transpile")
inline void decompose(Circuit& r, const Gate& g) {
    const double T = PI / 4;
    const int k = g.q.size();
    if (g.kind == BOX) { for (auto& x : g.sub->g) decompose(r, x); }
    else if (g.kind == MCX && k == 3) {
        int a = g.q[0], b = g.q[1], t = g.q[2];
        r.h(t); r.cx(b, t); r.p(-T, t); r.cx(a, t); r.p(T, t); r.cx(b, t); r.p(-T, t);
        r.cx(a, t); r.p(T, b); r.p(T, t); r.h(t); r.cx(a, b); r.p(T, a); r.p(-T, b); r.cx(a, b);
    } else if (g.kind == MCX && k > 3) {
        r.h(g.q.back()); decompose(r, {MCZ, g.q}); r.h(g.q.back());
    } else if (g.kind == MCZ) {                        // фазовый полином + код Грея
        const double a = PI / (1 << (k - 1));
        for (int i = 0; i < k; ++i) {
            int prev = 0;
            for (int j = 0; j < (1 << i); ++j) {
                int gray = j ^ (j >> 1), diff = gray ^ prev;
                if (diff) r.cx(g.q[__builtin_ctz(diff)], g.q[i]);
                r.p(__builtin_popcount(gray) % 2 ? -a : a, g.q[i]);
                prev = gray;
            }
            if (prev) r.cx(g.q[__builtin_ctz(prev)], g.q[i]);
        }
    } else r.g.push_back(g);
}
inline Circuit transpile(const Circuit& c) {
    Circuit r(c.n);
    for (auto& g : c.g) decompose(r, g);
    return r;
}

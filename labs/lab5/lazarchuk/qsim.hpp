// Мини-симулятор квантовых схем: вектор состояния и матрица плотности.
// Порядок битов как в Qiskit: кубит 0 - младший (правый) бит.
#pragma once
#include <algorithm>
#include <cassert>
#include <cmath>
#include <complex>
#include <cstdio>
#include <fstream>
#include <random>
#include <string>
#include <utility>
#include <vector>

using cd = std::complex<double>;
using State = std::vector<cd>;
const double PI = std::acos(-1.0);

enum Kind { X, H, PH, CX, CCX, MCZ };          // PH(a) = diag(1, e^{ia}); T = PH(pi/4)
struct Gate { Kind kind; std::vector<int> q; double a = 0; };

struct Circuit {
    int n;
    std::vector<Gate> g;
    explicit Circuit(int n_) : n(n_) {}
    void x(int q) { g.push_back({X, {q}}); }
    void h(int q) { g.push_back({H, {q}}); }
    void p(double a, int q) { g.push_back({PH, {q}, a}); }
    void cx(int c, int t) { g.push_back({CX, {c, t}}); }
    void ccx(int a, int b, int t) { g.push_back({CCX, {a, b, t}}); }
    void mcz(std::vector<int> q) { g.push_back({MCZ, std::move(q)}); }
    void append(const Circuit& o) { g.insert(g.end(), o.g.begin(), o.g.end()); }
    Circuit inverse() const {                  // все вентили, кроме PH, самообратны
        Circuit r(n);
        r.g.assign(g.rbegin(), g.rend());
        for (auto& x : r.g) x.a = -x.a;
        return r;
    }
    void save(const std::string& file) const {       // список вентилей для рисунка
        std::ofstream f(file);
        f << n << '\n';
        for (auto& x : g) { f << x.kind; for (int v : x.q) f << ' ' << v; f << '\n'; }
    }
    int count(Kind k) const {
        int c = 0;
        for (auto& x : g) c += x.kind == k;
        return c;
    }
    int depth() const {                        // как qc.depth(): самая длинная цепочка по кубитам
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
};

// Применение вентиля к вектору; shift сдвигает номера кубитов, conj берёт U*
inline void apply(State& s, const Gate& g, int shift = 0, bool conj = false) {
    size_t mask = 0;
    for (int q : g.q) mask |= size_t(1) << (q + shift);
    const size_t t = size_t(1) << (g.q.back() + shift);   // цель - последний кубит
    const cd ph = std::polar(1.0, conj ? -g.a : g.a);
    const double r = 1 / std::sqrt(2.0);
    for (size_t i = 0; i < s.size(); ++i) {
        if (g.kind == PH) { if (i & t) s[i] *= ph; continue; }
        if (g.kind == MCZ) { if ((i & mask) == mask) s[i] = -s[i]; continue; }
        if ((i & t) || (i & (mask ^ t)) != (mask ^ t)) continue;   // управляющие = 1
        cd a = s[i], b = s[i | t];
        if (g.kind == H) { s[i] = r * (a + b); s[i | t] = r * (a - b); }
        else { s[i] = b; s[i | t] = a; }
    }
}
inline State run(const Circuit& c, size_t basis = 0) {
    State s(size_t(1) << c.n);
    s[basis] = 1;
    for (auto& g : c.g) apply(s, g);
    return s;
}

// Разложение в базис {X, H, PH, CX}
inline Circuit transpile(const Circuit& c) {
    Circuit r(c.n);
    const double T = PI / 4;
    for (auto& g : c.g) {
        if (g.kind == CCX) {                   // стандартное разложение: 6 CX
            int a = g.q[0], b = g.q[1], t = g.q[2];
            r.h(t); r.cx(b, t); r.p(-T, t); r.cx(a, t); r.p(T, t); r.cx(b, t); r.p(-T, t);
            r.cx(a, t); r.p(T, b); r.p(T, t); r.h(t); r.cx(a, b); r.p(T, a); r.p(-T, b); r.cx(a, b);
        } else if (g.kind == MCZ) {
            const int k = g.q.size();
            if (k == 1) r.p(PI, g.q[0]);
            else if (k == 2) { r.h(g.q[1]); r.cx(g.q[0], g.q[1]); r.h(g.q[1]); }
            else {                             // фазовый полином + код Грея: 2^k - 2 CX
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
            }
        } else r.g.push_back(g);
    }
    return r;
}

// Деполяризующий канал, как depolarizing_error(p, k) в Aer:
// rho -> (1-p) rho + p (I/2^k) x Tr_k(rho)
inline void depolarize(State& rho, int n, const std::vector<int>& q, double p) {
    if (p == 0) return;
    const int d = 1 << q.size();
    std::vector<size_t> row(d, 0), col(d, 0);
    for (int m = 0; m < d; ++m)
        for (size_t j = 0; j < q.size(); ++j)
            if (m >> j & 1) { row[m] |= size_t(1) << (q[j] + n); col[m] |= size_t(1) << q[j]; }
    const size_t all = row[d - 1] | col[d - 1];
    for (size_t i = 0; i < rho.size(); ++i) {
        if (i & all) continue;
        cd tr = 0;
        for (int m = 0; m < d; ++m) tr += rho[i | row[m] | col[m]];
        for (int a = 0; a < d; ++a)
            for (int b = 0; b < d; ++b) rho[i | row[a] | col[b]] *= 1 - p;
        for (int m = 0; m < d; ++m) rho[i | row[m] | col[m]] += p / d * tr;
    }
}
// Точные вероятности всех базисных состояний с шумом (схема уже после transpile)
inline std::vector<double> noisy_probs(const Circuit& c, double p1, double p2) {
    const size_t dim = size_t(1) << c.n;
    State rho(dim * dim);
    rho[0] = 1;
    for (auto& g : c.g) {
        assert(g.kind != CCX && g.kind != MCZ);
        apply(rho, g, c.n, false);
        apply(rho, g, 0, true);
        depolarize(rho, c.n, g.q, g.kind == CX ? p2 : p1);
    }
    std::vector<double> res(dim);
    for (size_t i = 0; i < dim; ++i) res[i] = rho[i * dim + i].real();
    return res;
}

// Число успехов в выборке из shots измерений
inline int sample(double p, int shots, std::mt19937_64& rng) {
    return std::binomial_distribution<int>(shots, std::min(1.0, std::max(0.0, p)))(rng);
}

// ---------- Гровер ----------
inline Circuit build_oracle(int n, const std::string& marked) {
    assert((int)marked.size() == n);
    Circuit c(n);
    std::vector<int> all;
    for (int q = 0; q < n; ++q) all.push_back(q);
    auto flip = [&] { for (int q = 0; q < n; ++q) if (marked[n - 1 - q] == '0') c.x(q); };
    flip(); c.mcz(all); flip();
    return c;
}
inline Circuit build_diffuser(int n) {
    Circuit c(n);
    std::vector<int> all;
    for (int q = 0; q < n; ++q) all.push_back(q);
    for (int q : all) c.h(q);
    for (int q : all) c.x(q);
    c.mcz(all);
    for (int q : all) c.x(q);
    for (int q : all) c.h(q);
    return c;
}
inline std::string bits(size_t v, int n) {
    std::string s(n, '0');
    for (int q = 0; q < n; ++q) if (v >> q & 1) s[n - 1 - q] = '1';
    return s;
}
inline Circuit grover(int n, const std::vector<std::string>& marked, int k) {
    Circuit c(n);
    for (int q = 0; q < n; ++q) c.h(q);
    for (int i = 0; i < k; ++i) {
        for (auto& w : marked) c.append(build_oracle(n, w));
        c.append(build_diffuser(n));
    }
    return c;
}
inline double success(const State& s, int n, const std::vector<std::string>& marked) {
    double p = 0;
    for (size_t i = 0; i < s.size(); ++i)
        if (std::count(marked.begin(), marked.end(), bits(i, n))) p += std::norm(s[i]);
    return p;
}
inline double theory(double N, double M, int k) {
    return std::pow(std::sin((2 * k + 1) * std::asin(std::sqrt(M / N))), 2);
}

// Задание 2: алгоритм Дойча-Йожи. Вариант 5: n = 3, не менее 5 запусков
#include "dj.hpp"
#include <map>

static std::mt19937 rng(5);

// Генератор из примера: постоянная (50%) или сбалансированная
static Circuit dj_function(int n) {
    Circuit c(n + 1);
    if (rng() & 1) {
        if (rng() & 1) c.x(n);
        return c;
    }
    std::vector<int> st(1 << n), in(n);
    std::iota(st.begin(), st.end(), 0);
    std::iota(in.begin(), in.end(), 0);
    std::shuffle(st.begin(), st.end(), rng);
    for (int i = 0; i < 1 << (n - 1); ++i) {
        auto mask = [&] { for (int q = 0; q < n; ++q) if (st[i] >> q & 1) c.x(q); };
        mask(); c.mcx(in, n); mask();
    }
    return c;
}
static std::vector<int> random_table(int n, int ones) {
    std::vector<int> f(1 << n, 0);
    std::fill(f.begin(), f.begin() + ones, 1);
    std::shuffle(f.begin(), f.end(), rng);
    return f;
}
static double choose(int n, int k) {
    if (k > n) return 0;
    double r = 1;
    for (int i = 0; i < k; ++i) r = r * (n - i) / (i + 1);
    return r;
}
static double p_err(int n, int q) { return 2 * choose(1 << (n - 1), q) / choose(1 << n, q); }

int main() {
    dj_circuit(dj_from_truth_table({0, 1, 1, 0, 1, 0, 0, 1})).save("dj3.txt", 3);
    const int n = 3;
    std::printf("=== Пункт 1 (shots=1024)\nзапуск | измеренные строки (число)          | ответ алгоритма  | истинный тип     | совпадение\n");
    for (int run_no = 1; run_no <= 6; ++run_no) {
        Circuit oracle = dj_function(n);
        auto r = sample(marginal(run(dj_circuit(oracle)), n), 1024, run_no);
        std::map<int, int> counts;
        for (int v : r) ++counts[v];
        std::string str;
        for (auto [v, k] : counts) str += bits(v, n) + ":" + std::to_string(k) + " ";
        int zeros = counts.count(0) ? counts[0] : 0;
        assert(zeros == 0 || zeros == 1024);
        std::string got = zeros ? "постоянная" : "сбалансированная", truth = kind_of(probe(oracle));
        std::printf("%6d | %-34s | %-16s | %-16s | %s\n", run_no, str.c_str(), got.c_str(), truth.c_str(), got == truth ? "да" : "НЕТ");
        assert(got == truth);
    }
    std::printf("\n=== Пункт 2: dj_from_truth_table\n");
    for (int m = 2; m <= 4; ++m) {
        int ok = 0;
        for (int i = 0; i < 100; ++i) {
            auto f = random_table(m, i < 50 ? (i % 2) << m : 1 << (m - 1));
            Circuit o = dj_from_truth_table(f);
            assert(probe(o) == f);
            double p0 = marginal(run(dj_circuit(o)), m)[0];
            ok += i < 50 ? std::abs(p0 - 1) < 1e-9 : p0 < 1e-9;
        }
        std::printf("n=%d: 50 постоянных + 50 сбалансированных, верно %d из 100\n", m, ok);
        assert(ok == 100);
    }
    std::printf("\n=== Пункт 3\nединиц | сумма (-1)^f | P(000) по формуле | симуляция (20000)\n");
    for (int ones : {1, 2, 3}) {
        auto f = random_table(n, ones);
        int sum = 0;
        for (int v : f) sum += v ? -1 : 1;
        double formula = std::pow(sum / 8.0, 2);
        auto p = marginal(run(dj_circuit(dj_from_truth_table(f))), n);
        assert(std::abs(p[0] - formula) < 1e-9);
        auto r = sample(p, 20000, ones);
        std::printf("%6d | %12d | %17.4f | %.4f\n", ones, sum, formula, std::count(r.begin(), r.end(), 0) / 20000.0);
    }
    std::printf("\n=== Пункт 4\nn | кубитов | глубина (Uf - 1 вентиль / раскрыт) | после transpile | проверка | классич. дет.\n");
    std::ofstream csv("queries.csv");
    csv << "n,det,prob,quantum\n";
    for (int m = 2; m <= 7; ++m) {
        auto f = random_table(m, 1 << (m - 1));        // сбалансированный: самая глубокая схема
        Circuit o = dj_from_truth_table(f), c = dj_circuit(o);
        Circuit open(m + 1);
        for (auto& g : c.g) if (g.kind == BOX) open.append(*g.sub); else open.g.push_back(g);
        Circuit t = transpile(c);
        bool ok = marginal(run(c), m)[0] < 1e-9 && marginal(run(t), m)[0] < 1e-9;
        int det = (1 << (m - 1)) + 1, q = 1;
        while (p_err(m, q) > 0.01) ++q;
        std::printf("%d | %7d | %17d / %-14d | %15d | %8s | %d\n", m, c.n, c.depth(), open.depth(), t.depth(), ok ? "OK" : "FAIL", det);
        csv << m << ',' << det << ',' << q << ",1\n";
        assert(ok);
    }
    const int trials = 200000, q = 3;
    int err = 0;
    for (int i = 0; i < trials; ++i) {
        auto f = random_table(3, 4);
        std::vector<int> idx(8);
        std::iota(idx.begin(), idx.end(), 0);
        std::shuffle(idx.begin(), idx.end(), rng);
        err += f[idx[0]] == f[idx[1]] && f[idx[1]] == f[idx[2]];
    }
    std::printf("\nP_err(3) при n=3: формула %.4f, Монте-Карло (%d) %.4f\n", p_err(3, q), trials, double(err) / trials);
    std::printf("минимальное q с P_err <= 0.01:");
    for (int m = 2; m <= 7; ++m) {
        int k = 1;
        while (p_err(m, k) > 0.01) ++k;
        std::printf("  n=%d: %d", m, k);
    }
    std::printf("\n");
}

// Задание 1: алгоритм Дойча. Вариант 5: оракулы 1 и 4
#include "dj.hpp"

static Circuit twobit_function(int c) {
    assert(c >= 1 && c <= 4);
    Circuit f(2);
    if (c == 2 || c == 3) f.cx(0, 1);
    if (c == 3 || c == 4) f.x(1);
    return f;
}
// Схема Дойча с возможностью убрать отдельные вентили
static Circuit deutsch(int c, bool x1 = true, bool h0 = true) {
    Circuit q(2);
    if (x1) q.x(1);
    if (h0) q.h(0);
    q.h(1);
    q.append(twobit_function(c));
    q.h(0);
    return q;
}
static std::string deutsch_decide(const Circuit& oracle, Circuit* built = nullptr) {
    Circuit q = dj_circuit(oracle);                    // содержимое оракула не читается
    if (built) *built = q;
    return marginal(run(q), 1)[1] > 0.5 ? "сбалансированная" : "постоянная";
}
static void table(bool x1, bool h0) {
    std::printf("функция | верный ответ     | из 1024: '0' / '1' | результат\n");
    for (int c = 1; c <= 4; ++c) {
        auto r = sample(marginal(run(deutsch(c, x1, h0)), 1), 1024, 100 + c);
        int ones = std::count(r.begin(), r.end(), 1);
        const char* res = ones == 0 ? "постоянная" : ones == 1024 ? "сбалансированная" : "случайный";
        std::printf("      %d | %-16s | %4d / %4d | %s\n", c, kind_of(probe(twobit_function(c))).c_str(), 1024 - ones, ones, res);
    }
}

int main() {
    Circuit built(2);
    deutsch_decide(twobit_function(1), &built);
    built.save("deutsch.txt", 1);

    std::printf("=== Пункт 1 (shots=1024)\n");
    for (int c : {1, 4}) {
        auto r = sample(marginal(run(deutsch(c)), 1), 1024, c);
        int ones = std::count(r.begin(), r.end(), 1);
        std::string got = ones ? "сбалансированная" : "постоянная", truth = kind_of(probe(twobit_function(c)));
        std::printf("функция %d: {'0': %d, '1': %d} -> %s, классически: %s\n", c, 1024 - ones, ones, got.c_str(), truth.c_str());
        assert(got == truth);
    }
    std::printf("\n=== Пункт 2: состояние сразу после оракула и редуцированное состояние кубита 0\n");
    for (int c : {1, 4, 2}) {
        Circuit q(2);
        q.x(1); q.h(0); q.h(1);
        q.append(twobit_function(c));
        State s = run(q);
        std::printf("функция %d%s\n  вектор |q1 q0> = 00,01,10,11:", c, c == 2 ? " (для сравнения)" : "");
        for (auto a : s) std::printf(" %+.2f", a.real());
        cd rho[2][2];                                  // partial trace по кубиту 1
        for (int i = 0; i < 2; ++i)
            for (int j = 0; j < 2; ++j) rho[i][j] = s[i] * std::conj(s[j]) + s[i | 2] * std::conj(s[j | 2]);
        std::printf("\n  rho0 = [[%+.2f, %+.2f], [%+.2f, %+.2f]] -> |%c>\n", rho[0][0].real(), rho[0][1].real(),
                    rho[1][0].real(), rho[1][1].real(), rho[0][1].real() > 0 ? '+' : '-');
        assert((rho[0][1].real() > 0) == (kind_of(probe(twobit_function(c))) == "постоянная"));
    }
    std::printf("\n=== Пункт 3: без вентиля X на целевом кубите\n");
    table(false, true);
    std::printf("\n=== Пункт 4: без первого H на кубите 0 (X оставлен)\n");
    table(true, false);
    std::printf("\n=== Пункт 4: без первого H и без X\n");
    table(false, false);

    std::printf("\n=== Пункт 5: deutsch_decide\n");
    for (int c = 1; c <= 4; ++c) {
        Circuit q(2);
        std::string got = deutsch_decide(twobit_function(c), &q);
        std::printf("функция %d: %s, вызовов оракула: %d\n", c, got.c_str(), q.count(BOX));
        assert(got == kind_of(probe(twobit_function(c))) && q.count(BOX) == 1);
    }
    std::mt19937 rng(5);
    int ok = 0;
    for (int i = 0; i < 100; ++i) {
        std::vector<int> f = {int(rng() & 1), int(rng() & 1)};
        Circuit q(2);
        ok += deutsch_decide(dj_from_truth_table(f), &q) == kind_of(f) && q.count(BOX) == 1;
    }
    std::printf("случайные функции: %d из 100 верно\n", ok);
    assert(ok == 100);
}

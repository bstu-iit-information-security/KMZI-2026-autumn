#include "qsim.hpp"

static int argmax(const std::vector<double>& v) {          // первый из равных максимумов
    int b = 0;
    for (size_t i = 1; i < v.size(); ++i) if (v[i] > v[b] + 1e-9) b = i;
    return b;
}
int main() {
    // ----- Задание 5 -----
    const std::string w = "1010011";
    std::vector<double> exact, exper;
    std::mt19937_64 rng(5);
    std::ofstream f5("task5.csv");
    f5 << "k,theory,exact,exp\n";
    std::printf("\nЗадание 5, |%s>\n k | P точн | P эксп (1024)\n", w.c_str());
    for (int k = 0; k <= 15; ++k) {
        exact.push_back(success(run(grover(7, {w}, k)), 7, {w}));
        assert(std::abs(exact[k] - theory(128, 1, k)) < 1e-9);
        exper.push_back(sample(exact[k], 1024, rng) / 1024.0);
        std::printf("%2d | %.4f | %.4f\n", k, exact[k], exper[k]);
        f5 << k << ',' << theory(128, 1, k) << ',' << exact[k] << ',' << exper[k] << '\n';
    }
    double q = PI / 4 * std::sqrt(128.0);
    std::printf("pi/4*sqrt(N)=%.3f, round=%d (P=%.4f), floor=%d (P=%.4f)\n", q, (int)std::lround(q),
                theory(128, 1, std::lround(q)), (int)q, theory(128, 1, (int)q));
    int kt = argmax(exact);
    std::printf("k теор (максимум) = %d, k эксп = %d\n\nshots | доля из 20 запусков с k_эксп = %d\n", kt, argmax(exper), kt);
    std::ofstream f5s("task5_shots.csv");
    f5s << "shots,fraction\n";
    for (int shots : {16, 64, 256, 1024}) {
        int hit = 0;
        for (int seed = 0; seed < 20; ++seed) {
            std::mt19937_64 r(1000 + seed);
            std::vector<double> e;
            for (double p : exact) e.push_back(sample(p, shots, r));
            hit += argmax(e) == kt;
        }
        std::printf("%5d | %.2f\n", shots, hit / 20.0);
        f5s << shots << ',' << hit / 20.0 << '\n';
    }
    double d = exact[8] - exact[9], var = exact[8] * (1 - exact[8]) + exact[9] * (1 - exact[9]);
    std::printf("P(8)-P(9)=%.4f; shots для разницы в 2 ст. откл.: %.0f, в 3: %.0f\n", d, 4 * var / d / d, 9 * var / d / d);

}

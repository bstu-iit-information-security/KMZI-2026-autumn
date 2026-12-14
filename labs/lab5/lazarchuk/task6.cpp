#include "qsim.hpp"
#include <numeric>

static int argmax(const std::vector<double>& v) {          // первый из равных максимумов
    int b = 0;
    for (size_t i = 1; i < v.size(); ++i) if (v[i] > v[b] + 1e-9) b = i;
    return b;
}
static int first_peak(const std::vector<double>& v) {
    size_t i = 0;
    while (i + 1 < v.size() && v[i + 1] > v[i] + 1e-9) ++i;
    return i;
}

int main() {
    // ----- Задание 6 -----
    std::ofstream f6("task6.csv");
    f6 << "M,k,p\n";
    std::mt19937 mr(2026);
    std::printf("\nЗадание 6, N=64\n M | состояния | k теор | 1-й максимум (P) | глобальный на 0..15 (P)\n");
    for (int M : {1, 2, 3, 4, 8, 32, 48}) {
        std::vector<int> all(64);
        std::iota(all.begin(), all.end(), 0);
        std::shuffle(all.begin(), all.end(), mr);
        std::vector<std::string> marked;
        for (int i = 0; i < M; ++i) marked.push_back(bits(all[i], 6));
        std::vector<double> p;
        for (int k = 0; k <= 15; ++k) {
            p.push_back(success(run(grover(6, marked, k)), 6, marked));
            assert(std::abs(p[k] - theory(64, M, k)) < 1e-9);
            f6 << M << ',' << k << ',' << p[k] << '\n';
        }
        std::string names;
        if (M <= 8) for (auto& m : marked) names += m + " ";
        else names = "(случайные)";
        int fp = first_peak(p), gm = argmax(p);
        std::printf("%2d | %s| %d | %d (%.4f) | %d (%.4f)\n", M, names.c_str(), int(PI / 4 * std::sqrt(64.0 / M)),
                    fp, p[fp], gm, p[gm]);
        if (M > 8) {
            std::printf("     P(0..5):");
            for (int k = 0; k <= 5; ++k) std::printf(" %.2f", p[k]);
            std::printf("\n");
        }
    }
}

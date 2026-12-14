#include "f5.hpp"

int main() {
    const std::vector<std::pair<const char*, Circuit>> vers = {{"базовая", basic()}, {"оптимизированная", optimized()}};
    // Задание 3: точная доля правильных ответов (матрица плотности), p1 = 0.001
    std::ofstream csv("noise2.csv");
    csv << "p2,basic,optimized\n";
    std::printf("\np2     | базовая | оптимизированная\n");
    for (double p2 : {0.0, 0.001, 0.005, 0.01, 0.02}) {
        double res[2] = {0, 0};
        for (int j = 0; j < 2; ++j)
            for (int v = 0; v < 16; ++v) {
                auto pr = noisy_probs(transpile(with_input(vers[j].second, v)), 0.001, p2);
                int want = classic(v >> 3 & 1, v >> 2 & 1, v >> 1 & 1, v & 1);
                for (size_t i = 0; i < pr.size(); ++i)
                    if (int(i >> OUT & 1) == want) res[j] += pr[i] / 16;
            }
        std::printf("%.3f  |  %.4f |  %.4f\n", p2, res[0], res[1]);
        csv << p2 << ',' << res[0] << ',' << res[1] << '\n';
    }
}

// Задание 4: статистика по пяти независимым запускам
#include "shor.hpp"

int main() {
    const int N = 33, a = 5, m = 12;
    auto p = marginal(run(order_circuit(N, a, m)), m);
    const double ph = phi_ratio(order_classic(a, N));
    std::vector<double> f;
    std::printf("seed | доля из 1024 | номер первого успешного измерения\n");
    for (int seed = 1; seed <= 5; ++seed) {
        auto ys = sample(p, 1024, seed);
        int first = 0;
        while (!candidate(ys[first], m, N, a)) ++first;
        f.push_back(accepted(ys, m, N, a));
        std::printf("%4d | %12.4f | %d\n", seed, f.back(), first + 1);
    }
    double mean = std::accumulate(f.begin(), f.end(), 0.0) / 5, var = 0;
    for (double v : f) var += (v - mean) * (v - mean) / 4;
    std::printf("p̂ = %.4f, стандартное отклонение = %.4f (теория %.4f), phi(r)/r = %.4f\n", mean, std::sqrt(var),
                std::sqrt(ph * (1 - ph) / 1024), ph);
    int T = std::ceil(std::log(0.01) / std::log(1 - ph));
    std::printf("T для 99%%: %d (вероятность неудачи всех T: %.4f)\n", T, std::pow(1 - ph, T));
}

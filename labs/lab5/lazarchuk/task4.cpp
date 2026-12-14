#include "qsim.hpp"

int main() {
    build_oracle(3, "101").save("oracle3.txt");
    build_diffuser(3).save("diffuser3.txt");
    // ----- Задание 4 -----
    for (int n = 2; n <= 5; ++n) {
        const size_t N = size_t(1) << n;
        for (size_t w = 0; w < N; ++w)
            for (size_t x = 0; x < N; ++x) {
                State s = run(build_oracle(n, bits(w, n)), x);
                for (size_t y = 0; y < N; ++y)
                    assert(std::abs(s[y] - cd(y == x ? (x == w ? -1 : 1) : 0)) < 1e-9);
            }
        for (size_t x = 0; x < N; ++x) {                   // диффузор = -(2|s><s| - I)
            State s = run(build_diffuser(n), x);
            for (size_t y = 0; y < N; ++y) assert(std::abs(s[y] + cd(2.0 / N - (x == y))) < 1e-9);
        }
        std::printf("n=%d: оракул верен для всех %zu w и x; диффузор = -(2|s><s|-I)\n", n, N);
    }
    for (int k = 1; k <= 2; ++k) {
        double p = success(run(grover(3, {"101"}, k)), 3, {"101"});
        std::printf("n=3, k=%d: P=%.6f, sin^2((2k+1)theta)=%.6f\n", k, p, theory(8, 1, k));
        assert(std::abs(p - theory(8, 1, k)) < 1e-9);
    }
}

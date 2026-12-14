#include "qsim.hpp"

int main() {
    const std::vector<std::string> st = {
        "01010","10101","11001","00110","11100","00011","10010","01101","10110","01001",
        "001101","110010","101010","010101","111000","000111","100110","011001","110100","001011",
        "0101010","1010101","1100110","0011001","1111000","0000111","1001011","0110100","1011010","0100101"};
    std::ofstream csv("task7.csv");
    csv << "variant,n,k,exact,exp\n";
    std::printf("вар |   N | состояние | k теор | k точн | k эксп | max P точн\n");
    for (size_t v = 0; v < st.size(); ++v) {
        const std::string& w = st[v];
        const int n = w.size();
        std::mt19937_64 rng(100 + v);
        std::vector<double> p, e;
        for (int k = 0; k <= 15; ++k) {
            p.push_back(success(run(grover(n, {w}, k)), n, {w}));
            e.push_back(sample(p[k], 1024, rng) / 1024.0);
            csv << v + 1 << ',' << n << ',' << k << ',' << p[k] << ',' << e[k] << '\n';
        }
        int first = 0;
        while (first < 15 && p[first + 1] > p[first]) ++first;
        int ke = std::max_element(e.begin(), e.end()) - e.begin();
        std::printf("%3zu%c| %3d | %9s | %6d | %6d | %6d | %.4f\n", v + 1, v == 4 ? '*' : ' ', 1 << n, w.c_str(),
                    int(PI / 4 * std::sqrt(double(1 << n))), first, ke, p[first]);
    }
    // Шум: вариант 1 по заданию и дополнительно вариант 5
    std::ofstream nc("noise7.csv");
    nc << "variant,p2,k,p\n";
    for (int v : {1, 5}) {
        const std::string w = st[v - 1];
        Circuit one = transpile(grover(5, {w}, 1));
        std::printf("\nВариант %d: CX на одну итерацию = %d\np2    | максимум P | при k | P(4)\n", v, one.count(CX));
        for (double p2 : {0.0, 0.005, 0.02}) {
            std::vector<double> p;
            for (int k = 0; k <= 15; ++k) {
                Circuit c = transpile(grover(5, {w}, k));
                double val = noisy_probs(c, 0, p2)[std::stoul(w, nullptr, 2)];
                if (p2 == 0) assert(std::abs(val - theory(32, 1, k)) < 1e-9);
                p.push_back(val);
                nc << v << ',' << p2 << ',' << k << ',' << val << '\n';
            }
            int b = std::max_element(p.begin(), p.end()) - p.begin();
            std::printf("%.3f |     %.4f | %5d | %.4f\n", p2, p[b], b, p[4]);
        }
    }
}

#include "f5.hpp"

static void check_prims() {
    for (int v = 0; v < 8; ++v) {
        int a = v & 1, b = v >> 1 & 1, d = v >> 2;
        auto val = [&](auto build) {
            Circuit q(4);
            for (int i = 0; i < 3; ++i) if (v >> i & 1) q.x(i);
            build(q);
            State s = run(q);
            for (size_t i = 0; i < s.size(); ++i) if (std::norm(s[i]) > .5) return int(i >> 3);
            return -1;
        };
        assert(val([](Circuit& q) { NOT(q, 0, 3); }) == !a);
        assert(val([](Circuit& q) { AND(q, 0, 1, 3); }) == (a & b));
        assert(val([](Circuit& q) { OR(q, 0, 1, 3); }) == (a | b));
        assert(val([](Circuit& q) { XOR(q, 0, 1, 3); }) == (a ^ b));
        assert(val([](Circuit& q) { NAND(q, 0, 1, 3); }) == !(a & b));
        assert(val([](Circuit& q) { NOR(q, 0, 1, 3); }) == !(a | b));
        assert(val([](Circuit& q) { MAJ(q, 0, 1, 2, 3); }) == (a + b + d >= 2));
        assert(val([](Circuit& q) { MUX(q, 0, 1, 2, 3); }) == (a ? b : d));
    }
    std::printf("Подсхемы NOT, AND, OR, XOR, NAND, NOR, MAJ, MUX проверены\n");
}

int main() {
    check_prims();
    basic().save("f_basic.txt");
    optimized().save("f_opt.txt");
    const std::vector<std::pair<const char*, Circuit>> vers = {{"базовая", basic()}, {"оптимизированная", optimized()}};
    std::mt19937_64 rng(5);
    for (auto& [name, f] : vers) {
        std::printf("\n%s\nA B C D | F классич. | F квант. (из 1024) | ancilla=0 | статус\n", name);
        for (int v = 0; v < 16; ++v) {
            int a = v >> 3 & 1, b = v >> 2 & 1, c = v >> 1 & 1, d = v & 1;
            State s = run(with_input(f, v));
            double p1 = 0, clean = 0, inputs = 0;
            size_t in = a | b << 1 | c << 2 | d << 3;
            for (size_t i = 0; i < s.size(); ++i) {
                double p = std::norm(s[i]);
                if (i >> OUT & 1) p1 += p;
                if ((i >> 5) == 0) clean += p;
                if ((i & 15) == in) inputs += p;
            }
            int want = classic(a, b, c, d), ones = sample(p1, 1024, rng);
            bool ok = ones == (want ? 1024 : 0) && std::abs(clean - 1) < 1e-9 && std::abs(inputs - 1) < 1e-9;
            std::printf("%d %d %d %d |          %d |       %d (%4d/1024) |        %s | %s\n", a, b, c, d, want,
                        ones > 512, want ? ones : 1024 - ones, clean > .5 ? "да" : "нет", ok ? "OK" : "FAIL");
            assert(ok);
        }
    }
    std::printf("\nсхема            | кубитов | ancilla | CX | CCX | глубина | после transpile: CX, глубина\n");
    for (auto& [name, f] : vers) {
        Circuit t = transpile(f);
        for (int v = 0; v < 32; ++v) {                     // разложение не меняет схему
            State x = run(f, v), y = run(t, v);
            for (size_t i = 0; i < x.size(); ++i) assert(std::abs(x[i] - y[i]) < 1e-9);
        }
        std::printf("%-32s | %7d | %7d | %2d | %3d | %7d | %d, %d\n", name, f.n, f.n - 5, f.count(CX), f.count(CCX),
                    f.depth(), t.count(CX), t.depth());
    }
}

#pragma once
// Задания 2 и 3, вариант 5: F = (A OR C) XOR (B AND D)
#include "qsim.hpp"

// Логические подсхемы: все XOR-ят результат в целевой кубит t, входы не меняют
inline void NOT(Circuit& c, int a, int t) { c.cx(a, t); c.x(t); }
inline void AND(Circuit& c, int a, int b, int t) { c.ccx(a, b, t); }
inline void XOR(Circuit& c, int a, int b, int t) { c.cx(a, t); c.cx(b, t); }
inline void OR(Circuit& c, int a, int b, int t) { XOR(c, a, b, t); AND(c, a, b, t); }
inline void NAND(Circuit& c, int a, int b, int t) { AND(c, a, b, t); c.x(t); }
inline void NOR(Circuit& c, int a, int b, int t) { OR(c, a, b, t); c.x(t); }
inline void MAJ(Circuit& c, int a, int b, int d, int t) { AND(c, a, b, t); AND(c, a, d, t); AND(c, b, d, t); }
inline void MUX(Circuit& c, int s, int a, int b, int t) { AND(c, s, a, t); c.x(s); AND(c, s, b, t); c.x(s); }

enum { A, B, C, D, OUT };
// Базовая: каждый промежуточный результат в свой ancilla (5, 6, 7), затем uncompute
inline Circuit basic() {
    Circuit comp(8);
    OR(comp, A, C, 5);
    AND(comp, B, D, 6);
    XOR(comp, 5, 6, 7);
    Circuit q = comp;
    q.cx(7, OUT);
    q.append(comp.inverse());
    return q;
}
// Оптимизированная: XOR накапливается прямо в выходном кубите
inline Circuit optimized() {
    Circuit q(5);
    OR(q, A, C, OUT);
    AND(q, B, D, OUT);
    return q;
}
inline int classic(int a, int b, int c, int d) { return (a | c) ^ (b & d); }
inline Circuit with_input(const Circuit& f, int v) {       // v = ABCD
    Circuit q(f.n);
    for (int i = 0; i < 4; ++i) if (v >> (3 - i) & 1) q.x(i);
    q.append(f);
    return q;
}

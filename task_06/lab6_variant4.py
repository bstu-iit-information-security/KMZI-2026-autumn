"""
Лабораторная работа №6. Вариант 4.
Алгоритмы Дойча, Дойча—Йожи и Шора.

Примечание: исходный текст методички ссылается на пример twobit_function(1..4),
но определения функций в переданном файле отсутствуют. Здесь явно используется
стандартный набор: f1=0, f2=1, f3=x, f4=NOT x.
"""

from __future__ import annotations

import math
import random
from fractions import Fraction
from math import gcd
from typing import Iterable

import numpy as np
from sympy import factorint, totient

from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector, partial_trace
from qiskit.circuit.library import UnitaryGate, QFT
from qiskit.quantum_info import Statevector, partial_trace
from qiskit_aer import AerSimulator


SEED = 42
SHOTS = 1024
N_VARIANT = 21
A_VARIANT = 4
A_SUCCESS = 2

# Порядок значений: f(0), f(1).
DEUTSCH_TRUTH_TABLES = {
    1: [0, 0],       # постоянная 0
    2: [1, 1],       # постоянная 1
    3: [0, 1],       # сбалансированная x
    4: [1, 0],       # сбалансированная NOT x
}


def deutsch_oracle(table: Iterable[int]) -> QuantumCircuit:
    """Оракул Uf: |x>|y> -> |x>|y XOR f(x)>."""
    vals = list(table)
    if len(vals) != 2 or any(v not in (0, 1) for v in vals):
        raise ValueError("Для алгоритма Дойча нужна таблица из двух битов.")
    oracle = QuantumCircuit(2, name="Uf")
    # Для f(0)=1 применяем X к целевому кубиту.
    if vals[0]:
        oracle.x(1)
    # Разность f(0) XOR f(1) реализуется CNOT.
    if vals[0] != vals[1]:
        oracle.cx(0, 1)
    return oracle


def deutsch_circuit(oracle: QuantumCircuit, measure: bool = True,
                    remove_target_x: bool = False,
                    remove_first_h: bool = False) -> QuantumCircuit:
    qc = QuantumCircuit(2, 1 if measure else 0)
    if not remove_first_h:
        qc.h(0)
    if not remove_target_x:
        qc.x(1)
    qc.h(1)
    qc.compose(oracle, qubits=[0, 1], inplace=True)
    if measure:
        qc.h(0)
        qc.measure(0, 0)
    return qc


def deutsch_type_from_bit(bit: int) -> str:
    return "сбалансированная" if bit == 1 else "постоянная"


def run_counts(qc: QuantumCircuit, shots: int = SHOTS, seed: int = SEED):
    sim = AerSimulator()
    compiled = transpile(qc, sim, seed_transpiler=seed)
    return sim.run(compiled, shots=shots, seed_simulator=seed).result().get_counts()


def deutsch_decide(oracle: QuantumCircuit) -> str:
    """Чёрный ящик: один вызов oracle.to_gate(), содержимое оракула не анализируется."""
    gate = oracle.to_gate()
    qc = QuantumCircuit(2, 1)
    qc.h(0)
    qc.x(1)
    qc.h(1)
    qc.append(gate, [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    counts = run_counts(qc, shots=256)
    bit = max(counts, key=counts.get)
    return deutsch_type_from_bit(int(bit[-1]))


def classical_deutsch_type(table):
    return "постоянная" if table[0] == table[1] else "сбалансированная"


def dj_oracle_from_truth_table(f_vals: Iterable[int]) -> QuantumCircuit:
    """Строит Uf для n входных кубитов и одного целевого."""
    vals = list(f_vals)
    size = len(vals)
    n = int(round(math.log2(size)))
    if 2 ** n != size or n < 1:
        raise ValueError("Длина таблицы должна быть степенью двойки.")
    if any(v not in (0, 1) for v in vals):
        raise ValueError("Значения таблицы должны быть 0 или 1.")
    oracle = QuantumCircuit(n + 1, name="Uf")
    for x, value in enumerate(vals):
        if value:
            zero_controls = [i for i in range(n) if ((x >> i) & 1) == 0]
            for q in zero_controls:
                oracle.x(q)
            oracle.mcx(list(range(n)), n)
            for q in zero_controls:
                oracle.x(q)
    return oracle


def dj_circuit(oracle: QuantumCircuit, n: int, measure=True):
    qc = QuantumCircuit(n + 1, n if measure else 0)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(oracle, qubits=range(n + 1), inplace=True)
    qc.h(range(n))
    if measure:
        qc.measure(range(n), range(n))
    return qc


def classify_oracle_by_truth_table(oracle: QuantumCircuit, n: int) -> str:
    """Определяет тип по самой схеме: перебирает входы и читает целевой кубит."""
    sim = AerSimulator()
    outputs = []
    for x in range(2 ** n):
        qc = QuantumCircuit(n + 1, 1)
        for i in range(n):
            if (x >> i) & 1:
                qc.x(i)
        qc.compose(oracle, qubits=range(n + 1), inplace=True)
        qc.measure(n, 0)
        counts = sim.run(transpile(qc, sim), shots=1).result().get_counts()
        outputs.append(int(max(counts, key=counts.get)))
    return "постоянная" if len(set(outputs)) == 1 else (
        "сбалансированная" if sum(outputs) == 2 ** (n - 1) else "ни постоянная, ни сбалансированная"
    )


def dj_answer(counts, n):
    # Любой ненулевой битовый результат означает сбалансированную.
    keys = list(counts)
    return "постоянная" if all(int(k.replace(" ", ""), 2) == 0 for k in keys) else "сбалансированная"


def random_balanced_table(n, rng):
    values = [0] * (2 ** n)
    ones = rng.sample(range(2 ** n), 2 ** (n - 1))
    for i in ones:
        values[i] = 1
    return values


def random_function_table(n, rng):
    return [rng.randrange(2) for _ in range(2 ** n)]


def order_mod(a: int, N: int) -> int:
    if gcd(a, N) != 1:
        raise ValueError("Основание должно быть взаимно простым с N.")
    value = 1
    for r in range(1, N * N + 1):
        value = (value * a) % N
        if value == 1:
            return r
    raise RuntimeError("Порядок не найден в допустимом диапазоне.")


def modular_multiplication_gate(b: int, N: int, n: int) -> UnitaryGate:
    """Унитарная перестановка |x> -> |b*x mod N> для x<N; прочие состояния фиксируются."""
    dim = 2 ** n
    matrix = np.zeros((dim, dim), dtype=complex)
    for x in range(dim):
        y = (b * x) % N if x < N else x
        matrix[y, x] = 1.0
    return UnitaryGate(matrix, label=f"×{b} mod {N}")


def build_order_finding_circuit(N: int, a: int, m: int | None = None,
                                measure: bool = True) -> QuantumCircuit:
    n = math.ceil(math.log2(N))
    if m is None:
        m = 2 * n
    if gcd(a, N) != 1:
        raise ValueError("gcd(a,N) должен равняться 1.")
    qc = QuantumCircuit(m + n, m if measure else 0)
    target = list(range(m, m + n))
    # |1> в little-endian представлении.
    qc.x(target[0])
    qc.h(range(m))
    for k in range(m):
        b = pow(a, 2 ** k, N)
        if b != 1:
            gate = modular_multiplication_gate(b, N, n).control(1)
            qc.append(gate, [k] + target)
    iqft = QFT(m, inverse=True, do_swaps=True).to_gate(label="QFT†")
    qc.append(iqft, list(range(m)))
    if measure:
        qc.measure(range(m), range(m))
    return qc


def candidate_order_from_y(y: int, m: int, a: int, N: int):
    frac = Fraction(y, 2 ** m).limit_denominator(N)
    r = frac.denominator
    if r > 1 and pow(a, r, N) == 1:
        return r, frac
    # Иногда знаменатель дроби является делителем порядка.
    for multiple in range(2, N + 1):
        candidate = r * multiple
        if candidate <= N * N and pow(a, candidate, N) == 1:
            return candidate, frac
    return None, frac


def run_order_finding(N: int, a: int, m=None, shots=2000, seed=SEED):
    qc = build_order_finding_circuit(N, a, m=m)
    sim = AerSimulator()
    compiled = transpile(qc, sim, optimization_level=1, seed_transpiler=seed)
    counts = sim.run(compiled, shots=shots, seed_simulator=seed).result().get_counts()
    m_eff = 2 * math.ceil(math.log2(N)) if m is None else m
    rows = []
    successful = 0
    for bitstring, count in counts.items():
        y = int(bitstring.replace(" ", ""), 2)
        r, frac = candidate_order_from_y(y, m_eff, a, N)
        ok = r is not None
        successful += count if ok else 0
        rows.append({"y": y, "shots": count, "fraction": str(frac),
                     "candidate_order": r, "success": ok})
    return qc, counts, rows, successful / shots


def factor_from_order(N: int, a: int, r: int):
    if r % 2:
        return None
    x = pow(a, r // 2, N)
    if x == N - 1:
        return None
    d1, d2 = gcd(x - 1, N), gcd(x + 1, N)
    if 1 < d1 < N and 1 < d2 < N:
        return tuple(sorted((d1, d2)))
    return None


def shor_factor(N: int, bases: Iterable[int]):
    """Последовательно ищет множители только через порядок основания."""
    attempts = 0
    for a in bases:
        attempts += 1
        g = gcd(a, N)
        if 1 < g < N:
            p, q = sorted((g, N // g))
            return p, q, a, attempts
        if g != 1:
            continue
        r = order_mod(a, N)
        factors = factor_from_order(N, a, r)
        if factors:
            p, q = factors
            assert p * q == N
            assert 1 < p < N and 1 < q < N
            assert {p: 1, q: 1} == dict(factorint(N))
            return p, q, a, attempts
    return None, None, None, attempts


def monte_carlo_classical_error(n=3, q=3, trials=10000, seed=SEED):
    rng = random.Random(seed)
    size = 2 ** n
    balanced = [0] * (size // 2) + [1] * (size // 2)
    errors = 0
    for _ in range(trials):
        sample = rng.sample(range(size), q)
        observed = {balanced[i] for i in sample}
        if len(observed) == 1:
            errors += 1
    empirical = errors / trials
    theoretical = 2 * math.comb(size // 2, q) / math.comb(size, q)
    return empirical, theoretical


def main():
    print("Лабораторная работа №6 — вариант 4")
    print("\nЗадание 1. Алгоритм Дойча")
    for idx, table in DEUTSCH_TRUTH_TABLES.items():
        oracle = deutsch_oracle(table)
        counts = run_counts(deutsch_circuit(oracle), shots=SHOTS)
        result = deutsch_type_from_bit(int(max(counts, key=counts.get)[-1]))
        expected = classical_deutsch_type(table)
        print(f"Оракул {idx}: {result}; классический ответ: {expected}; counts={counts}")
        assert result == expected
        assert deutsch_decide(oracle) == expected

    print("\nЗадание 2. Алгоритм Дойча—Йожи (n=2)")
    rng = random.Random(SEED)
    for i in range(5):
        table = random_balanced_table(2, rng) if i % 2 else [rng.randrange(2)] * 4
        oracle = dj_oracle_from_truth_table(table)
        counts = run_counts(dj_circuit(oracle, 2), shots=SHOTS, seed=SEED + i)
        answer = dj_answer(counts, 2)
        true_type = "постоянная" if len(set(table)) == 1 else (
            "сбалансированная" if sum(table) == 2 else "ни постоянная, ни сбалансированная"
        )
        print(f"Таблица={table}; ответ={answer}; истинный тип={true_type}; counts={counts}")
        assert answer == true_type

    print("\nЗадание 3. Алгоритм Шора")
    N, a = N_VARIANT, A_VARIANT
    print(f"N={N}, a={a}, gcd={gcd(a,N)}, factorint={factorint(N)}, r={order_mod(a,N)}")
    assert gcd(a, N) == 1
    assert order_mod(a, N) == 3
    qc, counts, rows, p_hat = run_order_finding(N, a, shots=2000)
    print(f"Доля восстановленных порядков: {p_hat:.4f}; phi(r)/r={int(totient(3))/3:.4f}")
    print("Результаты измерений:", rows[:10])
    assert factor_from_order(N, a, 3) is None

    print("\nЗадание 4. Пять независимых запусков, по 1024 shots")
    rates = []
    for seed in range(5):
        _, _, _, rate = run_order_finding(N, a, shots=1024, seed=SEED + 100 + seed)
        rates.append(rate)
        print(f"Запуск {seed+1}: p_hat={rate:.4f}")
    print(f"Среднее={np.mean(rates):.4f}; стандартное отклонение={np.std(rates, ddof=1):.4f}")
    theoretical_p = float(totient(3)) / 3
    T = math.ceil(math.log(0.01) / math.log(1 - theoretical_p))
    print(f"Теория phi(r)/r={theoretical_p:.4f}; повторов для >=99%: T={T}")

    print("\nПереход к основанию a'=2")
    r2 = order_mod(2, 21)
    factors = factor_from_order(21, 2, r2)
    print(f"r(2 mod 21)={r2}; множители={factors}")
    assert r2 == 6 and factors == (3, 7)

    print("\nЗадание 6. shor_factor")
    result = shor_factor(21, [4, 2])
    print("Результат:", result)
    assert result[:3] == (3, 7, 2)
    print("\nВсе встроенные проверки пройдены.")


if __name__ == "__main__":
    main()

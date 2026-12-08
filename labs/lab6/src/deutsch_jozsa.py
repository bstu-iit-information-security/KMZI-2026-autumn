"""Задание 2: алгоритм Дойча-Йожи."""

from __future__ import annotations

import math

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator

from .oracles import classify_truth_table, dj_function, dj_from_truth_table, truth_table_from_oracle
from .quantum_utils import print_table, probabilities_of


def build_dj_circuit(oracle: QuantumCircuit, n: int, *, measure: bool = False) -> QuantumCircuit:
    """Схема Дойча-Йожи для n входных кубитов и одного целевого."""
    if oracle.num_qubits != n + 1:
        raise ValueError("у оракула должно быть n + 1 кубитов")
    circuit = QuantumCircuit(n + 1, n if measure else 0)
    circuit.x(n)
    circuit.h(range(n + 1))
    circuit.barrier()
    gate = oracle.to_gate()
    gate.name = "U_f"
    circuit.append(gate, list(range(n + 1)))
    circuit.barrier()
    circuit.h(range(n))
    if measure:
        circuit.measure(range(n), range(n))
    return circuit


def dj_counts(oracle: QuantumCircuit, n: int, shots: int = 1024, seed: int = 12345) -> dict[str, int]:
    """Запустить схему Дойча-Йожи с измерением управляющего регистра."""
    circuit = build_dj_circuit(oracle, n, measure=True)
    backend = AerSimulator()
    circuit = transpile(circuit, backend=backend, optimization_level=1, seed_transpiler=seed)
    return backend.run(circuit, shots=shots, seed_simulator=seed).result().get_counts()


def dj_probability_zero(oracle: QuantumCircuit, n: int) -> float:
    """Точная вероятность исхода |00...0> на управляющем регистре."""
    circuit = build_dj_circuit(oracle, n, measure=False)
    probabilities = probabilities_of(circuit)
    mask = (1 << n) - 1
    indices = np.arange(len(probabilities))
    return float(probabilities[(indices & mask) == 0].sum())


def dj_decide(oracle: QuantumCircuit, n: int) -> str:
    """Классифицировать функцию по точному распределению."""
    p_zero = dj_probability_zero(oracle, n)
    if p_zero > 1.0 - 1e-9:
        return "постоянная"
    if p_zero < 1e-9:
        return "сбалансированная"
    return "вне обещания"


def probabilistic_error(n: int, q: int) -> float:
    """Вероятность ошибки классического вероятностного алгоритма."""
    size = 1 << n
    if q < 1 or q > size:
        raise ValueError("q должно быть от 1 до 2^n")
    if q > size // 2:
        return 0.0
    return 2.0 * math.comb(size // 2, q) / math.comb(size, q)


def min_q(n: int, threshold: float = 0.01) -> int:
    """Минимальное q с вероятностью ошибки не больше threshold."""
    for q in range(1, (1 << n) + 1):
        if probabilistic_error(n, q) <= threshold:
            return q
    raise AssertionError("не удалось найти q")


def monte_carlo_balanced_error(
    n: int,
    q: int,
    trials: int = 50_000,
    seed: int = 2026,
) -> float:
    """Монте-Карло для вероятности ошибки на случайной сбалансированной функции."""
    rng = np.random.default_rng(seed)
    size = 1 << n
    errors = 0
    for _ in range(trials):
        f_vals = np.zeros(size, dtype=np.int8)
        ones = rng.choice(size, size=size // 2, replace=False)
        f_vals[ones] = 1
        inputs = rng.choice(size, size=q, replace=False)
        outputs = f_vals[inputs]
        if np.all(outputs == outputs[0]):
            errors += 1
    return errors / trials


def _random_constant_or_balanced(n: int, kind: str, rng: np.random.Generator) -> list[int]:
    size = 1 << n
    if kind == "постоянная":
        value = int(rng.integers(0, 2))
        return [value] * size
    if kind == "сбалансированная":
        values = [0] * size
        ones = rng.choice(size, size=size // 2, replace=False)
        for index in ones:
            values[int(index)] = 1
        return values
    raise ValueError("kind должен быть 'постоянная' или 'сбалансированная'")


def run_task2(shots: int = 1024, seed: int = 2026) -> dict[str, object]:
    print("=" * 78)
    print("Задание 2. Алгоритм Дойча-Йожи")
    print("=" * 78)

    n_variant = 4
    rng = np.random.default_rng(seed)

    # 2.1. Пять случайных оракулов для n=4.
    print(f"\n2.1. Пять случайных оракулов dj_function({n_variant})")
    rows_21 = []
    for index in range(5):
        oracle = dj_function(n_variant, rng)
        truth = truth_table_from_oracle(oracle, n_variant)
        true_type = classify_truth_table(truth)
        assert true_type in ("постоянная", "сбалансированная"), true_type
        counts = dj_counts(oracle, n_variant, shots=shots, seed=seed + 100 + index)
        top = max(counts, key=counts.get)
        answer = "постоянная" if top == "0" * n_variant else "сбалансированная"
        assert answer == true_type, (index, top, answer, true_type)
        rows_21.append(
            (
                index + 1,
                "".join(str(bit) for bit in truth),
                top,
                answer,
                true_type,
                "OK",
            )
        )
    print_table(
        ("Оракул", "f(x)", "Старший исход", "Ответ", "Истинный тип", "Статус"),
        rows_21,
    )

    # 2.2. dj_from_truth_table для n=2,3,4.
    print("\n2.2. dj_from_truth_table: по 50 постоянных и 50 сбалансированных функций")
    rows_22 = []
    for n in (2, 3, 4):
        checked = 0
        for kind in ("постоянная", "сбалансированная"):
            for _ in range(50):
                truth = _random_constant_or_balanced(n, kind, rng)
                oracle = dj_from_truth_table(truth)
                answer = dj_decide(oracle, n)
                assert answer == kind, (n, kind, answer)
                checked += 1
        # Дополнительная проверка через выборку для одного оракула каждого n.
        sample_truth = _random_constant_or_balanced(n, "сбалансированная", rng)
        sample_oracle = dj_from_truth_table(sample_truth)
        counts = dj_counts(sample_oracle, n, shots=shots, seed=seed + 200 + n)
        sample_answer = "постоянная" if counts.get("0" * n, 0) == shots else "сбалансированная"
        assert sample_answer == "сбалансированная"
        rows_22.append((n, checked, shots, counts.get("0" * n, 0), sample_answer))
    print_table(
        ("n", "Проверено точно", "Shots в выборке", "Нулевой исход", "Ответ по выборке"),
        rows_22,
    )

    # 2.3. Функции вне обещания при n=3.
    print("\n2.3. n=3, функции с 1, 2 и 3 единицами (вне обещания)")
    n_other = 3
    rows_23 = []
    for ones_count in (1, 2, 3):
        truth = [1] * ones_count + [0] * ((1 << n_other) - ones_count)
        oracle = dj_from_truth_table(truth)
        exact_p0 = dj_probability_zero(oracle, n_other)
        formula = ((1 << n_other) - 2 * ones_count) ** 2 / (1 << (2 * n_other))
        counts = dj_counts(oracle, n_other, shots=20_000, seed=seed + 300 + ones_count)
        empirical = counts.get("0" * n_other, 0) / 20_000
        sigma = math.sqrt(max(formula * (1.0 - formula), 0.0) / 20_000)
        assert abs(exact_p0 - formula) < 1e-9, (ones_count, exact_p0, formula)
        assert abs(empirical - formula) <= 5.0 * sigma + 1e-9, (ones_count, empirical, formula, sigma)
        rows_23.append(
            (
                ones_count,
                f"{formula:.6f}",
                f"{exact_p0:.6f}",
                f"{empirical:.6f}",
                f"{sigma:.6f}",
                "OK",
            )
        )
    print_table(
        ("Единиц", "Формула P(0...0)", "Точная P", "20k shots", "σ", "Статус"),
        rows_23,
    )
    print("P(0...0)>0 и для функций вне обещания, поэтому нулевой исход сам по себе")
    print("не доказывает постоянство функции.")

    # 2.4. n=2..7: метрики, корректность, запросные оценки.
    print("\n2.4. n=2..7: метрики и сравнение с классическими алгоритмами")
    rows_24 = []
    backend = AerSimulator()
    for n in range(2, 8):
        oracle = dj_function(n, rng)
        truth = truth_table_from_oracle(oracle, n)
        true_type = classify_truth_table(truth)
        answer = dj_decide(oracle, n)
        assert answer == true_type, (n, answer, true_type)

        circuit = build_dj_circuit(oracle, n, measure=True)
        transpiled = transpile(
            circuit,
            backend=backend,
            optimization_level=1,
            seed_transpiler=seed + n,
        )
        rows_24.append(
            {
                "n": n,
                "qubits": circuit.num_qubits,
                "depth": transpiled.depth(),
                "size": transpiled.size(),
                "deterministic": (1 << (n - 1)) + 1,
                "probabilistic": min_q(n),
                "quantum": 1,
            }
        )
    print_table(
        ("n", "Кубиты", "Глубина", "Размер", "Классич. дет.", "Классич. вероятн.", "Квант."),
        [
            (
                row["n"],
                row["qubits"],
                row["depth"],
                row["size"],
                row["deterministic"],
                row["probabilistic"],
                row["quantum"],
            )
            for row in rows_24
        ],
    )

    mc_n, mc_q, mc_trials = 3, 3, 50_000
    mc_estimate = monte_carlo_balanced_error(mc_n, mc_q, trials=mc_trials, seed=seed + 777)
    mc_theory = probabilistic_error(mc_n, mc_q)
    assert abs(mc_estimate - mc_theory) < 0.01, (mc_estimate, mc_theory)
    print(
        f"\nМонте-Карло для n={mc_n}, q={mc_q}: оценка {mc_estimate:.6f}, "
        f"теория {mc_theory:.6f} (= 1/7), испытаний {mc_trials}."
    )

    return {
        "rows_21": rows_21,
        "rows_22": rows_22,
        "rows_23": rows_23,
        "rows_24": rows_24,
        "mc_estimate": mc_estimate,
        "mc_theory": mc_theory,
    }

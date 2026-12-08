"""Задание 1: полные сумматоры и цепочка переноса."""

from __future__ import annotations

import itertools
from typing import Sequence

import numpy as np
from qiskit import QuantumCircuit

from .quantum_utils import (
    circuit_metrics,
    most_probable_bits,
    print_table,
    probabilities_of,
    sample_counts,
    statevector_of,
)


def add_full_adder(qc: QuantumCircuit, a: int, b: int, x: int, s: int, c: int) -> None:
    """Добавить полный сумматор в схему.

    Входы: ``a``, ``b``, ``x`` (carry in). Выходы: ``s`` (sum), ``c`` (carry out).
    Кубиты ``s`` и ``c`` должны быть в состоянии |0>. Входные кубиты не меняются:
    ``b`` временно используется как рабочий и восстанавливается.
    """
    qc.cx(a, s)
    qc.cx(b, s)
    qc.cx(x, s)

    qc.ccx(a, b, c)
    qc.cx(a, b)
    qc.ccx(x, b, c)
    qc.cx(a, b)


def full_adder_5q() -> QuantumCircuit:
    """Полный сумматор на пяти кубитах без вспомогательных кубитов.

    Порядок кубитов: A=0, B=1, X=2, S=3, C=4.
    """
    qc = QuantumCircuit(5)
    add_full_adder(qc, 0, 1, 2, 3, 4)
    return qc


def add_half_adder(qc: QuantumCircuit, a: int, b: int, s: int, c: int) -> None:
    """Полусумматор: S = A xor B, C = A and B."""
    qc.cx(a, s)
    qc.cx(b, s)
    qc.ccx(a, b, c)


def full_adder_from_half_adders() -> QuantumCircuit:
    """Полный сумматор из двух полусумматоров и логического ИЛИ.

    Кубиты: A=0, B=1, X=2, S=3, C=4; ancilla h1=5, c1=6, c2=7.
    """
    qc = QuantumCircuit(8)
    a, b, x, s, c = 0, 1, 2, 3, 4
    h1, c1, c2 = 5, 6, 7

    add_half_adder(qc, a, b, h1, c1)
    add_half_adder(qc, h1, x, s, c2)
    # C = c1 OR c2, выход C изначально |0>.
    qc.cx(c1, c)
    qc.cx(c2, c)
    qc.ccx(c1, c2, c)
    return qc


def ripple_carry_adder(n: int) -> tuple[QuantumCircuit, dict[str, list[int]]]:
    """Сумматор двух ``n``-битных чисел с последовательным переносом.

    Раскладка кубитов:
    ``a[0..n-1]``, ``b[0..n-1]``, ``s[0..n-1]``, ``c[0..n]``,
    где ``c[0]`` — входной перенос (|0>), ``c[n]`` — старший бит суммы.
    """
    if n < 1:
        raise ValueError("n должно быть положительным")

    a = list(range(0, n))
    b = list(range(n, 2 * n))
    s = list(range(2 * n, 3 * n))
    c = list(range(3 * n, 4 * n + 1))

    qc = QuantumCircuit(4 * n + 1)
    for i in range(n):
        add_full_adder(qc, a[i], b[i], c[i], s[i], c[i + 1])
    return qc, {"a": a, "b": b, "s": s, "c": c}


def _state_index(qc: QuantumCircuit) -> int:
    probabilities = probabilities_of(qc)
    index = int(np.argmax(probabilities))
    if probabilities[index] < 1.0 - 1e-9:
        raise AssertionError("схема не является детерминированной на данном входе")
    return index


def _prepared_adder(adder: QuantumCircuit, inputs: Sequence[tuple[int, int]]) -> QuantumCircuit:
    """Схема с подготовленными входами и последующим сумматором."""
    qc = QuantumCircuit(adder.num_qubits)
    for qubit, bit in inputs:
        if bit:
            qc.x(qubit)
    qc.compose(adder, inplace=True)
    return qc


def verify_full_adder_5q() -> list[dict[str, int]]:
    rows: list[dict[str, int]] = []
    for a, b, x in itertools.product((0, 1), repeat=3):
        qc = _prepared_adder(full_adder_5q(), [(0, a), (1, b), (2, x)])
        index = _state_index(qc)
        s = (index >> 3) & 1
        c = (index >> 4) & 1
        expected_s = (a + b + x) & 1
        expected_c = (a + b + x) >> 1
        assert (s, c) == (expected_s, expected_c), (a, b, x, s, c)
        rows.append(
            {
                "A": a,
                "B": b,
                "X": x,
                "S_expected": expected_s,
                "C_expected": expected_c,
                "S_got": s,
                "C_got": c,
            }
        )
    return rows


def verify_full_adder_half_adders() -> list[dict[str, int]]:
    rows: list[dict[str, int]] = []
    for a, b, x in itertools.product((0, 1), repeat=3):
        qc = _prepared_adder(full_adder_from_half_adders(), [(0, a), (1, b), (2, x)])
        index = _state_index(qc)
        s = (index >> 3) & 1
        c = (index >> 4) & 1
        expected_s = (a + b + x) & 1
        expected_c = (a + b + x) >> 1
        assert (s, c) == (expected_s, expected_c), (a, b, x, s, c)
        rows.append(
            {
                "A": a,
                "B": b,
                "X": x,
                "S_expected": expected_s,
                "C_expected": expected_c,
                "S_got": s,
                "C_got": c,
            }
        )
    return rows


def verify_ripple_carry(n: int) -> dict[str, int]:
    """Проверить все пары ``a, b`` для ``n``-битного сумматора."""
    total_pairs = 0
    for a_value in range(1 << n):
        for b_value in range(1 << n):
            adder, layout = ripple_carry_adder(n)
            qc = QuantumCircuit(adder.num_qubits)
            for i, qubit in enumerate(layout["a"]):
                if (a_value >> i) & 1:
                    qc.x(qubit)
            for i, qubit in enumerate(layout["b"]):
                if (b_value >> i) & 1:
                    qc.x(qubit)
            qc.compose(adder, inplace=True)

            index = _state_index(qc)
            sum_value = 0
            for i, qubit in enumerate(layout["s"]):
                sum_value |= ((index >> qubit) & 1) << i
            carry = (index >> layout["c"][n]) & 1
            result = (carry << n) | sum_value

            # Входные регистры должны остаться неизменными.
            got_a = 0
            got_b = 0
            for i, qubit in enumerate(layout["a"]):
                got_a |= ((index >> qubit) & 1) << i
            for i, qubit in enumerate(layout["b"]):
                got_b |= ((index >> qubit) & 1) << i

            assert got_a == a_value and got_b == b_value, (n, a_value, b_value, got_a, got_b)
            assert result == a_value + b_value, (n, a_value, b_value, result)
            total_pairs += 1
    return {"n": n, "pairs": total_pairs, **circuit_metrics(ripple_carry_adder(n)[0])}


def run_task1(shots: int = 1024) -> dict[str, object]:
    print("=" * 78)
    print("Задание 1. Полные сумматоры")
    print("=" * 78)

    # 1.1. Полный сумматор для A=1, B=0, X=1.
    qc = QuantumCircuit(5)
    qc.x(0)  # A = 1
    qc.x(2)  # X = 1
    qc.compose(full_adder_5q(), inplace=True)
    probabilities = probabilities_of(qc)
    index = int(np.argmax(probabilities))
    bits, probability = most_probable_bits(probabilities, 5)
    counts = sample_counts(probabilities, shots, seed=12345)
    statevector = statevector_of(qc)
    nonzero = [
        (format(i, "05b"), complex(statevector[i]))
        for i in range(len(statevector))
        if abs(statevector[i]) > 1e-9
    ]

    print("\n1.1. Входы A=1, B=0, X=1")
    print(f"Состояние: |{bits}> (вероятность {probability:.6f})")
    print(f"Ненулевые амплитуды: {nonzero}")
    print(f"Измерения, shots={shots}: {counts.tolist()}")
    print("Ожидалось: S=0, C=1 (1+0+1 = 10₂), то есть |C S X B A> = |10101>.")

    # 1.2. Проверка 5-кубитного сумматора на всех входах.
    rows_5q = verify_full_adder_5q()
    print("\n1.2. Таблица истинности 5-кубитного полного сумматора")
    print_table(
        ("A", "B", "X", "S ожид.", "C ожид.", "S получ.", "C получ."),
        [
            (row["A"], row["B"], row["X"], row["S_expected"], row["C_expected"], row["S_got"], row["C_got"])
            for row in rows_5q
        ],
    )
    print("Все 8 наборов проверены через assert.")

    # 1.3. Полный сумматор из двух полусумматоров.
    rows_half = verify_full_adder_half_adders()
    print("\n1.3. Таблица истинности сумматора из двух полусумматоров и OR")
    print_table(
        ("A", "B", "X", "S ожид.", "C ожид.", "S получ.", "C получ."),
        [
            (row["A"], row["B"], row["X"], row["S_expected"], row["C_expected"], row["S_got"], row["C_got"])
            for row in rows_half
        ],
    )

    metrics_5q = circuit_metrics(full_adder_5q())
    metrics_half = circuit_metrics(full_adder_from_half_adders())
    print("\nСравнение реализаций полного сумматора")
    print_table(
        ("Реализация", "Кубиты", "CX", "CCX", "Глубина", "Размер"),
        [
            ("5 кубитов, X/CX/CCX", metrics_5q["qubits"], metrics_5q["cx"], metrics_5q["ccx"], metrics_5q["depth"], metrics_5q["size"]),
            ("2 полусумматора + OR", metrics_half["qubits"], metrics_half["cx"], metrics_half["ccx"], metrics_half["depth"], metrics_half["size"]),
        ],
    )

    # 1.4. Цепочка переноса.
    ripple_metrics: dict[int, dict[str, int]] = {}
    for n in (2, 3, 4):
        result = verify_ripple_carry(n)
        ripple_metrics[n] = result
        print(
            f"\n1.4. Ripple-carry, n={n}: проверено {result['pairs']} пар; "
            f"кубитов={result['qubits']}, CX={result['cx']}, CCX={result['ccx']}, "
            f"глубина={result['depth']}"
        )

    print("\nРост глубины при увеличении разрядности:")
    print_table(
        ("n", "Кубиты", "CX", "CCX", "Глубина"),
        [
            (n, ripple_metrics[n]["qubits"], ripple_metrics[n]["cx"], ripple_metrics[n]["ccx"], ripple_metrics[n]["depth"])
            for n in (2, 3, 4)
        ],
    )

    return {
        "state_bits": bits,
        "state_probability": probability,
        "state_index": index,
        "counts": counts.tolist(),
        "truth_table_5q": rows_5q,
        "truth_table_half": rows_half,
        "metrics_5q": metrics_5q,
        "metrics_half": metrics_half,
        "ripple": ripple_metrics,
    }

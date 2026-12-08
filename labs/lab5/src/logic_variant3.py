"""Задание 2, вариант 3: F(A,B,C,D) = (A and not B) or (not C and D)."""

from __future__ import annotations

from dataclasses import dataclass
import itertools

import numpy as np
from qiskit import QuantumCircuit

from .quantum_utils import (
    circuit_metrics,
    print_table,
    probabilities_of,
    sample_counts,
)


@dataclass(frozen=True)
class Variant3Circuit:
    circuit: QuantumCircuit
    n_input: int
    output: int
    ancillas: list[int]
    optimized: bool


# --- Базовые логические элементы -------------------------------------------
# Все функции дописывают вентили в переданную схему. Выходной кубит
# предполагается находящимся в |0>; входные кубиты не изменяются.

def add_not(qc: QuantumCircuit, a: int, out: int) -> None:
    qc.x(out)
    qc.cx(a, out)


def add_and(qc: QuantumCircuit, a: int, b: int, out: int) -> None:
    qc.ccx(a, b, out)


def add_or(qc: QuantumCircuit, a: int, b: int, out: int) -> None:
    qc.cx(a, out)
    qc.cx(b, out)
    qc.ccx(a, b, out)


def add_xor(qc: QuantumCircuit, a: int, b: int, out: int) -> None:
    qc.cx(a, out)
    qc.cx(b, out)


def add_nand(qc: QuantumCircuit, a: int, b: int, out: int) -> None:
    add_and(qc, a, b, out)
    qc.x(out)


def add_nor(qc: QuantumCircuit, a: int, b: int, out: int) -> None:
    add_or(qc, a, b, out)
    qc.x(out)


def add_maj(qc: QuantumCircuit, a: int, b: int, c: int, out: int) -> None:
    qc.ccx(a, b, out)
    qc.ccx(a, c, out)
    qc.ccx(b, c, out)


# --- Схема варианта 3 -------------------------------------------------------

def build_variant3(optimized: bool = False) -> Variant3Circuit:
    """Собрать схему F = (A and not B) or (not C and D).

    Базовая версия хранит отрицания B и C в отдельных ancilla.
    Оптимизированная версия отрицает управляющие кубиты временными X,
    поэтому использует на две ancilla меньше.
    """
    a, b, c, d = 0, 1, 2, 3

    if optimized:
        n_qubits = 8
        t1, t2, res, out = 4, 5, 6, 7
        ancillas = [t1, t2, res]
        compute = QuantumCircuit(n_qubits)

        # t1 = A and not B
        compute.x(b)
        compute.ccx(a, b, t1)
        compute.x(b)

        # t2 = not C and D
        compute.x(c)
        compute.ccx(c, d, t2)
        compute.x(c)

        # res = t1 or t2
        compute.cx(t1, res)
        compute.cx(t2, res)
        compute.ccx(t1, t2, res)
    else:
        n_qubits = 10
        nb, nc, t1, t2, res, out = 4, 5, 6, 7, 8, 9
        ancillas = [nb, nc, t1, t2, res]
        compute = QuantumCircuit(n_qubits)

        # nb = not B, nc = not C
        compute.x(nb)
        compute.cx(b, nb)
        compute.x(nc)
        compute.cx(c, nc)

        # t1 = A and nb, t2 = nc and D
        compute.ccx(a, nb, t1)
        compute.ccx(nc, d, t2)

        # res = t1 or t2
        compute.cx(t1, res)
        compute.cx(t2, res)
        compute.ccx(t1, t2, res)

    # Копируем результат в отдельный выходной кубит и очищаем ancilla,
    # применяя inverse к вычислительному блоку.
    circuit = compute.copy()
    circuit.cx(res, out)
    circuit.compose(compute.inverse(), inplace=True)
    return Variant3Circuit(circuit, 4, out, ancillas, optimized)


def F_classic(a: int, b: int, c: int, d: int) -> int:
    return int((a and not b) or ((not c) and d))


def verify_variant3(vc: Variant3Circuit, shots: int = 1024) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []

    for a, b, c, d in itertools.product((0, 1), repeat=4):
        qc = QuantumCircuit(vc.circuit.num_qubits)
        for qubit, bit in ((0, a), (1, b), (2, c), (3, d)):
            if bit:
                qc.x(qubit)
        qc.compose(vc.circuit, inplace=True)

        probabilities = probabilities_of(qc)
        index = int(np.argmax(probabilities))
        if probabilities[index] < 1.0 - 1e-9:
            raise AssertionError("схема не детерминирована")

        f_quantum = (index >> vc.output) & 1
        ancilla_bits = [(index >> qubit) & 1 for qubit in vc.ancillas]
        f_expected = F_classic(a, b, c, d)

        assert f_quantum == f_expected, (a, b, c, d, f_quantum, f_expected)
        assert all(bit == 0 for bit in ancilla_bits), (a, b, c, d, ancilla_bits)

        counts = sample_counts(probabilities, shots, seed=100 + 16 * a + 8 * b + 4 * c + d)
        assert counts[index] == shots, (a, b, c, d, counts.tolist())

        rows.append(
            {
                "A": a,
                "B": b,
                "C": c,
                "D": d,
                "F_classic": f_expected,
                "F_quantum": f_quantum,
                "ancillas": "".join(str(bit) for bit in ancilla_bits),
                "status": "OK" if f_quantum == f_expected and counts[index] == shots else "FAIL",
            }
        )
    return rows


def run_task2(shots: int = 1024) -> dict[str, object]:
    print("=" * 78)
    print("Задание 2, вариант 3: F = (A and not B) or (not C and D)")
    print("=" * 78)

    base = build_variant3(optimized=False)
    optimized = build_variant3(optimized=True)

    rows_base = verify_variant3(base, shots=shots)
    rows_optimized = verify_variant3(optimized, shots=shots)

    print("\nБазовая версия (отдельные ancilla под отрицания и промежуточные значения)")
    print_table(
        ("A", "B", "C", "D", "F классич.", "F квант.", "ancilla", "статус"),
        [
            (row["A"], row["B"], row["C"], row["D"], row["F_classic"], row["F_quantum"], row["ancillas"], row["status"])
            for row in rows_base
        ],
    )

    print("\nОптимизированная версия (меньше ancilla)")
    print_table(
        ("A", "B", "C", "D", "F классич.", "F квант.", "ancilla", "статус"),
        [
            (row["A"], row["B"], row["C"], row["D"], row["F_classic"], row["F_quantum"], row["ancillas"], row["status"])
            for row in rows_optimized
        ],
    )

    metrics_base = circuit_metrics(base.circuit)
    metrics_optimized = circuit_metrics(optimized.circuit)
    print("\nСравнение версий")
    print_table(
        ("Версия", "Кубиты", "CX", "CCX", "X", "Глубина", "Размер"),
        [
            ("базовая", metrics_base["qubits"], metrics_base["cx"], metrics_base["ccx"], metrics_base["x"], metrics_base["depth"], metrics_base["size"]),
            ("оптимизированная", metrics_optimized["qubits"], metrics_optimized["cx"], metrics_optimized["ccx"], metrics_optimized["x"], metrics_optimized["depth"], metrics_optimized["size"]),
        ],
    )
    print("\nВсе 16 входов проверены через assert; ancilla возвращаются в |0>.")
    print(f"Выборка: по {shots} shots на каждый вход.")

    return {
        "rows_base": rows_base,
        "rows_optimized": rows_optimized,
        "metrics_base": metrics_base,
        "metrics_optimized": metrics_optimized,
    }

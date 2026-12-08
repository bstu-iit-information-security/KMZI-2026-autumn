"""Алгоритм Гровера: оракул, диффузор и вспомогательные функции."""

from __future__ import annotations

import math
from typing import Iterable, Sequence

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Operator, Statevector

from .quantum_utils import probabilities_of, sample_counts


def _check_marked(n: int, marked: str) -> None:
    if len(marked) != n or any(ch not in "01" for ch in marked):
        raise ValueError(f"ожидалась строка длины {n}, получено {marked!r}")


def build_oracle(n: int, marked: str) -> QuantumCircuit:
    """Фазовый оракул U_w: |w> -> -|w>, остальные базисные состояния не меняются.

    ``marked`` записывается как в Qiskit: старший бит слева (кубит ``n-1``),
    младший бит справа (кубит ``0``).
    """
    _check_marked(n, marked)
    qc = QuantumCircuit(n)

    # Переводим отмеченное состояние в |1...1>.
    for qubit, bit in enumerate(reversed(marked)):
        if bit == "0":
            qc.x(qubit)

    # MCZ: фаза -1 только у |1...1>.
    qc.mcp(np.pi, list(range(n - 1)), n - 1)

    # Возвращаем вычислительный базис.
    for qubit, bit in enumerate(reversed(marked)):
        if bit == "0":
            qc.x(qubit)

    return qc


def build_oracle_multi(n: int, marked_states: Iterable[str]) -> QuantumCircuit:
    """Оракул для набора отмеченных состояний: произведение фазовых инверсий."""
    qc = QuantumCircuit(n)
    for marked in marked_states:
        qc.compose(build_oracle(n, marked), inplace=True)
    return qc


def build_diffuser(n: int) -> QuantumCircuit:
    """Инверсия относительно среднего: H^n X^n MCZ X^n H^n."""
    qc = QuantumCircuit(n)
    qc.h(range(n))
    qc.x(range(n))
    qc.mcp(np.pi, list(range(n - 1)), n - 1)
    qc.x(range(n))
    qc.h(range(n))
    return qc


def build_grover(n: int, marked: str, iterations: int) -> QuantumCircuit:
    """Схема Гровера для одного отмеченного состояния."""
    _check_marked(n, marked)
    if iterations < 0:
        raise ValueError("iterations должно быть неотрицательным")
    qc = QuantumCircuit(n)
    qc.h(range(n))
    oracle = build_oracle(n, marked)
    diffuser = build_diffuser(n)
    for _ in range(iterations):
        qc.compose(oracle, inplace=True)
        qc.compose(diffuser, inplace=True)
    return qc


def build_grover_multi(n: int, marked_states: Sequence[str], iterations: int) -> QuantumCircuit:
    """Схема Гровера для набора отмеченных состояний."""
    for marked in marked_states:
        _check_marked(n, marked)
    qc = QuantumCircuit(n)
    qc.h(range(n))
    oracle = build_oracle_multi(n, marked_states)
    diffuser = build_diffuser(n)
    for _ in range(iterations):
        qc.compose(oracle, inplace=True)
        qc.compose(diffuser, inplace=True)
    return qc


def verify_oracle(n: int) -> None:
    """Проверить U_w|x> = (-1)^[x=w] |x> для всех базисных состояний."""
    dimension = 1 << n
    for x in range(dimension):
        marked = format(x, f"0{n}b")
        circuit = build_oracle(n, marked)
        state = Statevector.from_int(x, (2,) * n).evolve(circuit)
        expected = np.zeros(dimension, dtype=complex)
        expected[x] = -1.0
        if not np.allclose(state.data, expected, atol=1e-9):
            raise AssertionError(f"оракул неверен для n={n}, marked={marked}")


def diffuser_comparison(n: int) -> dict[str, float | str]:
    """Сравнить матрицу диффузора с 2|s><s| - I с точностью до знака."""
    dimension = 1 << n
    matrix = Operator(build_diffuser(n)).data
    s = np.ones(dimension, dtype=complex) / math.sqrt(dimension)
    target = 2.0 * np.outer(s, np.conj(s)) - np.eye(dimension, dtype=complex)
    diff_plus = float(np.max(np.abs(matrix - target)))
    diff_minus = float(np.max(np.abs(matrix + target)))
    sign = "+" if diff_plus <= diff_minus else "-"
    return {
        "n": n,
        "diff_plus": diff_plus,
        "diff_minus": diff_minus,
        "sign": sign,
        "verified": min(diff_plus, diff_minus) < 1e-9,
    }


def marked_index(marked: str) -> int:
    return int(marked, 2)


def probability_marked(circuit: QuantumCircuit, marked: str) -> float:
    probabilities = probabilities_of(circuit)
    return float(probabilities[marked_index(marked)])


def probabilities_for_set(n: int, marked_states: Sequence[str], iterations: int) -> np.ndarray:
    circuit = build_grover_multi(n, marked_states, iterations)
    return probabilities_of(circuit)


def probability_set(circuit: QuantumCircuit, marked_indices: Sequence[int]) -> float:
    probabilities = probabilities_of(circuit)
    return float(sum(probabilities[index] for index in marked_indices))


def first_local_max(values: Sequence[float]) -> int:
    """Первый локальный максимум (не считая краёв)."""
    for k in range(1, len(values) - 1):
        if values[k] >= values[k - 1] and values[k] >= values[k + 1]:
            return k
    return int(np.argmax(values))


def theory_iterations(N: int, M: int = 1) -> int:
    return int(math.floor(math.pi / 4.0 * math.sqrt(N / M)))


def theta_for(N: int, M: int = 1) -> float:
    return math.asin(math.sqrt(M / N))


def sample_marked(probabilities: Sequence[float], marked: str, shots: int, seed: int) -> int:
    counts = sample_counts(probabilities, shots, seed)
    return int(counts[marked_index(marked)])


def sample_set(probabilities: Sequence[float], marked_indices: Sequence[int], shots: int, seed: int) -> int:
    counts = sample_counts(probabilities, shots, seed)
    return int(sum(counts[index] for index in marked_indices))

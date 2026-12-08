"""Оракулы для алгоритмов Дойча и Дойча-Йожи."""

from __future__ import annotations

import math
from typing import Sequence

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector


def twobit_function(case: int) -> QuantumCircuit:
    """Оракул одной из четырёх функций одного бита (как в теории)."""
    if case not in (1, 2, 3, 4):
        raise ValueError("case должен быть 1, 2, 3 или 4")
    circuit = QuantumCircuit(2)
    if case in (2, 3):
        circuit.cx(0, 1)
    if case in (3, 4):
        circuit.x(1)
    return circuit


def twobit_truth_table(case: int) -> list[int]:
    """Таблица истинности функции ``f(0), f(1)``."""
    return {
        1: [0, 0],
        2: [0, 1],
        3: [1, 0],
        4: [1, 1],
    }[case]


def oracle_from_truth_table(f_vals: Sequence[int]) -> QuantumCircuit:
    """Оракул U_f|x>|y> = |x>|y xor f(x)> по таблице значений.

    Первые ``n`` кубитов — вход ``x``, последний — целевой ``y``.
    Для каждого входа с ``f(x) = 1`` ставится MCX, обрамлённый X,
    переводящими ``x`` в ``|1...1>``.
    """
    f_vals = [int(bit) for bit in f_vals]
    if not f_vals or any(bit not in (0, 1) for bit in f_vals):
        raise ValueError("таблица истинности должна содержать только 0 и 1")
    n = int(math.log2(len(f_vals)))
    if 1 << n != len(f_vals):
        raise ValueError("длина таблицы истинности должна быть степенью двойки")

    circuit = QuantumCircuit(n + 1)
    controls = list(range(n))
    for x, bit in enumerate(f_vals):
        if bit == 0:
            continue
        for qubit in controls:
            if (x >> qubit) & 1:
                circuit.x(qubit)
        circuit.mcx(controls, n)
        for qubit in controls:
            if (x >> qubit) & 1:
                circuit.x(qubit)
    circuit.name = "U_f"
    return circuit


def dj_function(n: int, rng: np.random.Generator | None = None) -> QuantumCircuit:
    """Случайная функция Дойча-Йожи: постоянная или сбалансированная.

    Тип функции не сохраняется в схеме: его можно восстановить только
    запросами к оракулу. Поэтому возвращается именно чёрный ящик.
    """
    if n < 1:
        raise ValueError("n должно быть положительным")
    if rng is None:
        rng = np.random.default_rng()

    size = 1 << n
    if int(rng.integers(0, 2)) == 0:
        constant = int(rng.integers(0, 2))
        f_vals = [constant] * size
    else:
        ones = rng.choice(size, size=size // 2, replace=False)
        f_vals = [0] * size
        for index in ones:
            f_vals[int(index)] = 1
    return oracle_from_truth_table(f_vals)


def dj_from_truth_table(f_vals: Sequence[int]) -> QuantumCircuit:
    """Построить оракул Дойча-Йожи из таблицы истинности (без генератора)."""
    return oracle_from_truth_table(f_vals)


def truth_table_from_oracle(oracle: QuantumCircuit, n: int) -> list[int]:
    """Восстановить таблицу истинности оракула запросами на всех входах."""
    if oracle.num_qubits != n + 1:
        raise ValueError("у оракула должно быть n + 1 кубитов")
    table: list[int] = []
    size = 1 << (n + 1)
    for x in range(1 << n):
        circuit = QuantumCircuit(n + 1)
        for qubit in range(n):
            if (x >> qubit) & 1:
                circuit.x(qubit)
        circuit.compose(oracle, inplace=True)
        probabilities = np.abs(np.asarray(Statevector.from_instruction(circuit).data)) ** 2
        p_target_zero = float(probabilities[: 1 << n].sum())
        p_target_one = float(probabilities[1 << n :].sum())
        if p_target_zero > 1.0 - 1e-9:
            table.append(0)
        elif p_target_one > 1.0 - 1e-9:
            table.append(1)
        else:
            raise AssertionError(
                f"оракул не является детерминированным на входе x={x}: "
                f"P(y=0)={p_target_zero:.6f}, P(y=1)={p_target_one:.6f}"
            )
    return table


def classify_truth_table(f_vals: Sequence[int]) -> str:
    """Классифицировать функцию как постоянную, сбалансированную или другую."""
    values = [int(bit) for bit in f_vals]
    if len(set(values)) == 1:
        return "постоянная"
    if sum(values) == len(values) // 2:
        return "сбалансированная"
    return "вне обещания"


def constant_or_balanced(f_vals: Sequence[int]) -> str:
    """Тип функции в обещании Дойча-Йожи; иначе ошибка."""
    kind = classify_truth_table(f_vals)
    if kind == "вне обещания":
        raise AssertionError("функция не является ни постоянной, ни сбалансированной")
    return kind

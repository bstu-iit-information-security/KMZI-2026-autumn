"""Общие утилиты: базисные состояния, вероятности, выборка, метрики схем."""

from __future__ import annotations

from typing import Iterable, Sequence

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector


def basis_circuit(n: int, bits: str) -> QuantumCircuit:
    """Схема, готовящая вычислительное базисное состояние.

    ``bits`` записывается как в Qiskit-измерениях: старший бит слева
    соответствует кубиту ``n - 1``, младший бит справа — кубиту ``0``.
    """
    if len(bits) != n or any(ch not in "01" for ch in bits):
        raise ValueError(f"ожидалась битовая строка длины {n}, получено {bits!r}")
    qc = QuantumCircuit(n)
    for qubit, bit in enumerate(reversed(bits)):
        if bit == "1":
            qc.x(qubit)
    return qc


def statevector_of(circuit: QuantumCircuit) -> np.ndarray:
    """Вектор состояния схемы без измерений."""
    return np.asarray(Statevector.from_instruction(circuit).data, dtype=complex)


def probabilities_of(circuit: QuantumCircuit) -> np.ndarray:
    """Распределение вероятностей в вычислительном базисе."""
    probabilities = np.abs(statevector_of(circuit)) ** 2
    probabilities[np.abs(probabilities) < 1e-15] = 0.0
    total = probabilities.sum()
    if total == 0:
        raise ValueError("нулевой вектор состояния")
    return probabilities / total


def probabilities_of_statevector(statevector: Statevector) -> np.ndarray:
    probabilities = np.abs(np.asarray(statevector.data, dtype=complex)) ** 2
    probabilities[np.abs(probabilities) < 1e-15] = 0.0
    return probabilities / probabilities.sum()


def sample_counts(probabilities: Sequence[float], shots: int, seed: int | None = None) -> np.ndarray:
    """Смоделировать ``shots`` измерений в вычислительном базисе."""
    probabilities = np.asarray(probabilities, dtype=float)
    probabilities = probabilities / probabilities.sum()
    rng = np.random.default_rng(seed)
    indices = rng.choice(len(probabilities), size=shots, p=probabilities)
    return np.bincount(indices, minlength=len(probabilities))


def probability_logical(probabilities: Sequence[float], n_logical: int, bits: str) -> float:
    """Вероятность логической битовой строки при наличии вспомогательных кубитов.

    Логические кубиты занимают младшие ``n_logical`` бит индекса, вспомогательные
    кубиты — старшие. Поэтому вероятность суммируется по всем состояниям ancilla.
    """
    target = int(bits, 2)
    mask = (1 << n_logical) - 1
    indices = np.arange(len(probabilities)) & mask
    return float(np.asarray(probabilities)[indices == target].sum())


def most_probable_bits(probabilities: Sequence[float], n: int) -> tuple[str, float]:
    """Наиболее вероятная битовая строка и её вероятность."""
    index = int(np.argmax(probabilities))
    return format(index, f"0{n}b"), float(probabilities[index])


def assert_basis_state(probabilities: Sequence[float], n: int, bits: str, tol: float = 1e-9) -> None:
    """Проверить, что распределение сосредоточено на одном базисе."""
    expected = int(bits, 2)
    actual = int(np.argmax(probabilities))
    if actual != expected or probabilities[expected] < 1.0 - tol:
        raise AssertionError(
            f"ожидалось |{bits}>, получено |{format(actual, f'0{n}b')}> "
            f"с вероятностью {probabilities[expected]:.6f}"
        )


def extract_bits(index: int, n: int) -> str:
    """Битовая строка индекса в порядке Qiskit (старший бит слева)."""
    return format(index, f"0{n}b")


def circuit_metrics(circuit: QuantumCircuit) -> dict[str, int]:
    """Число кубитов, основных вентилей, глубина и размер схемы."""
    operations = circuit.count_ops()
    return {
        "qubits": circuit.num_qubits,
        "cx": int(operations.get("cx", 0)),
        "ccx": int(operations.get("ccx", 0)),
        "x": int(operations.get("x", 0)),
        "h": int(operations.get("h", 0)),
        "mcx": int(operations.get("mcx", 0)),
        "mcp": int(operations.get("mcp", 0)),
        "depth": circuit.depth(),
        "size": circuit.size(),
    }


def print_table(headers: Iterable[str], rows: Iterable[Iterable[object]]) -> None:
    """Простая печать таблицы без внешних зависимостей."""
    rows = [[str(cell) for cell in row] for row in rows]
    headers = [str(header) for header in headers]
    widths = [len(header) for header in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))
    print(line)
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))

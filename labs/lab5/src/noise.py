"""Шумовые модели для заданий 3 и 7.4."""

from __future__ import annotations

from typing import Sequence

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, transpile
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error

from .grover import build_grover
from .logic_variant3 import F_classic, Variant3Circuit
from .quantum_utils import circuit_metrics

BASIS_GATES = ["rz", "sx", "x", "cx"]


def build_noise_model(p1: float = 0.0, p2: float = 0.0) -> NoiseModel:
    """Однокубитный и двухкубитный деполяризующий шум."""
    model = NoiseModel()
    if p1 > 0:
        model.add_all_qubit_quantum_error(depolarizing_error(p1, 1), ["x", "sx", "rz"])
    if p2 > 0:
        model.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ["cx"])
    return model


def _prepare_variant_input(vc: Variant3Circuit, bits: Sequence[int]) -> QuantumCircuit:
    qc = QuantumCircuit(vc.circuit.num_qubits)
    for qubit, bit in enumerate(bits):
        if bit:
            qc.x(qubit)
    qc.compose(vc.circuit, inplace=True)
    return qc


def _measure_output(qc: QuantumCircuit, output_qubit: int) -> QuantumCircuit:
    result = qc.copy()
    result.add_register(ClassicalRegister(1, "result"))
    result.measure(output_qubit, 0)
    return result


def noisy_variant3_fraction(
    vc: Variant3Circuit,
    p1: float,
    p2: float,
    shots: int = 1024,
    seed: int = 12345,
) -> tuple[float, dict[str, int]]:
    """Доля входов, для которых шумная схема дала правильный ответ."""
    model = build_noise_model(p1, p2)
    backend = AerSimulator(method="density_matrix", noise_model=model)
    correct_probabilities: list[float] = []
    metrics: dict[str, int] = {}

    for input_index in range(16):
        bits = tuple((input_index >> shift) & 1 for shift in (3, 2, 1, 0))
        expected = F_classic(*bits)
        qc = _prepare_variant_input(vc, bits)
        qc = _measure_output(qc, vc.output)
        transpiled = transpile(
            qc,
            basis_gates=BASIS_GATES,
            optimization_level=1,
            seed_transpiler=seed + input_index,
        )
        if not metrics:
            metrics = circuit_metrics(transpiled)
        counts = backend.run(
            transpiled,
            shots=shots,
            seed_simulator=seed + input_index,
        ).result().get_counts()
        correct_probabilities.append(counts.get(str(expected), 0) / shots)

    return float(np.mean(correct_probabilities)), metrics


def run_task3(shots: int = 1024) -> dict[str, object]:
    from .logic_variant3 import build_variant3

    print("=" * 78)
    print("Задание 3. Шум в оптимизированной схеме варианта 3")
    print("=" * 78)

    p2_values = [0.0, 0.001, 0.005, 0.01, 0.02]
    base = build_variant3(optimized=False)
    optimized = build_variant3(optimized=True)

    results: dict[str, object] = {
        "p1": 0.001,
        "p2_values": p2_values,
        "base": [],
        "optimized": [],
    }

    print(f"p1 = 0.001; shots = {shots}")
    print("\nДоля правильных ответов по всем 16 входам:")
    print(f"{'p2':>8}  {'базовая':>10}  {'оптимизированная':>18}")
    print("-" * 42)

    for p2 in p2_values:
        base_fraction, base_metrics = noisy_variant3_fraction(base, 0.001, p2, shots=shots, seed=20000 + int(p2 * 1e6))
        opt_fraction, opt_metrics = noisy_variant3_fraction(optimized, 0.001, p2, shots=shots, seed=30000 + int(p2 * 1e6))
        results["base"].append(
            {"p2": p2, "fraction": base_fraction, "metrics": base_metrics}
        )
        results["optimized"].append(
            {"p2": p2, "fraction": opt_fraction, "metrics": opt_metrics}
        )
        print(f"{p2:8.3f}  {base_fraction:10.4f}  {opt_fraction:18.4f}")

    print("\nМетрики после transpile (первый вход, p2=0):")
    print(f"базовая:        {results['base'][0]['metrics']}")
    print(f"оптимизированная: {results['optimized'][0]['metrics']}")
    print("\nШум подействовал на все CX, включая те, в которые разложились CCX.")
    return results


def count_marked(counts: dict[str, int], marked: str, n: int) -> int:
    """Просуммировать counts по строкам, у которых младшие n бит равны marked."""
    total = 0
    for key, count in counts.items():
        bits = key.replace(" ", "")
        if bits[-n:] == marked:
            total += count
    return total


def noisy_grover_probability(
    n: int,
    marked: str,
    p2: float,
    iterations: int,
    shots: int = 1024,
    seed: int = 12345,
) -> tuple[float, dict[str, int]]:
    """Вероятность отметить |marked> после k итераций при шуме на CX."""
    qc = build_grover(n, marked, iterations)
    qc.measure_all()
    transpiled = transpile(
        qc,
        basis_gates=BASIS_GATES,
        optimization_level=1,
        seed_transpiler=seed,
    )
    model = build_noise_model(0.0, p2)
    backend = AerSimulator(method="density_matrix", noise_model=model)
    counts = backend.run(
        transpiled,
        shots=shots,
        seed_simulator=seed,
    ).result().get_counts()
    probability = count_marked(counts, marked, n) / shots
    return probability, circuit_metrics(transpiled)

"""Задание 1: алгоритм Дойча."""

from __future__ import annotations

import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector, partial_trace
from qiskit_aer import AerSimulator

from .oracles import (
    classify_truth_table,
    oracle_from_truth_table,
    truth_table_from_oracle,
    twobit_function,
    twobit_truth_table,
)
from .quantum_utils import (
    print_table,
    probabilities_of,
    probability_of_bit,
    statevector_of,
)


PLUS = np.array([[0.5, 0.5], [0.5, 0.5]], dtype=complex)
MINUS = np.array([[0.5, -0.5], [-0.5, 0.5]], dtype=complex)


def build_deutsch_circuit(
    oracle: QuantumCircuit,
    *,
    prepare_target: bool = True,
    first_hadamard: bool = True,
    final_hadamard: bool = True,
    measure: bool = False,
) -> QuantumCircuit:
    """Собрать схему Дойча; параметры позволяют повторить пункты 1.3 и 1.4."""
    circuit = QuantumCircuit(2, 1 if measure else 0)
    if prepare_target:
        circuit.x(1)
    if first_hadamard:
        circuit.h(0)
    circuit.h(1)
    circuit.barrier()

    gate = oracle.to_gate()
    gate.name = "U_f"
    circuit.append(gate, [0, 1])
    circuit.barrier()

    if final_hadamard:
        circuit.h(0)
    if measure:
        circuit.measure(0, 0)
    return circuit


def deutsch_counts(
    oracle: QuantumCircuit,
    shots: int = 1024,
    seed: int = 12345,
    *,
    prepare_target: bool = True,
    first_hadamard: bool = True,
    final_hadamard: bool = True,
) -> dict[str, int]:
    """Запустить схему Дойча на AerSimulator и вернуть counts."""
    circuit = build_deutsch_circuit(
        oracle,
        prepare_target=prepare_target,
        first_hadamard=first_hadamard,
        final_hadamard=final_hadamard,
        measure=True,
    )
    backend = AerSimulator()
    circuit = transpile(circuit, backend=backend, optimization_level=1, seed_transpiler=seed)
    return backend.run(
        circuit,
        shots=shots,
        seed_simulator=seed,
    ).result().get_counts()


def deutsch_decide(oracle: QuantumCircuit) -> str:
    """Определить тип функции по одному вызову оракула (чёрный ящик)."""
    circuit = build_deutsch_circuit(oracle, measure=False)
    probabilities = probabilities_of(circuit)
    p_one = probability_of_bit(probabilities, 2, 0, 1)
    if p_one > 1.0 - 1e-9:
        return "сбалансированная"
    if p_one < 1e-9:
        return "постоянная"
    raise AssertionError(f"схема Дойча не дала детерминированного ответа: P(1)={p_one:.6f}")


def oracle_call_count(circuit: QuantumCircuit, gate_name: str = "U_f") -> int:
    """Сколько раз в схеме присутствует гейт оракула."""
    return int(circuit.count_ops().get(gate_name, 0))


def reduced_control_state(oracle: QuantumCircuit) -> np.ndarray:
    """Матрица плотности управляющего кубита сразу после оракула."""
    circuit = QuantumCircuit(2)
    circuit.x(1)
    circuit.h(0)
    circuit.h(1)
    gate = oracle.to_gate()
    gate.name = "U_f"
    circuit.append(gate, [0, 1])
    state = Statevector.from_instruction(circuit)
    density = partial_trace(state, [1])
    return np.asarray(density.data, dtype=complex)


def _check_deutsch_circuit_case() -> None:
    """Проверить соответствие оракулов теории для всех четырёх случаев."""
    expected = {
        1: [0, 0],
        2: [0, 1],
        3: [1, 0],
        4: [1, 1],
    }
    for case in (1, 2, 3, 4):
        table = truth_table_from_oracle(twobit_function(case), 1)
        assert table == expected[case], (case, table)
        assert twobit_truth_table(case) == expected[case]


def run_task1(shots: int = 1024, random_functions: int = 100, seed: int = 2026) -> dict[str, object]:
    print("=" * 78)
    print("Задание 1. Алгоритм Дойча")
    print("=" * 78)

    _check_deutsch_circuit_case()

    # 1.1. Схема для варианта 3 (функция 3).
    oracle3 = twobit_function(3)
    print("\n1.1. Оракул варианта 3: twobit_function(3), f(0)=1, f(1)=0")
    table3 = truth_table_from_oracle(oracle3, 1)
    assert table3 == [1, 0]
    assert classify_truth_table(table3) == "сбалансированная"

    state_circuit = build_deutsch_circuit(oracle3, measure=False)
    state = statevector_of(state_circuit)
    nonzero = [
        (format(index, "02b"), complex(amplitude))
        for index, amplitude in enumerate(state)
        if abs(amplitude) > 1e-9
    ]
    probabilities = probabilities_of(state_circuit)
    counts = deutsch_counts(oracle3, shots=shots, seed=seed)
    answer = max(counts, key=counts.get)
    print(f"Ненулевые амплитуды после последнего H: {nonzero}")
    print(f"Вероятности: {probabilities.tolist()}")
    print(f"Измерения, shots={shots}: {counts}")
    print(f"Ответ алгоритма: {answer} -> сбалансированная функция")
    assert answer == "1"
    assert abs(probability_of_bit(probabilities, 2, 0, 1) - 1.0) < 1e-9
    print("Управляющий кубит после оракула находится в |->, поэтому после H он равен |1>.")

    # 1.2. Вектор состояния сразу после оракула и редуцированное состояние.
    print("\n1.2. Состояние управляющего кубита сразу после оракула")
    rows_state = []
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        truth = truth_table_from_oracle(oracle, 1)
        kind = classify_truth_table(truth)
        density = reduced_control_state(oracle)
        diff_plus = float(np.max(np.abs(density - PLUS)))
        diff_minus = float(np.max(np.abs(density - MINUS)))
        expected_state = "|+><+|" if kind == "постоянная" else "|-><-|"
        actual_state = "|+><+|" if diff_plus < diff_minus else "|-><-|"
        assert min(diff_plus, diff_minus) < 1e-9, (case, diff_plus, diff_minus)
        assert actual_state == expected_state, (case, actual_state, expected_state)
        rows_state.append(
            (
                f"f{case}",
                truth,
                kind,
                expected_state,
                actual_state,
                f"{min(diff_plus, diff_minus):.2e}",
            )
        )
    print_table(
        ("Функция", "f(0),f(1)", "Тип", "Ожидалось", "Получено", "Отклонение"),
        rows_state,
    )
    print("Для постоянных функций кубит 0 равен |+>, для сбалансированных — |->.")

    # 1.3. Без X, готовящего целевой кубит в |1>.
    print("\n1.3. Без вентиля X на целевом кубите")
    rows_no_x = []
    for case in (1, 2, 3, 4):
        truth = twobit_truth_table(case)
        kind = classify_truth_table(truth)
        counts_case = deutsch_counts(
            twobit_function(case),
            shots=shots,
            seed=seed + 10 + case,
            prepare_target=False,
        )
        majority = max(counts_case, key=counts_case.get)
        status = "OK" if (kind == "постоянная" and majority == "0") else "неверно"
        rows_no_x.append((f"f{case}", truth, kind, counts_case, majority, status))
        # Без |1> оракул не создаёт фазового отката: на |++> все четыре
        # функции дают один и тот же результат 0.
        assert counts_case.get("0", 0) == shots, (case, counts_case)
    print_table(
        ("Функция", "f(0),f(1)", "Тип", "Counts", "Ответ", "Статус"),
        rows_no_x,
    )
    print("Без |1> фазового отката нет: оракул не меняет |++>, поэтому все")
    print("функции дают 0. Постоянные определены верно, сбалансированные — нет.")

    # 1.4. Без первого H на управляющем кубите.
    print("\n1.4. Без первого H на управляющем кубите")
    rows_no_h = []
    for case in (1, 2, 3, 4):
        truth = twobit_truth_table(case)
        kind = classify_truth_table(truth)
        counts_case = deutsch_counts(
            twobit_function(case),
            shots=shots,
            seed=seed + 20 + case,
            first_hadamard=False,
        )
        majority = max(counts_case, key=counts_case.get)
        rows_no_h.append((f"f{case}", truth, kind, counts_case, majority, "недетерминировано"))
        # Без первого H кубит 0 остаётся в |0>, а последний H переводит его
        # в |+>: исход измерения случаен и не зависит от функции.
        assert counts_case.get("0", 0) > 0 and counts_case.get("1", 0) > 0, (case, counts_case)
    print_table(
        ("Функция", "f(0),f(1)", "Тип", "Counts", "Ответ", "Статус"),
        rows_no_h,
    )
    print("Без первого H кубит 0 не в суперпозиции; последний H переводит |0> в |+>,")
    print("поэтому исходы 0 и 1 равновероятны и не зависят от типа функции.")

    # 1.5. deutsch_decide как чёрный ящик.
    print("\n1.5. Функция deutsch_decide на всех четырёх и 100 случайных функциях")
    decided = []
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        circuit = build_deutsch_circuit(oracle, measure=False)
        calls = oracle_call_count(circuit)
        assert calls == 1, (case, calls)
        result = deutsch_decide(oracle)
        expected = classify_truth_table(twobit_truth_table(case))
        assert result == expected, (case, result, expected)
        decided.append((f"f{case}", expected, result, calls))

    rng = np.random.default_rng(seed + 555)
    random_results = []
    for _ in range(random_functions):
        bits = [int(bit) for bit in rng.integers(0, 2, size=2)]
        oracle = oracle_from_truth_table(bits)
        circuit = build_deutsch_circuit(oracle, measure=False)
        assert oracle_call_count(circuit) == 1
        result = deutsch_decide(oracle)
        expected = classify_truth_table(bits)
        assert result == expected, (bits, result, expected)
        random_results.append(result)

    print_table(("Оракул", "Ожидалось", "Получено", "Вызовов U_f"), decided)
    print(
        f"Случайных функций: {random_functions}; "
        f"постоянных: {random_results.count('постоянная')}, "
        f"сбалансированных: {random_results.count('сбалансированная')}."
    )
    print("Все ответы совпали; в каждой схеме ровно один вызов оракула.")
    return {
        "state_amplitudes": nonzero,
        "counts_1_1": counts,
        "reduced_states": rows_state,
        "no_x": rows_no_x,
        "no_h": rows_no_h,
        "decided": decided,
        "random_count": random_functions,
    }

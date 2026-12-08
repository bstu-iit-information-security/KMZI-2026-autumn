"""Задания 3-6: определение порядка и алгоритм Шора."""

from __future__ import annotations

import math
from fractions import Fraction
from math import gcd

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister, transpile
from qiskit.circuit.library import QFT, UnitaryGate
from qiskit.quantum_info import Operator
from qiskit_aer import AerSimulator


def a2kmodN(a: int, k: int, N: int) -> int:
    """Вычислить a^(2^k) mod N повторным возведением в квадрат."""
    value = a % N
    for _ in range(k):
        value = (value * value) % N
    return value


def mod_mult_gate(b: int, N: int) -> UnitaryGate:
    """Унитарный оператор M_b: |x> -> |b x mod N> для x < N."""
    if gcd(b, N) != 1:
        raise ValueError(f"НОД({b}, {N}) должен быть равен 1")
    n = math.floor(math.log2(N - 1)) + 1
    size = 1 << n
    matrix = np.zeros((size, size), dtype=complex)
    for x in range(N):
        matrix[(b * x) % N, x] = 1.0
    for x in range(N, size):
        matrix[x, x] = 1.0
    gate = UnitaryGate(matrix)
    gate.name = f"M_{b}"
    return gate


def assert_mod_mult_gate(b: int, N: int) -> None:
    """Проверить, что M_b переводит |x> в |b x mod N> для всех x < N."""
    gate = mod_mult_gate(b, N)
    matrix = np.asarray(Operator(gate).data)
    n = math.floor(math.log2(N - 1)) + 1
    size = 1 << n
    for x in range(N):
        column = matrix[:, x]
        index = int(np.argmax(np.abs(column)))
        assert abs(column[index] - 1.0) < 1e-9, (b, N, x, index)
        assert index == (b * x) % N, (b, N, x, index, (b * x) % N)
    for x in range(N, size):
        column = matrix[:, x]
        index = int(np.argmax(np.abs(column)))
        assert index == x and abs(column[index] - 1.0) < 1e-9, (b, N, x, index)


def build_order_circuit(
    N: int,
    a: int,
    m: int | None = None,
    *,
    measure: bool = True,
) -> tuple[QuantumCircuit, dict[str, object]]:
    """Схема определения порядка a по модулю N методом QPE."""
    if gcd(a, N) != 1:
        raise ValueError(f"НОД({a}, {N}) должен быть равен 1")
    n = math.ceil(math.log2(N))
    if m is None:
        m = 2 * n
    b_list = [pow(a, 1 << k, N) for k in range(m)]

    control = QuantumRegister(m, "C")
    target = QuantumRegister(n, "T")
    output = ClassicalRegister(m, "out")
    circuit = QuantumCircuit(control, target, output)

    # Целевой регистр инициализируется |1>.
    circuit.x(m)

    for k, qubit in enumerate(control):
        circuit.h(qubit)
        b = b_list[k]
        if b == 1:
            continue
        gate = mod_mult_gate(b, N).control()
        circuit.compose(
            gate,
            qubits=[qubit] + list(target),
            inplace=True,
        )

    circuit.compose(QFT(m, inverse=True), qubits=list(control), inplace=True)
    if measure:
        circuit.measure(control, output)

    return circuit, {
        "n": n,
        "m": m,
        "b_list": b_list,
    }


def run_order_circuit(
    N: int,
    a: int,
    m: int | None = None,
    *,
    shots: int = 2000,
    seed: int = 12345,
) -> tuple[dict[str, int], QuantumCircuit, dict[str, object]]:
    """Собрать и запустить схему определения порядка на AerSimulator."""
    circuit, meta = build_order_circuit(N, a, m, measure=True)
    backend = AerSimulator()
    circuit = transpile(circuit, backend=backend, optimization_level=1, seed_transpiler=seed)
    counts = backend.run(
        circuit,
        shots=shots,
        seed_simulator=seed,
    ).result().get_counts()
    return counts, circuit, meta


def parse_order_outcome(y: int, m: int, N: int, a: int) -> dict[str, object]:
    """Восстановить кандидата r из результата измерения y."""
    phase = y / (2 ** m)
    fraction = Fraction(y, 2 ** m).limit_denominator(N)
    r = fraction.denominator
    valid = r > 1 and pow(a, r, N) == 1
    return {
        "y": y,
        "phase": phase,
        "fraction": fraction,
        "r": r,
        "valid": valid,
    }


def order_outcome_table(counts: dict[str, int], m: int, N: int, a: int) -> list[dict[str, object]]:
    """Таблица результатов измерения: y, фаза, дробь, кандидат r, засчитан ли."""
    rows: list[dict[str, object]] = []
    for key, count in sorted(counts.items(), key=lambda item: item[1], reverse=True):
        y = int(key.replace(" ", ""), 2)
        parsed = parse_order_outcome(y, m, N, a)
        rows.append({**parsed, "bits": key, "count": int(count)})
    return rows


def accepted_fraction(counts: dict[str, int], m: int, N: int, a: int) -> tuple[float, int]:
    """Доля засчитанных измерений и число успешных shots."""
    total = sum(counts.values())
    accepted = 0
    for key, count in counts.items():
        y = int(key.replace(" ", ""), 2)
        parsed = parse_order_outcome(y, m, N, a)
        if parsed["valid"]:
            accepted += int(count)
    return accepted / total, accepted


def qpe_probability(y: int, m: int, k: int, r: int) -> float:
    """Вероятность исхода y при фазе theta = k/r после обратного QFT."""
    size = 1 << m
    delta = size * k / r - y
    numerator = math.sin(math.pi * delta)
    if abs(numerator) < 1e-14:
        return 1.0 if abs(delta) < 1e-9 else 0.0
    return (numerator / (size * math.sin(math.pi * delta / size))) ** 2


def theoretical_accepted_probability(N: int, a: int, m: int) -> float:
    """Точная доля засчитанных исходов для идеальной схемы QPE.

    Усреднение идёт по k = 0..r-1 (равновероятные собственные состояния)
    и по всем y; критерий засчитывания тот же, что и для измерений.
    """
    r = brute_order(a, N)
    size = 1 << m
    total = 0.0
    for k in range(r):
        for y in range(size):
            probability = qpe_probability(y, m, k, r)
            if probability == 0.0:
                continue
            parsed = parse_order_outcome(y, m, N, a)
            if parsed["valid"]:
                total += probability / r
    return total


def factors_from_order(a: int, r: int, N: int) -> dict[str, object]:
    """Извлечь множители N из порядка r; вернуть причину отказа при неудаче."""
    if r % 2 != 0:
        return {
            "ok": False,
            "reason": "r нечётно",
            "r": r,
            "x": None,
            "d1": None,
            "d2": None,
        }
    x = pow(a, r // 2, N)
    if x == N - 1:
        return {
            "ok": False,
            "reason": "a^(r/2) == -1 (mod N)",
            "r": r,
            "x": x,
            "d1": gcd(x - 1, N),
            "d2": gcd(x + 1, N),
        }
    d1 = gcd(x - 1, N)
    d2 = gcd(x + 1, N)
    if 1 < d1 < N:
        return {"ok": True, "reason": "", "r": r, "x": x, "d1": d1, "d2": N // d1}
    if 1 < d2 < N:
        return {"ok": True, "reason": "", "r": r, "x": x, "d1": d2, "d2": N // d2}
    return {
        "ok": False,
        "reason": "gcd тривиальны",
        "r": r,
        "x": x,
        "d1": d1,
        "d2": d2,
    }


def brute_order(a: int, N: int, limit: int | None = None) -> int:
    """Классический перебор порядка a по модулю N."""
    if gcd(a, N) != 1:
        raise ValueError(f"НОД({a}, {N}) должен быть равен 1")
    value = a % N
    r = 1
    max_steps = limit if limit is not None else N * N + 10
    while value != 1:
        value = (value * a) % N
        r += 1
        if r > max_steps:
            raise RuntimeError("порядок не найден за отведённое число шагов")
    return r


def trial_factor(N: int) -> list[int]:
    """Разложение N на простые множители перебором (без внешних библиотек)."""
    if N < 2:
        raise ValueError("N должно быть больше 1")
    factors: list[int] = []
    value = N
    divisor = 2
    while divisor * divisor <= value:
        while value % divisor == 0:
            factors.append(divisor)
            value //= divisor
        divisor += 1 if divisor == 2 else 2
    if value > 1:
        factors.append(value)
    return factors


def shor_factor(
    N: int,
    bases: list[int] | tuple[int, ...],
    *,
    shots: int = 2000,
    seed: int = 12345,
) -> tuple[tuple[int, int], int, int]:
    """Факторизовать N, перебирая основания и используя квантовую схему порядка.

    Возвращает ((p, q), основание, число испробованных оснований).
    """
    n = math.ceil(math.log2(N))
    m = 2 * n
    for attempt, a in enumerate(bases, start=1):
        if gcd(a, N) != 1:
            continue
        counts, _, meta = run_order_circuit(
            N,
            a,
            m,
            shots=shots,
            seed=seed + attempt,
        )
        for row in order_outcome_table(counts, meta["m"], N, a):
            if not row["valid"]:
                continue
            factors = factors_from_order(a, int(row["r"]), N)
            if factors["ok"]:
                p = int(factors["d1"])
                q = int(factors["d2"])
                if p > q:
                    p, q = q, p
                return (p, q), a, attempt
    raise ValueError(f"не удалось разложить N={N} с основаниями {bases}")

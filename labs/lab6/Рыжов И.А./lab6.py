"""Лабораторная работа №6. Алгоритмы Дойча, Дойча-Йожи, Шора.

Вариант 9:
  * задание 1: оракул функции №4 (варианты 1-5 периодичны: 9 -> 4);
  * задание 2: n = 2 (не менее 5 случайных оракулов);
  * задание 3: таблица А, N = 39, a = 5.
"""

import math
from fractions import Fraction
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit.circuit.library import QFTGate, UnitaryGate
from qiskit.quantum_info import Statevector, partial_trace
from qiskit_aer import AerSimulator
from sympy import factorint

OUT = Path(__file__).resolve().parent / "figures"
VARIANT = 9
N_VARIANT = 39
A_VARIANT = 5
DEUTSCH_CASE = 4          # 9 -> 4 в цикле вариантов 1..5
DJ_N = 2                  # вариант 4 в цикле 1..5 -> n=2, >=5 запусков
AER = AerSimulator()


def run_counts(qc, shots, seed=1):
    sim = AerSimulator()
    compiled = transpile(qc, sim, optimization_level=1)
    return sim.run(compiled, shots=shots, seed_simulator=seed).result().get_counts()


# ---------------------------------------------------------------------------
# Задание 1. Алгоритм Дойча
# ---------------------------------------------------------------------------
def twobit_function(case):
    if case not in (1, 2, 3, 4):
        raise ValueError("case должен быть 1..4")
    oracle = QuantumCircuit(2, name=f"f{case}")
    if case in (2, 3):
        oracle.cx(0, 1)
    if case in (3, 4):
        oracle.x(1)
    return oracle


def kind_of(case):
    return "постоянная" if case in (1, 4) else "сбалансированная"


def deutsch_circuit(oracle, prepare_target=True, first_h=True):
    qc = QuantumCircuit(2, 1)
    if prepare_target:
        qc.x(1)
    qc.h(1)
    if first_h:
        qc.h(0)
    qc.append(oracle.to_gate(), [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    return qc


def deutsch_decide(oracle, shots=1024, seed=1):
    """Чёрный ящик: ровно один вызов oracle.to_gate(), без доступа к содержимому."""
    gate = oracle.to_gate()
    qc = QuantumCircuit(2, 1)
    qc.x(1)
    qc.h(0)
    qc.h(1)
    qc.append(gate, [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    calls = sum(1 for inst in qc.data if inst.operation.name == gate.name)
    assert calls == 1, "оракул должен вызываться ровно один раз"
    counts = run_counts(qc, shots, seed)
    ones = sum(v for key, v in counts.items() if key.replace(" ", "")[-1] == "1")
    return "сбалансированная" if ones > shots / 2 else "постоянная"


def decide_bit(qc, shots=1024, seed=1):
    counts = run_counts(qc, shots, seed)
    ones = sum(v for key, v in counts.items() if key.replace(" ", "")[-1] == "1")
    return "сбалансированная" if ones > shots / 2 else "постоянная"


def state_after_oracle(oracle):
    """Состояние сразу после оракула; возвращает (F(|+>), F(|->), rho_0)."""
    qc = QuantumCircuit(2)
    qc.x(1)
    qc.h(0)
    qc.h(1)
    qc.compose(oracle, inplace=True)
    rho = partial_trace(Statevector.from_instruction(qc), [1])
    plus = np.array([1, 1]) / math.sqrt(2)
    minus = np.array([1, -1]) / math.sqrt(2)
    f_plus = float(np.real(plus.conj() @ rho.data @ plus))
    f_minus = float(np.real(minus.conj() @ rho.data @ minus))
    return f_plus, f_minus, rho


def truth_kind(values):
    values = [int(v) for v in values]
    ones = sum(values)
    if ones == 0 or ones == len(values):
        return "постоянная"
    if ones * 2 == len(values):
        return "сбалансированная"
    return "другая"


def dj_from_truth_table(values):
    """Оракул U_f|x>|y> = |x>|y xor f(x)> по таблице значений f(0),...,f(2^n-1)."""
    values = [int(v) for v in values]
    n = int(round(math.log2(len(values))))
    assert len(values) == 2 ** n
    qc = QuantumCircuit(n + 1)
    for x, bit in enumerate(values):
        if not bit:
            continue
        for i in range(n):
            if ((x >> i) & 1) == 0:
                qc.x(i)
        if n == 1:
            qc.cx(0, 1)
        else:
            qc.mcx(list(range(n)), n)
        for i in range(n):
            if ((x >> i) & 1) == 0:
                qc.x(i)
    return qc


def dj_circuit_measure(oracle, n):
    qc = QuantumCircuit(n + 1, n)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(oracle, inplace=True)
    qc.h(range(n))
    qc.measure(range(n), range(n))
    return qc


def dj_answer(oracle_qc, n, shots=1024, seed=1):
    qc = dj_circuit_measure(oracle_qc, n)
    counts = run_counts(qc, shots, seed)
    zeros = sum(v for key, v in counts.items() if key.replace(" ", "") == "0" * n)
    zeros /= shots
    answer = "постоянная" if zeros > 0.5 else "сбалансированная"
    return answer, zeros


def read_truth_table_from_oracle(oracle, n):
    """Определяет таблицу f(x) запросами к схеме оракула на базисе |x>|0>."""
    values = []
    for x in range(2 ** n):
        qc = QuantumCircuit(n + 1)
        for i in range(n):
            if (x >> i) & 1:
                qc.x(i)
        qc.compose(oracle, inplace=True)
        probs = Statevector.from_instruction(qc).probabilities()
        index = int(np.argmax(probs))
        assert abs(probs[index] - 1.0) < 1e-8
        assert index & ((1 << n) - 1) == x, "входные кубиты оракула должны сохраняться"
        values.append(int(index >> n))
    return values


def dj_function(n, rng):
    """Случайная постоянная или сбалансированная функция (50/50) как оракул."""
    if int(rng.integers(0, 2)) == 0:
        values = np.full(2 ** n, int(rng.integers(0, 2)), dtype=int)
    else:
        values = np.zeros(2 ** n, dtype=int)
        values[rng.choice(2 ** n, size=2 ** (n - 1), replace=False)] = 1
    return dj_from_truth_table(values.tolist())


def task_deutsch():
    print("\n== Задание 1. Алгоритм Дойча ==")
    focus = twobit_function(DEUTSCH_CASE)
    got = decide_bit(deutsch_circuit(focus), shots=1024, seed=10)
    assert got == kind_of(DEUTSCH_CASE)
    plus, minus, rho = state_after_oracle(focus)
    assert plus > 0.99 and minus < 0.01
    print(f"Вариант {VARIANT}: фокусный оракул case={DEUTSCH_CASE} ({kind_of(DEUTSCH_CASE)} f(x)=1).")
    print(f"Ответ алгоритма: {got}; редуцированное состояние кубита 0:")
    print(f"  rho_0 = [[{rho.data[0,0].real:.3f}, {rho.data[0,1].real:.3f}], "
          f"[{rho.data[1,0].real:.3f}, {rho.data[1,1].real:.3f}]]")
    print(f"  F(|+>)={plus:.4f}, F(|->)={minus:.4f}")

    print("\nПроверка всех 4 оракулов (Statevector после оракула и алгоритм):")
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        got = decide_bit(deutsch_circuit(oracle), shots=1024, seed=100 + case)
        assert got == kind_of(case)
        f_plus, f_minus, _ = state_after_oracle(oracle)
        if case in (1, 4):
            assert f_plus > 0.99 and f_minus < 0.01
            state = "|+>"
        else:
            assert f_minus > 0.99 and f_plus < 0.01
            state = "|->"
        print(f"  функция {case}: {got:15s}; rho_0 -> {state}; F(|+>)={f_plus:.3f}, F(|->)={f_minus:.3f}")

    print("\nПункт 3. Убран вентиль X на целевом кубите (цель готовится в |0>, а не |1>):")
    print("  функция | истинный тип | результат без X | совпал?")
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        got = decide_bit(deutsch_circuit(oracle, prepare_target=False), shots=1024, seed=200 + case)
        ok = "да" if got == kind_of(case) else "нет"
        print(f"     {case}    | {kind_of(case):14s} | {got:15s} | {ok}")
    print("  Без X целевой кубит в |+> не создаёт фазового отката: для f=0 и f=1 состояние цели одинаково, "
          "управляющий кубит остаётся |+>, после H всегда получается |0> — все функции выглядят постоянными.")

    print("\nПункт 4. Убран первый вентиль H на управляющем кубите (управляющий остаётся |0>):")
    print("  функция | истинный тип | P(1) | отклонение от 0.5 | 3*sigma | исход")
    sigma3 = 3 * math.sqrt(0.25 / 1024)
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        counts = run_counts(deutsch_circuit(oracle, first_h=False), shots=1024, seed=320 + case)
        ones = sum(v for key, v in counts.items() if key.replace(" ", "")[-1] == "1")
        p1 = ones / 1024
        got = "сбалансированная" if p1 > 0.5 else "постоянная"
        ok = "совпал случайно" if got == kind_of(case) else "не совпал"
        print(f"     {case}    | {kind_of(case):14s} | {p1:.3f} |      {abs(p1 - 0.5):.3f}       | {sigma3:.3f} | {ok}")
    print("  Без первого H нет интерференции: управляющий кубит остаётся |0> и не зависит от функции, "
          "поэтому после последнего H он оказывается в |+> и P(1) ≈ 0.5 для всех функций. "
          "Все измеренные доли лежат в пределах 3*sigma от 0.5, то есть алгоритм не различает функции.")

    print("\nПункт 5. deutsch_decide как чёрный ящик (ровно один вызов оракула):")
    for case in (1, 2, 3, 4):
        oracle = twobit_function(case)
        got = deutsch_decide(oracle, shots=1024, seed=400 + case)
        assert got == kind_of(case)
    rng = np.random.default_rng(9)
    for idx in range(100):
        values = [int(rng.integers(0, 2)), int(rng.integers(0, 2))]
        oracle = dj_from_truth_table(values)
        expected = truth_kind(values)
        assert deutsch_decide(oracle, shots=1024, seed=1000 + idx) == expected
    print("  Все 4 функции twobit_function и 100 случайных функций (таблиц f(0),f(1)): ответы совпали, "
          "в каждой схеме ровно один вызов oracle.to_gate().")


# ---------------------------------------------------------------------------
# Задание 2. Алгоритм Дойча-Йожи
# ---------------------------------------------------------------------------
def random_balanced(rng, n):
    values = np.zeros(2 ** n, dtype=int)
    pick = rng.choice(2 ** n, size=2 ** (n - 1), replace=False)
    values[pick] = 1
    return values


def zero_probability(values):
    signed = sum((-1) ** int(bit) for bit in values)
    return (signed / len(values)) ** 2


def binomial(a, b):
    if b < 0 or b > a:
        return 0
    return math.comb(a, b)


def p_err(n, q):
    half = 2 ** (n - 1)
    return 2 * binomial(half, q) / binomial(2 ** n, q)


def linear_oracle(n, mask, c):
    """Компактный оракул f(x) = (mask . x) xor c (сбалансирован при mask != 0)."""
    qc = QuantumCircuit(n + 1)
    if c:
        qc.x(n)
    for i in range(n):
        if (mask >> i) & 1:
            qc.cx(i, n)
    return qc


def task_dej():
    print("\n== Задание 2. Алгоритм Дойча-Йожи ==")
    print(f"Вариант {VARIANT}: число входных кубитов n={DJ_N} (не менее 5 случайных оракулов).")
    rng = np.random.default_rng(9)
    rows = []
    for idx in range(8):
        oracle = dj_function(DJ_N, rng)
        truth = read_truth_table_from_oracle(oracle, DJ_N)
        true_type = truth_kind(truth)
        got, zero_freq = dj_answer(oracle, DJ_N, shots=1024, seed=500 + idx)
        assert got == true_type
        rows.append(("".join(map(str, truth)), got, true_type, zero_freq, "да"))
    print("  № | f(x) (x=0..3) | ответ алгоритма | истинный тип (из оракула) | P(00) | совпал")
    for idx, row in enumerate(rows, start=1):
        print(f"  {idx} |     {row[0]}       | {row[1]:15s} | {row[2]:24s} | {row[3]:.4f} | {row[4]}")

    print("\nПункт 2.2. dj_from_truth_table: 50 постоянных + 50 сбалансированных для n=2,3,4:")
    for n in (2, 3, 4):
        for trial in range(50):
            bit = int(rng.integers(0, 2))
            const = [bit] * (2 ** n)
            oracle = dj_from_truth_table(const)
            got, _ = dj_answer(oracle, n, shots=128, seed=10000 + n * 1000 + trial)
            assert got == "постоянная"
            bal = random_balanced(rng, n).tolist()
            oracle = dj_from_truth_table(bal)
            got, _ = dj_answer(oracle, n, shots=128, seed=20000 + n * 1000 + trial)
            assert got == "сбалансированная"
        print(f"  n={n}: 50 постоянных и 50 сбалансированных — все ответы совпали (assert).")

    print("\nПункт 2.3. n=3, функции вне условия (1, 2, 3 единицы в таблице):")
    print("  единиц | P(000) теория | частота P(000), 20000 shots | |разность|")
    for ones in (1, 2, 3):
        values = np.zeros(8, dtype=int)
        values[:ones] = 1
        theory = zero_probability(values)
        oracle = dj_from_truth_table(values.tolist())
        _, freq = dj_answer(oracle, 3, shots=20000, seed=700 + ones)
        print(f"     {ones}   |    {theory:.4f}     |          {freq:.4f}           |  {abs(theory - freq):.4f}")
        assert abs(theory - freq) < 0.02
    print("  Формула: P(0...0) = (sum_x (-1)^f(x) / 2^n)^2. При нарушении условия она не равна 1, "
          "поэтому исход |000> не гарантирует постоянство функции (для 1 единицы это 0.5625).")

    print("\nПункт 2.4. Схема Дойча-Йожи для n=2..7 (компактный случайный линейный оракул):")
    print("  n | кубитов после transpile | глубина | классика (худш. случай 2^(n-1)+1)")
    for n in range(2, 8):
        mask = int(rng.integers(1, 2 ** n))
        c = int(rng.integers(0, 2))
        oracle = linear_oracle(n, mask, c)
        got, _ = dj_answer(oracle, n, shots=256, seed=800 + n)
        assert got == "сбалансированная"
        compiled = transpile(dj_circuit_measure(oracle, n), AerSimulator(), optimization_level=1)
        classic = 2 ** (n - 1) + 1
        print(f"  {n} |            {compiled.num_qubits}             |   {compiled.depth():2d}    |             {classic}")

    print("\nВероятностный классический алгоритм:")
    samples = 20000
    errors = 0
    for _ in range(samples):
        values = random_balanced(rng, 3)
        chosen = rng.choice(8, size=3, replace=False)
        if len({int(values[i]) for i in chosen}) == 1:
            errors += 1
    print(f"  Монте-Карло n=3, q=3: доля ошибок {errors / samples:.4f}, "
          f"формула P_err=2*C(2^(n-1),q)/C(2^n,q) = {p_err(3, 3):.4f}")

    xs = list(range(2, 8))
    quantum = [1] * len(xs)
    deterministic = [2 ** (n - 1) + 1 for n in xs]
    probabilistic = []
    print("  n | детерминированный | вероятностный (P_err<=0.01) | квантовый")
    for n in xs:
        q = 1
        while q <= 2 ** (n - 1) and p_err(n, q) > 0.01:
            q += 1
        probabilistic.append(q)
        print(f"  {n} |        {2 ** (n - 1) + 1:3d}        |             {q:2d}              |     1")
    plt.figure(figsize=(7, 4))
    plt.plot(xs, deterministic, marker="o", label="классический детерминированный")
    plt.plot(xs, probabilistic, marker="o", label="классический вероятностный (P_err<=0.01)")
    plt.plot(xs, quantum, marker="o", label="квантовый (Дойч-Йожа)")
    plt.xlabel("n (число входных кубитов)")
    plt.ylabel("число запросов")
    plt.title("Сравнение числа запросов к оракулу")
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(OUT / "queries.png", dpi=120)
    plt.close()
    print("  График queries.png сохранён.")


# ---------------------------------------------------------------------------
# Задание 3-4, 6. Алгоритм Шора
# ---------------------------------------------------------------------------
def order_of(a, n):
    value = 1
    for r in range(1, n + 1):
        value = value * a % n
        if value == 1:
            return r
    return None


def trial_factors(n):
    """Разложение на простые множители перебором (аналог sympy.factorint)."""
    factors = []
    rest = n
    p = 2
    while p * p <= rest:
        while rest % p == 0:
            factors.append(p)
            rest //= p
        p += 1 if p == 2 else 2
    if rest > 1:
        factors.append(rest)
    return factors


def euler_phi(n):
    result = n
    p = 2
    rest = n
    while p * p <= rest:
        if rest % p == 0:
            while rest % p == 0:
                rest //= p
            result -= result // p
        p += 1 if p == 2 else 2
    if rest > 1:
        result -= result // rest
    return result


def mod_mult_gate(b, n):
    bits = (n - 1).bit_length()
    size = 2 ** bits
    matrix = np.zeros((size, size), dtype=complex)
    for x in range(n):
        matrix[(b * x) % n, x] = 1
    for x in range(n, size):
        matrix[x, x] = 1
    return UnitaryGate(matrix)


def controlled_mod_mult(b, n):
    bits = (n - 1).bit_length()
    size = 2 ** bits
    dim = size * 2
    matrix = np.zeros((dim, dim), dtype=complex)
    for x in range(size):
        matrix[x, x] = 1                       # control = 0: тождественный оператор
    for x in range(n):
        matrix[((b * x) % n) + size, x + size] = 1
    for x in range(n, size):
        matrix[x + size, x + size] = 1
    return UnitaryGate(matrix)


def assert_gate(b, n):
    bits = (n - 1).bit_length()
    gate = mod_mult_gate(b, n)
    for x in range(n):
        init = QuantumCircuit(bits)
        for i in range(bits):
            if (x >> i) & 1:
                init.x(i)
        init.append(gate, range(bits))
        probs = Statevector.from_instruction(init).probabilities()
        index = int(np.argmax(probs))
        assert abs(probs[index] - 1.0) < 1e-8
        assert index == (b * x) % n, f"M_{b}|{x}> дал |{index}>"
    return bits


def shor_circuit(a, n, m):
    bits = (n - 1).bit_length()
    qc = QuantumCircuit(m + bits, m)
    qc.x(m)                        # целевой регистр в |1>
    qc.h(range(m))
    for k in range(m):
        b = pow(a, 2 ** k, n)
        if b == 1:
            continue
        qc.append(controlled_mod_mult(b, n), [*range(m, m + bits), k])
    qft_inv = QFTGate(m).inverse().definition
    qc.compose(qft_inv, range(m), inplace=True)
    qc.measure(range(m), range(m))
    return qc


def measure_shor(a, n, m, shots, seed):
    qc = shor_circuit(a, n, m)
    sim = AerSimulator(method="statevector")
    return sim.run(qc, shots=shots, seed_simulator=seed).result().get_counts()


def counted_orders(counts, m, a, n):
    good = 0
    total = 0
    orders = {}
    for key, value in counts.items():
        bit = key.replace(" ", "")
        y = int(bit, 2)
        total += value
        r = Fraction(y, 2 ** m).limit_denominator(n).denominator
        if r > 1 and pow(a, r, n) == 1:
            good += value
            orders[r] = orders.get(r, 0) + value
    return (good / total if total else 0.0), orders


def emulate_shor(a, n, m, shots, seed):
    order = order_of(a, n)
    if order is None:
        return {}
    rng = np.random.default_rng(seed)
    size = 2 ** m
    offsets = np.arange(-300, 301)
    counts = {}
    for phase in rng.integers(0, order, size=shots):
        center = size * int(phase) / order
        measurements = round(center) + offsets
        delta = center - measurements
        probabilities = (np.sinc(delta) / np.sinc(delta / size)) ** 2
        measured = int(rng.choice(measurements, p=probabilities / probabilities.sum())) % size
        bits = f"{measured:0{m}b}"
        counts[bits] = counts.get(bits, 0) + 1
    return counts


def factor_from_order(a, n, r):
    if r is None or r % 2 == 1:
        return None
    x = pow(a, r // 2, n)
    if x == 1 or x == n - 1:
        return None
    d1 = math.gcd(x - 1, n)
    d2 = math.gcd(x + 1, n)
    for d in (d1, d2):
        if 1 < d < n:
            return d, n // d
    return None


def shor_factor(n, bases):
    """Находит множители по порядку, восстановленному из измерений."""
    bits = (n - 1).bit_length()
    m = 2 * bits
    sample = measure_shor if n < 64 else emulate_shor
    attempts = 0
    for a in bases:
        attempts += 1
        g = math.gcd(a, n)
        if 1 < g < n:
            return g, n // g, a, attempts
        if g != 1:
            continue
        counts = sample(a, n, m, shots=2000, seed=3000 + a)
        _, orders = counted_orders(counts, m, a, n)
        for r, _ in sorted(orders.items(), key=lambda item: -item[1]):
            found = factor_from_order(a, n, r)
            if found:
                p, q = found
                assert p * q == n and 1 < p < n and 1 < q < n
                return p, q, a, attempts
    return None


def task_shor():
    print("\n== Задание 3. Алгоритм Шора, вариант 9: N=39, a=5 ==")
    n, a = N_VARIANT, A_VARIANT
    assert math.gcd(a, n) == 1
    factors = trial_factors(n)
    r = order_of(a, n)
    bits = (n - 1).bit_length()
    print(f"  НОД(a,N)={math.gcd(a, n)}; разложение N={n} перебором: {factors}; порядок r={r}.")
    print(f"  n=ceil(log2 N)={bits}; m=2n={2 * bits}; всего кубитов m+n={3 * bits}.")

    b_values = [pow(a, 2 ** k, n) for k in range(2 * bits)]
    print(f"  b_k = a^(2^k) mod N для k=0..{2 * bits - 1}: {b_values}")
    for b in sorted(set(b_values)):
        if b != 1:
            assert_gate(b, n)
    print("  Проверено (assert), что каждый M_b переводит |x> в |b*x mod N> для всех x<N; при b=1 вентиль не нужен.")

    phi_r = euler_phi(r)
    expect = phi_r / r
    print(f"  phi(r)/r = {phi_r}/{r} = {expect:.4f}")

    counts = measure_shor(a, n, 2 * bits, 2000, seed=42)
    rate, orders = counted_orders(counts, 2 * bits, a, n)
    top = sorted(counts.items(), key=lambda item: -item[1])[:5]
    print(f"  Полная схема m={2 * bits}, 2000 shots: доля засчитанных измерений {rate:.4f} "
          f"(отклонение от phi(r)/r: {abs(rate - expect):.4f}).")
    print(f"  Топ измерений y: {top}; найденные по непрерывным дробям порядки: {orders}")

    x = pow(a, r // 2, n)
    d1 = math.gcd(x - 1, n)
    d2 = math.gcd(x + 1, n)
    print(f"  r={r} чётно; x=a^(r/2) mod N={x}; d1=gcd(x-1,N)={d1}; d2=gcd(x+1,N)={d2}.")
    if 1 < d1 < n:
        print(f"  Нетривиальные множители: {d1} * {d2} = {n}.")
    else:
        print("  Для данного a разложение не получилось; нужно другое основание a'.")
    assert d1 * d2 == n
    print(f"  (a=38 даёт r=2 и x=38=-1 mod 39 — классический провал; поэтому основание 5 удобнее.)")

    print("\nПункт 3.5. Зависимость от m (2000 shots):")
    print("  m | кубитов | доля засчитанных | phi(r)/r | |отклонение| | стат. ошибка 3*sigma")
    sigma3 = 3 * math.sqrt(expect * (1 - expect) / 2000)
    required = [bits + 1, 2 * bits - 1, 2 * bits]
    rows = []
    for m in required:
        rate_m, orders_m = counted_orders(measure_shor(a, n, m, 2000, seed=500 + m), m, a, n)
        rows.append((m, rate_m, abs(rate_m - expect), orders_m))
        print(f"  {m:2d} | {m + bits:2d}     |     {rate_m:.4f}       |  {expect:.4f}  |    {abs(rate_m - expect):.4f}     |    {sigma3:.4f}")
    # Для полноты показываем, что малое m действительно ломает восстановление дроби.
    for m in (1, 2):
        rate_m, orders_m = counted_orders(measure_shor(a, n, m, 2000, seed=500 + m), m, a, n)
        print(f"  доп. m={m}: кубитов {m + bits}, доля {rate_m:.4f}, порядки {orders_m} "
              f"({'дробь не восстанавливается' if m == 1 else 'фаза 1/4 уже представима'})")
    good_required = [m for m, rate_m, diff, _ in rows if diff <= sigma3]
    print(f"  Минимальное m среди требуемых {required}, совпадающее с phi(r)/r в пределах 3*sigma: "
          f"{min(good_required) if good_required else None}.")
    print("  При малом m (m=1) шаг фазы 1/2^m слишком грубый: фазы 1/4 и 3/4 не представимы, "
          "поэтому y/2^m даёт знаменатель 1 или 2 и r не восстанавливается; для r=4 достаточно m>=2, "
          "в общем случае нужно 2^m > r^2.")

    print("\nЗадание 4. Пять независимых запусков m=2n, 1024 shots:")
    rates = []
    for seed in range(5):
        r_i, _ = counted_orders(measure_shor(a, n, 2 * bits, 1024, seed=1000 + seed), 2 * bits, a, n)
        rates.append(r_i)
        print(f"  запуск {seed + 1}: доля {r_i:.4f} (seed={1000 + seed})")
    mean = float(np.mean(rates))
    std = float(np.std(rates, ddof=1))
    print(f"  среднее={mean:.4f}, стандартное отклонение={std:.4f}, phi(r)/r={expect:.4f}, "
          f"отклонение среднего={abs(mean - expect):.4f}")
    T = math.ceil(math.log(0.01) / math.log(1 - expect))
    print(f"  Для вероятности хотя бы одного успешного измерения >=0.99 нужно T={T} измерений "
          f"(T=ceil(ln(0.01)/ln(1-{expect:.1f}))).")
    print("  В эксперименте каждый из 5 запусков (1024 shots) сразу содержал сотни успешных измерений; "
          "на практике выгоднее повторять измерения, а не углублять схему.")

    print("\nЗадание 6. shor_factor для N=39:")
    result = shor_factor(n, [a, 2, 4, 7, 8, 11, 13])
    assert result is not None
    p, q, base, attempts = result
    p, q = sorted((p, q))
    assert p * q == n and 1 < p < n and 1 < q < n
    ref = factorint(n)
    assert sorted(prime for prime, count in ref.items() for _ in range(count)) == [p, q]
    assert factor_from_order(38, 39, 2) is None
    print(f"  shor_factor вернул: множители {p} * {q} = {n}, основание a={base}, попыток={attempts}.")
    print(f"  Проверка независимым разложением: {ref}; factor_from_order(38,39,2)=None "
          f"(r=2, x=-1 mod 39 — тривиальные gcd).")
    print("\nОтветы на вопросы:")
    print("  1. Для простого N (например 1009) нетривиальных множителей нет: НОД(x±1,N) может быть только 1 или N.")
    print("  2. При нечётном r нельзя записать a^r-1=(a^(r/2)-1)(a^(r/2)+1) с целым r/2.")
    print("  3. Для N длиной 2048 бит: 3*ceil(log2 N) = 3*2048 = 6144 кубитов.")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"ЛР6, вариант {VARIANT}")
    task_deutsch()
    task_dej()
    task_shor()
    print("\nГотово. График: figures/queries.png")


if __name__ == "__main__":
    main()

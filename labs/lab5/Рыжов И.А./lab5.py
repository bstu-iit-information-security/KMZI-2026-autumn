"""Лабораторная работа №5. Квантовые сумматоры. Алгоритм Гровера.

Вариант 9:
  * задание 2: F(A, B, C, D) = (A OR D) AND (B OR C) AND NOT(A AND C);
  * задание 7: N = 2^5 = 32, |w> = |10110>.
"""

import math
from functools import lru_cache
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Operator, Statevector
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error

OUT = Path(__file__).resolve().parent / "figures"
VARIANT = 9
MARKED_VARIANT = "10110"
N_VARIANT = 32
GROVER_MARKED = "1010011"

AER = AerSimulator()

VARIANT_STATES = [
    # 1-10, N = 2^5
    "01010", "10101", "11001", "00110", "11100",
    "00011", "10010", "01101", "10110", "01001",
    # 11-20, N = 2^6
    "001101", "110010", "101010", "010101", "111000",
    "000111", "100110", "011001", "110100", "001011",
    # 21-30, N = 2^7
    "0101010", "1010101", "1100110", "0011001", "1111000",
    "0000111", "1001011", "0110100", "1011010", "0100101",
]


# ---------------------------------------------------------------------------
# Общие вспомогательные функции
# ---------------------------------------------------------------------------
def prepare(qc, values):
    """Задаёт вычислительный базис: values = {номер_кубита: 0/1}."""
    for qubit, bit in values.items():
        if bit:
            qc.x(qubit)


def dominant_state(sv):
    """Возвращает (номер базисного состояния, битовая строка q_{n-1}...q_0)."""
    probs = sv.probabilities()
    index = int(np.argmax(probs))
    assert abs(probs[index] - 1.0) < 1e-8, "состояние не является базисным"
    return index, format(index, f"0{sv.num_qubits}b")


def bits_from_state(state, qubits):
    n = len(state)
    return {q: int(state[n - 1 - q]) for q in qubits}


def gate_metrics(qc):
    ops = qc.count_ops()
    return ops.get("cx", 0), ops.get("ccx", 0), qc.depth()


def save_plot(path, xs, series, title, ylabel, xlabel="k", hline=None):
    plt.figure(figsize=(7.5, 4.5))
    for label, ys in series:
        plt.plot(xs, ys, marker="o", markersize=4, label=label)
    if hline is not None:
        plt.axhline(hline[0], linestyle="--", color=hline[1], label=hline[2])
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    plt.legend(fontsize=8)
    plt.tight_layout()
    plt.savefig(path, dpi=120)
    plt.close()


# ---------------------------------------------------------------------------
# Задание 1. Сумматоры
# ---------------------------------------------------------------------------
def add_full_adder(qc, a, b, cin, s, c):
    """Полный сумматор на 5 кубитах только из X/CX/CCX (без ancilla)."""
    # S = A xor B xor X
    qc.cx(a, s)
    qc.cx(b, s)
    qc.cx(cin, s)
    # C = majority(A, B, X) = AB xor AX xor BX
    qc.ccx(a, b, c)
    qc.ccx(a, cin, c)
    qc.ccx(b, cin, c)


def direct_full_adder():
    qc = QuantumCircuit(5)
    add_full_adder(qc, 0, 1, 2, 3, 4)
    return qc


def add_half_adder(qc, a, b, s, c):
    qc.cx(a, s)
    qc.cx(b, s)
    qc.ccx(a, b, c)


def add_or(qc, a, b, out):
    # out = a OR b (out инициализирован |0>)
    qc.cx(a, out)
    qc.cx(b, out)
    qc.ccx(a, b, out)


def two_half_adders_full_adder():
    """Полный сумматор из двух полусумматоров и OR.

    Кубиты: A=0, B=1, X=2, S=3, C=4,
            sum1=5, carry1=6, carry2=7.
    """
    qc = QuantumCircuit(8)
    add_half_adder(qc, 0, 1, 5, 6)   # A+B:  sum1, carry1
    add_half_adder(qc, 5, 2, 3, 7)   # sum1+X: S, carry2
    add_or(qc, 6, 7, 4)              # C = carry1 OR carry2
    return qc


def ripple_adder(width):
    """Сумматор в цепочке переноса для двух width-битных чисел."""
    a = list(range(width))
    b = list(range(width, 2 * width))
    s = list(range(2 * width, 3 * width))
    c = list(range(3 * width, 4 * width))
    qc = QuantumCircuit(4 * width)
    add_half_adder(qc, a[0], b[0], s[0], c[0])
    for i in range(1, width):
        add_full_adder(qc, a[i], b[i], c[i - 1], s[i], c[i])
    return qc, a, b, s, c


def run_ripple(width, aval, bval):
    block, a, b, s, c = ripple_adder(width)
    qc = QuantumCircuit(block.num_qubits)
    values = {}
    for i in range(width):
        values[a[i]] = (aval >> i) & 1
        values[b[i]] = (bval >> i) & 1
    prepare(qc, values)
    qc.compose(block, inplace=True)
    _, state = dominant_state(Statevector.from_instruction(qc))
    got = bits_from_state(state, s + [c[-1]])
    result = 0
    for i in range(width):
        result |= got[s[i]] << i
    result |= got[c[-1]] << width
    return result


def task_adder():
    print("\n== Задание 1. Сумматоры ==")
    direct = direct_full_adder()
    assert set(direct.count_ops()) <= {"cx", "ccx"}
    print("Прямой 5-кубитный сумматор: вентили", dict(direct.count_ops()))

    # A=1, B=0, X=1
    qc = QuantumCircuit(5)
    prepare(qc, {0: 1, 1: 0, 2: 1})
    qc.compose(direct, inplace=True)
    sv = Statevector.from_instruction(qc)
    print("Вектор состояния для A=1, B=0, X=1:")
    for index, amp in enumerate(sv.data):
        if abs(amp) > 1e-9:
            print(f"  |{index:05b}> (q4 q3 q2 q1 q0 = C S X B A): {amp.real:+.6f}{amp.imag:+.6f}j")
    _, state = dominant_state(sv)
    got = bits_from_state(state, [0, 1, 2, 3, 4])
    print(f"  A={got[0]}, B={got[1]}, X={got[2]} -> S={got[3]}, C={got[4]}")
    assert (got[3], got[4]) == (0, 1)

    meas = QuantumCircuit(5, 5)
    prepare(meas, {0: 1, 1: 0, 2: 1})
    meas.compose(direct, inplace=True)
    meas.measure(range(5), range(5))
    counts = AER.run(meas, shots=1024, seed_simulator=42).result().get_counts()
    print("  Распределение измерений (1024 shots):", counts)
    sc = {}
    for key, value in counts.items():
        key = key.replace(" ", "")
        sc_key = f"S={key[1]}, C={key[0]}"
        sc[sc_key] = sc.get(sc_key, 0) + value
    print("  Распределение (S, C):", sc)
    print("  S=0, C=1 соответствует 1+0+1=2 = 10_2: младший бит S=0, перенос C=1.")

    one_ha = two_half_adders_full_adder()
    print("\nA B X | Sож Cож | Sпрям Cпрям | S2HA C2HA")
    for x in range(8):
        a, b, cin = (x >> 2) & 1, (x >> 1) & 1, x & 1
        want_s = a ^ b ^ cin
        want_c = (a & b) | (a & cin) | (b & cin)

        qc1 = QuantumCircuit(5)
        prepare(qc1, {0: a, 1: b, 2: cin})
        qc1.compose(direct, inplace=True)
        _, st1 = dominant_state(Statevector.from_instruction(qc1))
        got1 = bits_from_state(st1, [3, 4])
        assert got1[3] == want_s and got1[4] == want_c

        qc2 = QuantumCircuit(8)
        prepare(qc2, {0: a, 1: b, 2: cin})
        qc2.compose(one_ha, inplace=True)
        _, st2 = dominant_state(Statevector.from_instruction(qc2))
        got2 = bits_from_state(st2, [3, 4])
        # Те же тесты, что и для прямого сумматора.
        assert got2[3] == want_s and got2[4] == want_c
        print(f"{a} {b} {cin} |  {want_s}   {want_c}  |   {got1[3]}     {got1[4]}    |   {got2[3]}     {got2[4]}")

    print("\nСравнение реализаций полного сумматора:")
    for name, circuit in (("прямой 5-кубитный", direct), ("два полусумматора + OR", one_ha)):
        cx, ccx, depth = gate_metrics(circuit)
        print(f"  {name}: кубитов {circuit.num_qubits}, CX {cx}, CCX {ccx}, глубина {depth}, всего {circuit.size()}")
    print("  Прямой сумматор экономичнее: 5 кубитов против 8, 6 вентилей против 9 "
          "(3 CX + 3 CCX против 6 CX + 3 CCX), и не оставляет ancilla-кубиты.")

    print("\nЦепочка переноса (проверка всех пар):")
    widths = (2, 3, 4)
    depths, cxs, ccxs, qubits_count = [], [], [], []
    for width in widths:
        circuit, _, _, _, _ = ripple_adder(width)
        limit = 1 << width
        for aval in range(limit):
            for bval in range(limit):
                assert run_ripple(width, aval, bval) == aval + bval
        cx, ccx, depth = gate_metrics(circuit)
        depths.append(depth)
        cxs.append(cx)
        ccxs.append(ccx)
        qubits_count.append(circuit.num_qubits)
        print(f"  {width} разряда: кубитов {circuit.num_qubits}, CX {cx}, CCX {ccx}, "
              f"глубина {depth}; проверено {limit * limit} пар (все входные наборы)")
    save_plot(OUT / "adder_depth.png", list(widths),
              [("глубина", depths), ("CX", cxs), ("CCX", ccxs)],
              "Рост сложности сумматора с разрядностью", "значение", xlabel="разрядность")


# ---------------------------------------------------------------------------
# Задание 2. Схема функции варианта 9
# ---------------------------------------------------------------------------
def gate_not(qc, a, out):
    """NOT: out = not a (out инициализирован |0>)."""
    qc.cx(a, out)
    qc.x(out)


def gate_and(qc, a, b, out):
    qc.ccx(a, b, out)


def gate_or(qc, a, b, out):
    qc.cx(a, out)
    qc.cx(b, out)
    qc.ccx(a, b, out)


def gate_xor(qc, a, b, out):
    qc.cx(a, out)
    qc.cx(b, out)


def gate_nand(qc, a, b, out):
    gate_and(qc, a, b, out)
    qc.x(out)


def gate_nor(qc, a, b, out):
    gate_or(qc, a, b, out)
    qc.x(out)


def gate_maj(qc, a, b, c, out):
    qc.ccx(a, b, out)
    qc.ccx(a, c, out)
    qc.ccx(b, c, out)


def f9_classic(bits):
    """Вариант 9: F = (A OR D) AND (B OR C) AND NOT(A AND C)."""
    a, b, c, d = (int(x) for x in bits)
    return int(((a or d) and (b or c) and (not (a and c))))


def f9_compute_base():
    """Базовая версия: каждый промежуточный результат в отдельной ancilla."""
    qc = QuantumCircuit(11)
    gate_or(qc, 0, 3, 5)     # t1 = A OR D
    gate_or(qc, 1, 2, 6)     # t2 = B OR C
    gate_and(qc, 0, 2, 7)    # t3 = A AND C
    gate_not(qc, 7, 8)       # t4 = NOT t3
    gate_and(qc, 5, 6, 9)    # t5 = t1 AND t2
    gate_and(qc, 9, 8, 10)   # t6 = F
    return qc, [5, 6, 7, 8, 9, 10]


def f9_compute_optimized():
    """Оптимизированная версия: 4 ancilla вместо 6."""
    qc = QuantumCircuit(9)
    gate_or(qc, 0, 3, 5)     # t1 = A OR D
    gate_or(qc, 1, 2, 6)     # t2 = B OR C
    gate_and(qc, 0, 2, 7)    # A AND C
    qc.x(7)                  # t3 = NOT(A AND C)
    gate_and(qc, 5, 6, 8)    # t4 = t1 AND t2
    return qc


def f9_circuit(optimized):
    if optimized:
        compute = f9_compute_optimized()
        n = 9
        out = 4
        ancillas = [5, 6, 7, 8]
        qc = QuantumCircuit(n)
        qc.compose(compute, inplace=True)
        qc.ccx(8, 7, out)                    # копируем t4 AND t3 на выход
        qc.compose(compute.inverse(), inplace=True)
    else:
        compute, ancillas = f9_compute_base()
        n = 11
        out = 4
        qc = QuantumCircuit(n)
        qc.compose(compute, inplace=True)
        qc.cx(10, out)                       # копируем результат на выход
        qc.compose(compute.inverse(), inplace=True)
    return qc, out, ancillas


def verify_f(optimized, shots=100):
    qc, out, ancillas = f9_circuit(optimized)
    rows = []
    for index in range(16):
        bits = [(index >> i) & 1 for i in range(4)]  # q0=A, q1=B, q2=C, q3=D
        classic = f9_classic(bits)

        init = QuantumCircuit(qc.num_qubits)
        prepare(init, {i: bits[i] for i in range(4)})
        init.compose(qc, inplace=True)
        sv = Statevector.from_instruction(init)
        _, state = dominant_state(sv)
        qbits = bits_from_state(state, [0, 1, 2, 3, out] + ancillas)
        quantum = qbits[out]
        assert quantum == classic
        assert all(qbits[q] == 0 for q in ancillas), "ancilla не вернулась в |0>"
        assert [qbits[i] for i in range(4)] == bits, "входные кубиты изменились"

        meas = QuantumCircuit(qc.num_qubits, qc.num_qubits)
        prepare(meas, {i: bits[i] for i in range(4)})
        meas.compose(qc, inplace=True)
        meas.measure(range(qc.num_qubits), range(qc.num_qubits))
        counts = AER.run(meas, shots=shots, seed_simulator=100 + index).result().get_counts()
        keys = [key.replace(" ", "") for key in counts]
        assert len(counts) == 1 and keys[0] == state
        measured = bits_from_state(keys[0], [out] + ancillas)
        assert measured[out] == classic
        assert all(measured[q] == 0 for q in ancillas)
        assert all(keys[0][qc.num_qubits - 1 - i] == str(bits[i]) for i in range(4))
        rows.append((bits, classic, measured[out], "OK"))
    return rows, qc, out, ancillas


def task_function():
    print("\n== Задание 2. F(A,B,C,D) = (A OR D) AND (B OR C) AND NOT(A AND C), вариант 9 ==")
    results = {}
    for optimized in (False, True):
        name = "оптимизированная" if optimized else "базовая"
        rows, qc, out, ancillas = verify_f(optimized, shots=100)
        cx, ccx, depth = gate_metrics(qc)
        print(f"\n{name.capitalize()} версия: кубитов {qc.num_qubits}, CX {cx}, CCX {ccx}, "
              f"глубина {depth}, ancilla {ancillas}")
        print("A B C D | F_класс | F_квант | ancilla | статус")
        for bits, classic, quantum, status in rows:
            print(f"{bits[0]} {bits[1]} {bits[2]} {bits[3]} |    {classic}     |    {quantum}    |   |0>    | {status}")
        print(f"  Все 16 входов проверены: Statevector + {100} shots на вход, ancilla в |0>.")
        results[optimized] = qc
    return results


def noise_model_for(ops_one, ops_two, p2):
    model = NoiseModel()
    if ops_one:
        model.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ops_one)
    if p2 > 0 and ops_two:
        model.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ops_two)
    return model


def transpiled_f_circuits(optimized):
    qc, out, _ = f9_circuit(optimized)
    compiled = []
    for index in range(16):
        bits = [(index >> i) & 1 for i in range(4)]
        run = QuantumCircuit(qc.num_qubits, 1)
        prepare(run, {i: bits[i] for i in range(4)})
        run.compose(qc, inplace=True)
        run.measure(out, 0)
        # Явно раскладываем CCX в CX, чтобы шумовая модель подействовала
        # на все двухкубитные вентили, включая полученные из CCX.
        compiled.append(transpile(
            run,
            basis_gates=["cx", "u", "measure"],
            optimization_level=1,
        ))
    return compiled


def noisy_accuracy(compiled, p2, ops_one, ops_two, shots=100):
    sim = AerSimulator(noise_model=noise_model_for(ops_one, ops_two, p2))
    correct = 0
    total = 0
    for index, circuit in enumerate(compiled):
        bits = [(index >> i) & 1 for i in range(4)]
        want = f9_classic(bits)
        counts = sim.run(circuit, shots=shots, seed_simulator=300 + index).result().get_counts()
        ones = sum(value for key, value in counts.items() if key.replace(" ", "")[-1] == "1")
        correct += ones if want else shots - ones
        total += shots
    return correct / total


def task_noise():
    print("\n== Задание 3. Шум в оптимизированной и базовой схемах ==")
    p2_values = [0.0, 0.001, 0.005, 0.01, 0.02]
    curves = {}
    for optimized in (False, True):
        name = "оптимизированная" if optimized else "базовая"
        compiled = transpiled_f_circuits(optimized)
        one_set, two_set = set(), set()
        for circuit in compiled:
            for inst in circuit.data:
                if inst.operation.name in ("measure", "barrier"):
                    continue
                if inst.operation.num_qubits == 1:
                    one_set.add(inst.operation.name)
                elif inst.operation.num_qubits == 2:
                    two_set.add(inst.operation.name)
        assert all(
            inst.operation.num_qubits <= 2
            for circuit in compiled
            for inst in circuit.data
            if inst.operation.name not in ("measure", "barrier")
        ), "после transpile не должно оставаться вентилей на >2 кубитах"
        cx_counts = sorted({
            sum(1 for inst in circuit.data if inst.operation.name == "cx")
            for circuit in compiled
        })
        print(f"  {name}: после transpile 1q-вентили {sorted(one_set)}, 2q-вентили {sorted(two_set)}, "
              f"число CX в схемах: {min(cx_counts)}..{max(cx_counts)}")
        curves[optimized] = [
            noisy_accuracy(compiled, p, sorted(one_set), sorted(two_set), shots=500)
            for p in p2_values
        ]
        print(f"  {name}: " + ", ".join(f"p2={p}: {acc:.3f}" for p, acc in zip(p2_values, curves[optimized])))

    save_plot(
        OUT / "noise.png",
        p2_values,
        [("базовая", curves[False]), ("оптимизированная", curves[True])],
        "Доля верных ответов F=(A∨D)∧(B∨C)∧¬(A∧C) при шуме",
        "доля верных",
        xlabel="p2 (шум CX)",
    )
    print("  Обе схемы теряют точность с ростом p2; оптимизированная схема содержит меньше CX "
          "и ancilla, поэтому её результат при том же p2 выше.")


# ---------------------------------------------------------------------------
# Задания 4-7. Алгоритм Гровера
# ---------------------------------------------------------------------------
@lru_cache(maxsize=None)
def build_oracle(n, marked):
    if len(marked) != n or any(ch not in "01" for ch in marked):
        raise ValueError("marked должна быть битовой строкой длины n")
    qc = QuantumCircuit(n, name=f"U_{marked}")
    # В Qiskit кубит 0 - младший разряд, строка marked задана как q_{n-1}...q_0.
    for i in range(n):
        if marked[n - 1 - i] == "0":
            qc.x(i)
    qc.h(n - 1)
    if n == 1:
        qc.z(0)
    else:
        qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    for i in range(n):
        if marked[n - 1 - i] == "0":
            qc.x(i)
    return qc


@lru_cache(maxsize=None)
def build_diffuser(n):
    qc = QuantumCircuit(n, name="diff")
    qc.h(range(n))
    qc.x(range(n))
    qc.h(n - 1)
    if n == 1:
        qc.z(0)
    else:
        qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    qc.x(range(n))
    qc.h(range(n))
    return qc


@lru_cache(maxsize=None)
def grover_circuit(n, marked_tuple, k):
    qc = QuantumCircuit(n)
    qc.h(range(n))
    oracles = [build_oracle(n, marked) for marked in marked_tuple]
    diffuser = build_diffuser(n)
    for _ in range(k):
        for oracle in oracles:
            qc.compose(oracle, inplace=True)
        qc.compose(diffuser, inplace=True)
    return qc


def exact_prob(n, marked_list, k):
    marked_tuple = tuple(marked_list)
    sv = Statevector.from_instruction(grover_circuit(n, marked_tuple, k))
    data = np.abs(sv.data) ** 2
    return float(sum(data[int(marked, 2)] for marked in marked_tuple))


@lru_cache(maxsize=None)
def measured_compiled(n, marked_tuple, k):
    qc = grover_circuit(n, marked_tuple, k).copy()
    qc.measure_all()
    return transpile(qc, AerSimulator(), optimization_level=1)


@lru_cache(maxsize=None)
def measured_compiled_cx(n, marked_tuple, k):
    """Схема для шумовой симуляции: MCX явно разложен в CX (и одно-кубитные U)."""
    qc = grover_circuit(n, marked_tuple, k).copy()
    qc.measure_all()
    return transpile(
        qc,
        basis_gates=["cx", "u", "measure"],
        optimization_level=1,
    )


def shot_prob(n, marked_list, k, shots, seed):
    marked_tuple = tuple(marked_list)
    compiled = measured_compiled(n, marked_tuple, k)
    counts = AER.run(compiled, shots=shots, seed_simulator=seed).result().get_counts()
    good = 0
    marked_set = set(marked_tuple)
    for key, value in counts.items():
        if key.replace(" ", "") in marked_set:
            good += value
    return good / shots


def theory_p(n, k, solutions=1):
    theta = math.asin(math.sqrt(solutions / (2 ** n)))
    return math.sin((2 * k + 1) * theta) ** 2


def first_local_max(values):
    values = list(values)
    if len(values) == 1 or values[0] >= values[1]:
        return 0
    for i in range(1, len(values) - 1):
        if values[i] >= values[i - 1] and values[i] >= values[i + 1]:
            return i
    if values[-1] >= values[-2]:
        return len(values) - 1
    return int(np.argmax(values))


def check_diffuser(n):
    got = np.array(Operator(build_diffuser(n)).data)
    size = 2 ** n
    state = np.ones(size) / math.sqrt(size)
    want = 2 * np.outer(state, state) - np.eye(size)
    ratio = None
    for i in range(size):
        for j in range(size):
            if abs(want[i, j]) > 1e-8:
                ratio = got[i, j] / want[i, j]
                break
        if ratio is not None:
            break
    assert abs(abs(ratio) - 1) < 1e-8
    assert np.allclose(got, ratio * want, atol=1e-8)
    return ratio


def task_oracle_diffuser():
    print("\n== Задание 4. Оракул, диффузор и формула Гровера ==")
    for n in (2, 3, 4, 5):
        for x in range(2 ** n):
            marked = format(x, f"0{n}b")
            op = np.array(Operator(build_oracle(n, marked)).data)
            identity = np.eye(2 ** n)
            for basis in range(2 ** n):
                phase = op[basis, basis]
                expect = -1 if basis == x else 1
                assert abs(phase - expect) < 1e-8
                assert np.allclose(op[:, basis], phase * identity[:, basis])
        print(f"  Оракул: n={n}, проверены все {2 ** n} базисных состояний (фаза -1 только у отмеченного).")

    for n in (2, 3, 4):
        phase = check_diffuser(n)
        print(f"  Диффузор n={n}: матрица равна общему множителю ({phase.real:.1f}{phase.imag:+.1f}j) * (2|s><s|-I).")
    print("  Для n>=2 общий множитель равен -1: X^n MCZ X^n = -(2|0><0|-I), "
          "глобальная фаза -1 не меняет вероятности.")

    marked = "101"
    for k in (1, 2):
        got = exact_prob(3, [marked], k)
        want = theory_p(3, k)
        assert abs(got - want) < 1e-8
        print(f"  n=3, M=1, k={k}: P_точн={got:.6f}, sin^2((2k+1)theta)={want:.6f}")


def task_grover_main():
    print("\n== Задание 5. |w> = |1010011>, N = 128 ==")
    marked7 = GROVER_MARKED
    n = 7
    ks = list(range(16))
    exact = [exact_prob(n, [marked7], k) for k in ks]
    exper = [shot_prob(n, [marked7], k, 1024, seed=500 + k) for k in ks]
    formula = [theory_p(n, k) for k in ks]
    save_plot(
        OUT / "grover7.png",
        ks,
        [("точная Statevector", exact), ("1024 shots (Aer)", exper), ("sin^2((2k+1)theta)", formula)],
        "Гровер для |1010011>, N=128",
        "вероятность P(k)",
    )
    floor_k = math.floor(math.pi / 4 * math.sqrt(128))
    round_k = round(math.pi / 4 * math.sqrt(128))
    best_formula = max(ks, key=lambda k: formula[k])
    best_exact = first_local_max(exact)
    best_exp = int(np.argmax(exper))
    print(f"  N=128: floor(pi/4*sqrt N)={floor_k}, round(pi/4*sqrt N)={round_k}, "
          f"максимум sin^2 при k={best_formula}, квантовая схема max при k={best_exact}, "
          f"эксперимент (1024 shots) при k={best_exp}.")
    for k in (floor_k, round_k):
        print(f"    P_теор(k={k})={formula[k]:.6f}, P_точн(k={k})={exact[k]:.6f}")
    near = sorted(ks, key=lambda k: abs(formula[k] - formula[best_formula]))[:3]
    print("  Ближайшие к максимуму значения:", ", ".join(f"k={k}: {formula[k]:.6f}" for k in near))

    shots_levels = [16, 64, 256, 1024]
    fractions = []
    target = best_exact
    for shots in shots_levels:
        hits = 0
        for run in range(20):
            curve = [
                shot_prob(n, [marked7], k, shots, seed=10000 + run * 100 + shots + 7 * k)
                for k in ks
            ]
            hits += int(int(np.argmax(curve)) == target)
        fractions.append(hits / 20)
        print(f"  shots={shots}: доля совпадений экспериментального оптимума с k_теор={target}: {fractions[-1]:.2f} ({hits}/20)")
    good_shots = [shots for shots, frac in zip(shots_levels, fractions) if frac >= 0.90]
    min_shots = min(good_shots) if good_shots else None
    save_plot(
        OUT / "shots.png",
        shots_levels,
        [("доля совпадений", fractions)],
        "Совпадение экспериментального оптимума с теоретическим",
        "доля запусков",
        xlabel="shots",
        hline=(0.90, "red", "порог 0.90"),
    )
    print(f"  Минимальное число shots с долей >= 90%: {min_shots if min_shots is not None else 'не достигнуто'}"
          f" (при 1024 shots доля {fractions[-1]:.2f}).")


def task_grover_multi():
    print("\n== Задание 6. Несколько отмеченных состояний, N = 64 ==")
    rng = np.random.default_rng(9)  # фиксированный seed варианта
    ks = list(range(16))
    rows = []
    for count in (1, 2, 3, 4, 8):
        chosen = sorted(int(v) for v in rng.choice(64, size=count, replace=False))
        marked = [format(v, "06b") for v in chosen]
        curve = [exact_prob(6, marked, k) for k in ks]
        peak = first_local_max(curve)
        theory = math.floor(math.pi / 4 * math.sqrt(64 / count))
        global_k = int(np.argmax(curve))
        rows.append((count, theory, peak, curve[peak], global_k, curve[global_k], marked))
        print(f"  M={count:2d}: k_теор=floor(pi/4*sqrt(64/M))={theory}, "
              f"k_первый_максимум={peak}, P={curve[peak]:.4f}, "
              f"глобальный максимум k={global_k} (P={curve[global_k]:.4f})")
        print(f"        отмеченные: {', '.join(marked)}")
        if count in (1, 2, 4, 8):
            save_plot(
                OUT / f"multi_{count}.png",
                ks,
                [(f"M={count} точная", curve), (f"M={count} формула", [theory_p(6, k, count) for k in ks])],
                f"Гровер для N=64, M={count}",
                "P(k)",
            )
    print("  Таблица задания 6:")
    print("   M | k_теор | k_первый | P(первый) | k_глобальный | P(глобальный)")
    for count, theory, peak, p_peak, global_k, p_global, _ in rows:
        print(f"  {count:2d} |   {theory:2d}   |    {peak:2d}    |   {p_peak:.4f}   |      {global_k:2d}      |    {p_global:.4f}")
    diff_rows = [row for row in rows if row[4] != row[2]]
    if diff_rows:
        for count, _, peak, _, global_k, _, _ in diff_rows:
            print(f"  Глобальный максимум не совпал с первым при M={count}: "
                  f"первый максимум k={peak}, глобальный k={global_k}.")
    else:
        print("  Для выбранных M глобальный максимум совпал с первым локальным.")

    print("  Проверка M = N/2 = 32 и M = 3N/4 = 48:")
    for count in (32, 48):
        chosen = sorted(int(v) for v in rng.choice(64, size=count, replace=False))
        marked = [format(v, "06b") for v in chosen]
        curve = [exact_prob(6, marked, k) for k in ks]
        print(f"    M={count}: P(0)={curve[0]:.4f}, max P={max(curve):.4f} при k={int(np.argmax(curve))}, "
              f"P(k=1)={curve[1]:.4f}, P(k=2)={curve[2]:.4f}; "
              f"формула P(0)={theory_p(6, 0, count):.4f}")
    print("    При M>=N/2 классический случайный выбор уже даёт P>=1/2 (или 3/4), "
          "а итерация Гровера только уменьшает вероятность — оптимально k=0, "
          "то есть алгоритм Гровера полезен при малом числе решений M << N.")


def task_variants():
    print("\n== Задание 7. Вариант 9 и сводка по вариантам ==")
    ks = list(range(16))
    n = 5
    exact = [exact_prob(n, [MARKED_VARIANT], k) for k in ks]
    exper = [shot_prob(n, [MARKED_VARIANT], k, 1024, seed=900 + k) for k in ks]
    formula = [theory_p(n, k) for k in ks]
    save_plot(
        OUT / "variant9.png",
        ks,
        [("точная Statevector", exact), ("1024 shots (Aer)", exper), ("sin^2((2k+1)theta)", formula)],
        f"Вариант 9: |{MARKED_VARIANT}>, N=32",
        "вероятность P(k)",
    )
    k_theory = math.floor(math.pi / 4 * math.sqrt(N_VARIANT))
    k_exact = first_local_max(exact)
    k_exp = int(np.argmax(exper))
    print(f"  Вариант {VARIANT}: N={N_VARIANT}, |w>=|{MARKED_VARIANT}>, "
          f"k_теор={k_theory}, k_точн(первый максимум)={k_exact}, k_эксп={k_exp}, "
          f"max P_точн={max(exact):.6f}")

    # Полная таблица по 30 вариантам (проверка зависимости от состояния).
    all_rows = []
    group_curves = {5: [], 6: [], 7: []}
    for idx, state in enumerate(VARIANT_STATES, start=1):
        bits = 5 if idx <= 10 else (6 if idx <= 20 else 7)
        ex = [exact_prob(bits, [state], k) for k in ks]
        exp = [shot_prob(bits, [state], k, 1024, seed=20000 + idx * 100 + k) for k in ks]
        all_rows.append((idx, 2 ** bits, state, math.floor(math.pi / 4 * math.sqrt(2 ** bits)),
                         first_local_max(ex), int(np.argmax(exp)), max(ex)))
        group_curves[bits].append(exp)
    print("  Сводная таблица (M=1):")
    print("  вар |   N  |   |w>   | k_теор | k_точн | k_эксп | max P_точн")
    for row in all_rows:
        print(f"   {row[0]:2d} | {row[1]:4d} | {row[2]:>5s} |   {row[3]:2d}   |   {row[4]:2d}   |   {row[5]:2d}   |   {row[6]:.6f}")

    for bits, curves in group_curves.items():
        n_bits = bits
        ex = [theory_p(n_bits, k) for k in ks]
        mean_exp = np.mean(curves, axis=0)
        min_exp = np.min(curves, axis=0)
        max_exp = np.max(curves, axis=0)
        plt.figure(figsize=(7.5, 4.5))
        plt.plot(ks, ex, "k--", linewidth=2, label="точная формула")
        for i, curve in enumerate(curves):
            plt.plot(ks, curve, alpha=0.35, linewidth=0.8)
        plt.fill_between(ks, min_exp, max_exp, alpha=0.2, label="разброс 1024 shots")
        plt.plot(ks, mean_exp, marker="o", markersize=3, label="среднее по группе")
        plt.xlabel("k")
        plt.ylabel("P(k)")
        plt.title(f"Группа N=2^{n_bits} (варианты {1 if bits == 5 else (11 if bits == 6 else 21)}-"
                  f"{10 if bits == 5 else (20 if bits == 6 else 30)})")
        plt.grid(True, alpha=0.3)
        plt.legend(fontsize=8)
        plt.tight_layout()
        plt.savefig(OUT / f"group_N{2 ** bits}.png", dpi=120)
        plt.close()

    k_exact_values = sorted({row[4] for row in all_rows})
    k_exp_values = sorted({row[5] for row in all_rows})
    print(f"  Внутри групп k_точн одинаков для всех состояний с данным N (множество: {k_exact_values}); "
          f"k_эксп принимает значения {k_exp_values} из-за статистического разброса 1024 shots.")
    print("  Точный результат не зависит от конкретного |w> при M=1: важны только N и M; "
          "экспериментальный максимум может «перескочить» на соседнее k из-за конечной выборки.")

    # Пункт 7.4: шум на CX для N=2^5. По методичке - вариант 1, дополнительно свой вариант 9.
    print("\n  Пункт 7.4. Шум p2 на CX в схеме Гровера (N=32):")
    for label, state in (("вариант 1", "01010"), ("вариант 9 (свой)", MARKED_VARIANT)):
        ideal = [exact_prob(5, [state], k) for k in ks]
        noisy = {}
        for p2 in (0.005, 0.02):
            values = []
            for k in ks:
                compiled = measured_compiled_cx(5, (state,), k)
                one_set, two_set = set(), set()
                for inst in compiled.data:
                    if inst.operation.name in ("measure", "barrier"):
                        continue
                    if inst.operation.num_qubits == 1:
                        one_set.add(inst.operation.name)
                    elif inst.operation.num_qubits == 2:
                        two_set.add(inst.operation.name)
                model = noise_model_for(sorted(one_set), sorted(two_set), p2)
                sim = AerSimulator(noise_model=model)
                counts = sim.run(compiled, shots=1024, seed_simulator=7000 + k).result().get_counts()
                good = sum(v for key, v in counts.items() if key.replace(" ", "") == state)
                values.append(good / 1024)
            noisy[p2] = values
            print(f"    {label}, |{state}>, p2={p2}: "
                  f"max P_шум={max(values):.4f} при k={int(np.argmax(values))}; "
                  f"идеальный max={max(ideal):.4f} при k={int(np.argmax(ideal))}")
        save_plot(
            OUT / ("noise_grover_v1.png" if state == "01010" else "noise_grover_v9.png"),
            ks,
            [("идеальная точно", ideal)] + [(f"p2={p2}", noisy[p2]) for p2 in (0.005, 0.02)],
            f"Шум в алгоритме Гровера: {label}, |{state}>",
            "P(k)",
        )
    print("  Шум уменьшает высоту пика и может сдвинуть оптимум к меньшим k: "
          "чем больше итераций, тем глубже схема и тем сильнее накапливается ошибка.")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"ЛР5, вариант {VARIANT}")
    task_adder()
    task_function()
    task_noise()
    task_oracle_diffuser()
    task_grover_main()
    task_grover_multi()
    task_variants()
    print("\nГотово. Графики: figures/")


if __name__ == "__main__":
    main()

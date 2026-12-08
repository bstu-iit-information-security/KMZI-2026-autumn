import math
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Operator, Statevector
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error

OUT = Path(__file__).resolve().parent / "figures"
MARKED_11 = "001101"
N_11 = 64


def bits_of(sv, n, qubits):
    key = max(sv.probabilities_dict(), key=sv.probabilities_dict().get)
    return {q: int(key[n - 1 - q]) for q in qubits}


def dominant_key(sv):
    probs = sv.probabilities_dict()
    return max(probs, key=probs.get), probs


def cx_ccx(qc):
    ops = qc.count_ops()
    return ops.get("cx", 0), ops.get("ccx", 0)


def or2(qc, a, b, dest):
    qc.cx(a, dest)
    qc.cx(b, dest)
    qc.ccx(a, b, dest)


def full_adder(a, b, cin, s, c):
    qc = QuantumCircuit(max(a, b, cin, s, c) + 1)
    qc.cx(a, s)
    qc.cx(b, s)
    qc.cx(cin, s)
    qc.ccx(a, b, c)
    qc.ccx(a, cin, c)
    qc.ccx(b, cin, c)
    return qc


def full_adder_from_halves(a, b, cin, s, c1, c2, cout):
    qc = QuantumCircuit(max(a, b, cin, s, c1, c2, cout) + 1)
    qc.cx(a, s)
    qc.cx(b, s)
    qc.ccx(a, b, c1)
    qc.ccx(s, cin, c2)
    qc.cx(cin, s)
    or2(qc, c1, c2, cout)
    return qc


def prepare(qc, values):
    for q, bit in values.items():
        if bit:
            qc.x(q)


def ripple_adder(width):
    a = list(range(width))
    b = list(range(width, 2 * width))
    s = list(range(2 * width, 3 * width))
    c = list(range(3 * width, 4 * width))
    qc = QuantumCircuit(4 * width)
    qc.cx(a[0], s[0])
    qc.cx(b[0], s[0])
    qc.ccx(a[0], b[0], c[0])
    for i in range(1, width):
        block = full_adder(a[i], b[i], c[i - 1], s[i], c[i])
        qc.compose(block, inplace=True)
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
    got = bits_of(Statevector.from_instruction(qc), qc.num_qubits, s + [c[-1]])
    result = 0
    for i in range(width):
        result |= got[s[i]] << i
    result |= got[c[-1]] << width
    return result


def f_classic(bits):
    a, b, c, d, e = bits
    return (a & b) | (c & d) | (e & (a ^ b))


def f_compute(qc, optimized):
    if optimized:
        scratch0, scratch1, acc = 5, 6, 7
        qc.ccx(0, 1, scratch0)
        qc.ccx(2, 3, scratch1)
        or2(qc, scratch0, scratch1, acc)
        qc.ccx(0, 1, scratch0)
        qc.ccx(2, 3, scratch1)
        qc.cx(0, scratch0)
        qc.cx(1, scratch0)
        qc.ccx(4, scratch0, scratch1)
        qc.cx(0, scratch0)
        qc.cx(1, scratch0)
        or2(qc, acc, scratch1, scratch0)
        return scratch0
    ab, cd, xor_q, eand, or1, result = 5, 6, 7, 8, 9, 10
    qc.ccx(0, 1, ab)
    qc.ccx(2, 3, cd)
    qc.cx(0, xor_q)
    qc.cx(1, xor_q)
    qc.ccx(4, xor_q, eand)
    or2(qc, ab, cd, or1)
    or2(qc, or1, eand, result)
    return result


def f_circuit(optimized):
    n = 9 if optimized else 12
    compute = QuantumCircuit(n)
    result = f_compute(compute, optimized)
    out = n - 1
    qc = QuantumCircuit(n)
    qc.compose(compute, inplace=True)
    qc.cx(result, out)
    qc.compose(compute.inverse(), inplace=True)
    return qc, out


def sample_output(qc, inputs, out, shots):
    run = QuantumCircuit(qc.num_qubits, 1)
    prepare(run, {i: inputs[i] for i in range(len(inputs))})
    run.compose(qc, inplace=True)
    run.measure(out, 0)
    sim = AerSimulator()
    counts = sim.run(transpile(run, sim), shots=shots).result().get_counts()
    ones = sum(v for k, v in counts.items() if k[-1] == "1")
    return ones > shots / 2


def ancilla_clean(qc, inputs, out):
    run = QuantumCircuit(qc.num_qubits)
    prepare(run, {i: bit for i, bit in enumerate(inputs)})
    run.compose(qc, inplace=True)
    key, _ = dominant_key(Statevector.from_instruction(run))
    n = run.num_qubits
    for q in range(5, n):
        if q == out:
            continue
        if key[n - 1 - q] != "0":
            return False
    return True


def noise_for(p2):
    model = NoiseModel()
    model.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ["u", "sx", "x", "rz", "id"])
    if p2 > 0:
        model.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ["cx"])
    return model


def noisy_accuracy(optimized, p2, shots=256):
    qc, out = f_circuit(optimized)
    sim = AerSimulator(noise_model=noise_for(p2))
    correct = 0
    total = 0
    for x in range(32):
        bits = [(x >> i) & 1 for i in range(5)]
        run = QuantumCircuit(qc.num_qubits, 1)
        prepare(run, {i: bits[i] for i in range(5)})
        run.compose(qc, inplace=True)
        run.measure(out, 0)
        compiled = transpile(run, sim, optimization_level=1)
        counts = sim.run(compiled, shots=shots).result().get_counts()
        ones = sum(v for k, v in counts.items() if k[-1] == "1")
        want = f_classic(bits)
        correct += ones if want else shots - ones
        total += shots
    return correct / total


def build_oracle(n, marked):
    qc = QuantumCircuit(n, name="Uw")
    for i, bit in enumerate(reversed(marked)):
        if bit == "0":
            qc.x(i)
    qc.h(n - 1)
    if n == 1:
        qc.z(0)
    else:
        qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    for i, bit in enumerate(reversed(marked)):
        if bit == "0":
            qc.x(i)
    return qc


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


def grover(n, marked_list, k):
    qc = QuantumCircuit(n)
    qc.h(range(n))
    oracles = [build_oracle(n, m) for m in marked_list]
    diff = build_diffuser(n)
    for _ in range(k):
        for oracle in oracles:
            qc.compose(oracle, inplace=True)
        qc.compose(diff, inplace=True)
    return qc


def exact_prob(n, marked_list, k):
    sv = Statevector.from_instruction(grover(n, marked_list, k))
    data = np.abs(sv.data) ** 2
    return float(sum(data[int(m, 2)] for m in marked_list))


def shot_prob(n, marked_list, k, shots, seed=1):
    qc = grover(n, marked_list, k)
    qc.measure_all()
    sim = AerSimulator()
    counts = sim.run(transpile(qc, sim), shots=shots, seed_simulator=seed).result().get_counts()
    good = 0
    for key, value in counts.items():
        bit = key.replace(" ", "")
        if bit in marked_list:
            good += value
    return good / shots


def theory_p(n, k, solutions=1):
    theta = math.asin(math.sqrt(solutions / 2**n))
    return math.sin((2 * k + 1) * theta) ** 2


def first_peak(values):
    for i in range(1, len(values) - 1):
        if values[i] >= values[i - 1] and values[i] >= values[i + 1] and values[i] > values[0]:
            return i
    return int(np.argmax(values))


def save_plot(path, xs, series, title, ylabel):
    plt.figure(figsize=(7, 4))
    for label, ys in series:
        plt.plot(xs, ys, marker="o", label=label)
    plt.xlabel("k")
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(path, dpi=120)
    plt.close()


def task_adder():
    print("\n== Задание 1. Сумматоры ==")
    demo = QuantumCircuit(5)
    prepare(demo, {0: 1, 1: 0, 2: 1})
    demo.compose(full_adder(0, 1, 2, 3, 4), inplace=True)
    print("A=1 B=0 X=1, вектор без измерения, S и C:", bits_of(Statevector.from_instruction(demo), 5, [3, 4]))
    print("Таблица: S=0, C=1. Перенос majority(1,0,1)=1, сумма 1 xor 0 xor 1 = 0.")

    print("A B X  Sож Cож S  C")
    for x in range(8):
        a, b, cin = (x >> 2) & 1, (x >> 1) & 1, x & 1
        qc = QuantumCircuit(5)
        prepare(qc, {0: a, 1: b, 2: cin})
        qc.compose(full_adder(0, 1, 2, 3, 4), inplace=True)
        got = bits_of(Statevector.from_instruction(qc), 5, [3, 4])
        s, c = (a ^ b ^ cin), ((a & b) | (a & cin) | (b & cin))
        assert got[3] == s and got[4] == c
        print(f"{a} {b} {cin}  {s}   {c}   {got[3]}  {got[4]}")

    half = full_adder_from_halves(0, 1, 2, 3, 4, 5, 6)
    for x in range(8):
        a, b, cin = (x >> 2) & 1, (x >> 1) & 1, x & 1
        qc = QuantumCircuit(half.num_qubits)
        prepare(qc, {0: a, 1: b, 2: cin})
        qc.compose(half, inplace=True)
        got = bits_of(Statevector.from_instruction(qc), qc.num_qubits, [3, 6])
        s, c = (a ^ b ^ cin), ((a & b) | (a & cin) | (b & cin))
        assert got[3] == s and got[6] == c
    direct = full_adder(0, 1, 2, 3, 4)
    print(
        "Прямой сумматор: кубиты",
        direct.num_qubits,
        "CX",
        cx_ccx(direct)[0],
        "CCX",
        cx_ccx(direct)[1],
        "глубина",
        direct.depth(),
    )
    print(
        "Два полусумматора: кубиты",
        half.num_qubits,
        "CX",
        cx_ccx(half)[0],
        "CCX",
        cx_ccx(half)[1],
        "глубина",
        half.depth(),
    )
    print("Экономнее прямой: меньше кубитов, CCX и глубина. Полусумматоры держат два переноса и вентиль ИЛИ.")

    for width in (2, 3, 4):
        circuit, _, _, _, _ = ripple_adder(width)
        limit = 1 << width
        for aval in range(limit):
            for bval in range(limit):
                assert run_ripple(width, aval, bval) == aval + bval
        print(
            f"{width} разряда: кубиты {circuit.num_qubits}, CX {cx_ccx(circuit)[0]}, "
            f"CCX {cx_ccx(circuit)[1]}, глубина {circuit.depth()}"
        )
    print("Перенос C нельзя получить одним CCX: нужны три слагаемых AB, AX и BX.")
    print("CX копирует базисный бит. Произвольную суперпозицию скопировать нельзя: теорема о запрете клонирования.")
    print("Глубину 4-разрядного сумматора снижает дерево переносов, ценой дополнительных кубитов и вентилей.")


def task_function():
    print("\n== Задание 2. F = (A∧B) ∨ (C∧D) ∨ (E∧(A⊕B)), вариант 11 ==")
    for optimized in (False, True):
        qc, out = f_circuit(optimized)
        name = "оптимизированная" if optimized else "базовая"
        ok = True
        for x in range(32):
            bits = [(x >> i) & 1 for i in range(5)]
            assert ancilla_clean(qc, bits, out)
            got = sample_output(qc, bits, out, 100)
            ok = ok and got == f_classic(bits)
        assert ok
        print(
            name,
            "кубиты",
            qc.num_qubits,
            "CX",
            cx_ccx(qc)[0],
            "CCX",
            cx_ccx(qc)[1],
            "глубина",
            qc.depth(),
            "все 32 входа совпали",
        )
    print("Меньше кубитов получается повторным использованием ancilla, и это добавляет вентили обратного хода.")
    print("Минимум кубитов и минимум глубины поэтому не совпадают.")
    return [noisy_accuracy(False, p) for p in (0, 0.001, 0.005, 0.01, 0.02)], [
        noisy_accuracy(True, p) for p in (0, 0.001, 0.005, 0.01, 0.02)
    ]


def task_noise(basic, optimized):
    print("\n== Задание 3. Шум ==")
    xs = [0, 0.001, 0.005, 0.01, 0.02]
    for p, b, o in zip(xs, basic, optimized):
        print(f"p2={p}: базовая {b:.3f}, оптимизированная {o:.3f}")
    save_plot(
        OUT / "noise.png",
        xs,
        [("базовая", basic), ("оптимизированная", optimized)],
        "Доля верных ответов F",
        "доля",
    )
    print("Доля падает с числом CX: после transpile каждый CCX становится пачкой CX, и шум копится.")
    print("Устойчивее схема с меньшим числом двухкубитных вентилей после разложения.")


def check_diffuser(n):
    got = np.array(Operator(build_diffuser(n)).data)
    size = 2**n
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


def task_grover():
    print("\n== Задание 4. Оракул и диффузор ==")
    for n in (2, 3, 4, 5):
        for x in range(2**n):
            marked = f"{x:0{n}b}"
            op = np.array(Operator(build_oracle(n, marked)).data)
            for basis in range(2**n):
                phase = op[basis, basis]
                expect = -1 if basis == x else 1
                assert abs(phase - expect) < 1e-8
                assert np.allclose(op[:, basis], phase * np.eye(2**n)[:, basis])
    for n in (2, 3, 4):
        phase = check_diffuser(n)
        print(f"диффузор n={n}, общий множитель {phase.real:.3f}{phase.imag:+.3f}j")
    print("Знак появляется из разложения многоуправляемого Z. Глобальная фаза не меняет вероятности.")
    marked = "101"
    for k in (1, 2):
        got = exact_prob(3, [marked], k)
        want = theory_p(3, k)
        assert abs(got - want) < 1e-8
        print(f"n=3 k={k}: P={got:.6f}, формула {want:.6f}")

    print("\n== Задание 5. |1010011> ==")
    marked7 = "1010011"
    ks = list(range(16))
    exact = [exact_prob(7, [marked7], k) for k in ks]
    exper = [shot_prob(7, [marked7], k, 1024) for k in ks]
    formula = [theory_p(7, k) for k in ks]
    save_plot(
        OUT / "grover7.png",
        ks,
        [("точная", exact), ("1024 shots", exper), ("sin^2", formula)],
        "Гровер |1010011>",
        "P",
    )
    floor_k = math.floor(math.pi / 4 * math.sqrt(128))
    round_k = round(math.pi / 4 * math.sqrt(128))
    best = max(range(16), key=lambda k: theory_p(7, k))
    print(f"floor(pi/4*sqrt N)={floor_k}, round={round_k}, максимум формулы k={best}")
    print(f"первый точный максимум k={first_peak(exact)}, экспериментальный k={int(np.argmax(exper))}")
    print("1024 shots может сдвинуть максимум на соседний k, если точные P отличаются на доли процента.")

    shots_list = [16, 64, 256, 1024]
    match = []
    target = int(np.argmax(exact))
    for shots in shots_list:
        hits = 0
        for seed in range(20):
            curve = [shot_prob(7, [marked7], k, shots, seed=seed) for k in ks]
            hits += int(np.argmax(curve)) == target
        match.append(hits / 20)
        print(f"shots={shots}: доля совпадения оптимума {match[-1]:.2f}")
    save_plot(OUT / "shots.png", shots_list, [("доля", match)], "Совпадение экспериментального оптимума", "доля")
    enough = [s for s, m in zip(shots_list, match) if m >= 0.9]
    print("Минимум shots с долей не ниже 0.9:", enough[0] if enough else "больше 1024")

    print("\n== Задание 6. Несколько решений, N=64 ==")
    rng = np.random.default_rng(11)
    ks = list(range(16))
    for count in (1, 2, 3, 4, 8, 32, 48):
        chosen = [f"{v:06b}" for v in rng.choice(64, size=count, replace=False)]
        curve = [exact_prob(6, chosen, k) for k in ks]
        peak = first_peak(curve)
        theory = math.floor(math.pi / 4 * math.sqrt(64 / count))
        print(f"M={count}: k_теор={theory}, первый максимум={peak}, P={curve[peak]:.4f}, глобальный={int(np.argmax(curve))}")
        if count in (1, 2, 4, 8):
            save_plot(OUT / f"multi_{count}.png", ks, [(f"M={count}", curve)], f"Гровер M={count}", "P")
    print("После оптимума амплитуда отмеченных состояний поворачивается дальше и вероятность снова растёт.")
    print("Берут первый максимум, а не любой большой k. При M=N/2 и M=3N/4 одного прохода уже мало: Гровер полезен при M << N.")

    print("\n== Задание 7. Вариант 11, |001101>, N=64 ==")
    exact = [exact_prob(6, [MARKED_11], k) for k in ks]
    exper = [shot_prob(6, [MARKED_11], k, 1024, seed=11) for k in ks]
    save_plot(
        OUT / "variant11.png",
        ks,
        [("точная", exact), ("1024 shots", exper), ("sin^2", [theory_p(6, k) for k in ks])],
        "Вариант 11 |001101>",
        "P",
    )
    k_theory = math.floor(math.pi / 4 * math.sqrt(N_11))
    k_exact = first_peak(exact)
    k_exp = int(np.argmax(exper))
    print(
        f"вариант 11, N={N_11}, |{MARKED_11}>, k_теор={k_theory}, "
        f"k_точн={k_exact}, k_эксп={k_exp}, max P={max(exact):.4f}"
    )
    print("При M=1 оптимальное k не зависит от отмеченного состояния: θ одно и то же. k_эксп скачет из-за выборки.")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print("ЛР5, вариант 11")
    task_adder()
    basic, optimized = task_function()
    task_noise(basic, optimized)
    task_grover()
    print("\nГотово. Графики:", OUT)


if __name__ == "__main__":
    main()

import math
from fractions import Fraction
import numpy as np
import matplotlib.pyplot as plt
import sympy

from qiskit import QuantumCircuit, transpile
from qiskit_aer import AerSimulator
from qiskit.primitives import BackendSamplerV2
from qiskit.quantum_info import Statevector, partial_trace
from qiskit.circuit.library import UnitaryGate

DEUTSCH_CASE = 1
DJ_N = 4
SHOR_N = 15
SHOR_A = 2

backend_sim = AerSimulator()
sampler = BackendSamplerV2(backend=backend_sim)

def run_counts(qc, shots=1024, seed=None):
    t_qc = transpile(qc, backend_sim)
    if seed is None:
        job = sampler.run([t_qc], shots=shots)
    else:
        seeded = BackendSamplerV2(backend=AerSimulator(seed_simulator=seed))
        job = seeded.run([t_qc], shots=shots)
    pub_result = job.result()[0]
    creg_data = next(iter(pub_result.data.values()))
    return creg_data.get_counts()

def twobit_function(case):
    if case not in (1, 2, 3, 4):
        raise ValueError("case must be 1, 2, 3 or 4")
    f = QuantumCircuit(2)
    if case in (2, 3):
        f.cx(0, 1)
    if case in (3, 4):
        f.x(1)
    return f

def classical_type_1bit(case):
    return {1: "постоянная", 2: "сбалансированная",
            3: "сбалансированная", 4: "постоянная"}[case]

def deutsch_decide(oracle):
    gate = oracle.to_gate()
    gate.name = "U_f"
    qc = QuantumCircuit(2, 1)
    qc.x(1)
    qc.h([0, 1])
    qc.append(gate, [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    assert qc.count_ops().get("U_f", 0) == 1
    counts = run_counts(qc, shots=128)
    return "сбалансированная" if max(counts, key=counts.get) == "1" else "постоянная"

def run_task_1():
    print("=" * 72)
    print(f"ЗАДАНИЕ 1. АЛГОРИТМ ДОЙЧА (case = {DEUTSCH_CASE})")
    print("=" * 72)

    qc = QuantumCircuit(2, 1)
    qc.x(1)
    qc.h([0, 1])
    qc.barrier()
    qc.compose(twobit_function(DEUTSCH_CASE), inplace=True)
    qc.barrier()
    qc.h(0)
    qc.measure(0, 0)
    counts = run_counts(qc, shots=1024)
    bit = max(counts, key=counts.get)
    ans = "сбалансированная" if bit == "1" else "постоянная"
    print(f"[1.1] counts={counts} -> '{ans}'")
    assert ans == classical_type_1bit(DEUTSCH_CASE)

    print("\n[1.2] Состояние кубита 0 после оракула:")
    sv_plus = Statevector.from_label("+")
    sv_minus = Statevector.from_label("-")
    for case in (1, 2, 3, 4):
        q = QuantumCircuit(2)
        q.x(1)
        q.h([0, 1])
        q.compose(twobit_function(case), inplace=True)
        psi = partial_trace(Statevector.from_instruction(q), [1]).to_statevector()
        is_plus = np.allclose(np.abs(np.vdot(psi, sv_plus)), 1.0)
        is_minus = np.allclose(np.abs(np.vdot(psi, sv_minus)), 1.0)
        actual = "|+>" if is_plus else ("|->" if is_minus else "иное")
        expected = "|+>" if case in (1, 4) else "|->"
        print(f"  f_{case} ({classical_type_1bit(case)}): {actual}")
        assert actual == expected

    print("\n[1.3] Без X на кубите 1:")
    for case in (1, 2, 3, 4):
        q = QuantumCircuit(2, 1)
        q.h([0, 1])
        q.compose(twobit_function(case), inplace=True)
        q.h(0)
        q.measure(0, 0)
        c = run_counts(q, shots=1024)
        res = "сбалансированная" if max(c, key=c.get) == "1" else "постоянная"
        print(f"  f_{case}: {c} -> '{res}' (истина: '{classical_type_1bit(case)}')")

    print("\n[1.4] Без первого H на кубите 0:")
    for case in (1, 2, 3, 4):
        q = QuantumCircuit(2, 1)
        q.x(1)
        q.h(1)
        q.compose(twobit_function(case), inplace=True)
        q.h(0)
        q.measure(0, 0)
        c = run_counts(q, shots=1024)
        print(f"  f_{case}: {c} (истина: '{classical_type_1bit(case)}')")

    rng = np.random.default_rng(7)
    for case in (1, 2, 3, 4):
        assert deutsch_decide(twobit_function(case)) == classical_type_1bit(case)
    for _ in range(100):
        case = int(rng.integers(1, 5))
        oracle = twobit_function(case)
        f0 = int(np.argmax(np.abs(Statevector.from_label("00").evolve(oracle).data)) >> 1)
        f1 = int(np.argmax(np.abs(Statevector.from_label("01").evolve(oracle).data)) >> 1)
        expected = "постоянная" if f0 == f1 else "сбалансированная"
        assert deutsch_decide(oracle) == expected
    print("\n[1.5] Все тесты deutsch_decide пройдены.")

def dj_function(n, rng=None):
    if rng is None:
        rng = np.random.default_rng()
    qc = QuantumCircuit(n + 1)
    is_balanced = bool(rng.integers(0, 2))
    if not is_balanced:
        if rng.integers(0, 2):
            qc.x(n)
    else:
        mask = int(rng.integers(1, 2 ** n))
        for i in range(n):
            if (mask >> i) & 1:
                qc.cx(i, n)
        if rng.integers(0, 2):
            qc.x(n)
    return qc

def true_type_by_truth_table(oracle, n):
    outputs = []
    for x in range(2 ** n):
        q = QuantumCircuit(n + 1, 1)
        for i in range(n):
            if (x >> i) & 1:
                q.x(i)
        q.compose(oracle, inplace=True)
        q.measure(n, 0)
        c = run_counts(q, shots=1)
        outputs.append(max(c, key=c.get))
    bits = "".join(outputs)
    ones = outputs.count("1")
    if ones in (0, 2 ** n):
        t = "постоянная"
    elif ones == 2 ** (n - 1):
        t = "сбалансированная"
    else:
        t = "иная"
    return bits, t

def run_dj(oracle, n, shots=1024):
    qc = QuantumCircuit(n + 1, n)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(oracle, inplace=True)
    qc.h(range(n))
    qc.measure(range(n), range(n))
    counts = run_counts(qc, shots=shots)
    top = max(counts, key=counts.get)
    return "постоянная" if top == "0" * n else "сбалансированная"

def dj_from_truth_table(f_vals):
    size = len(f_vals)
    n = int(round(math.log2(size)))
    assert 2 ** n == size
    qc = QuantumCircuit(n + 1)
    for x, val in enumerate(f_vals):
        if val == 1:
            zeros = [i for i in range(n) if not ((x >> i) & 1)]
            if zeros:
                qc.x(zeros)
            qc.mcx(list(range(n)), n)
            if zeros:
                qc.x(zeros)
    return qc

def run_task_2():
    print("\n" + "=" * 72)
    print(f"ЗАДАНИЕ 2. АЛГОРИТМ ДОЙЧА–ЙОЖИ (n = {DJ_N})")
    print("=" * 72)

    rng = np.random.default_rng(7)
    print(f"[2.1] 6 случайных оракулов для n = {DJ_N}:")
    for idx in range(1, 7):
        oracle = dj_function(DJ_N, rng)
        bits, truth = true_type_by_truth_table(oracle, DJ_N)
        ans = run_dj(oracle, DJ_N, shots=1024)
        assert ans == truth
        print(f"  {idx}: {bits} -> '{ans}' (истина: '{truth}')")

    rng_tt = np.random.default_rng(707)
    for n_val in (2, 3, 4):
        n_in = 2 ** n_val
        for _ in range(50):
            c = int(rng_tt.integers(0, 2))
            assert run_dj(dj_from_truth_table([c] * n_in), n_val, shots=64) == "постоянная"
        for _ in range(50):
            f_vals = [0] * (n_in // 2) + [1] * (n_in // 2)
            rng_tt.shuffle(f_vals)
            assert run_dj(dj_from_truth_table(f_vals), n_val, shots=64) == "сбалансированная"
    print("\n[2.2] 300 тестов dj_from_truth_table пройдены.")

    print("\n[2.3] Нарушение обещания (n = 3):")
    for k in (1, 2, 3):
        oracle = dj_from_truth_table([1] * k + [0] * (8 - k))
        qc = QuantumCircuit(4, 3)
        qc.x(3)
        qc.h(range(4))
        qc.compose(oracle, inplace=True)
        qc.h(range(3))
        qc.measure(range(3), range(3))
        c = run_counts(qc, shots=20000)
        p_sim = c.get("000", 0) / 20000
        p_th = ((8 - 2 * k) / 8) ** 2
        print(f"  k={k}: теория={p_th:.4f}, симуляция={p_sim:.4f}")

    print("\n[2.4] Масштабирование n = 2..7:")
    rng_s = np.random.default_rng(77)
    ns = list(range(2, 8))
    det_q, prob_q, quant_q = [], [], []
    for n_val in ns:
        oracle = dj_function(n_val, rng_s)
        _, truth = true_type_by_truth_table(oracle, n_val)
        qc = QuantumCircuit(n_val + 1, n_val)
        qc.x(n_val)
        qc.h(range(n_val + 1))
        qc.compose(oracle, inplace=True)
        qc.h(range(n_val))
        qc.measure(range(n_val), range(n_val))
        c = run_counts(qc, shots=256)
        ans = "постоянная" if max(c, key=c.get) == "0" * n_val else "сбалансированная"
        assert ans == truth
        d = 2 ** (n_val - 1) + 1
        det_q.append(d)
        quant_q.append(1)
        for q in range(1, d + 1):
            p_err = 0.0 if q > 2 ** (n_val - 1) else 2 * math.comb(2 ** (n_val - 1), q) / math.comb(2 ** n_val, q)
            if p_err <= 0.01:
                prob_q.append(q)
                break
        print(f"  n={n_val}: дет.={d}, вероятн.={prob_q[-1]}")

    plt.figure(figsize=(8, 5))
    plt.plot(ns, det_q, marker="o", label="Классический детерминированный")
    plt.plot(ns, prob_q, marker="s", label="Классический вероятностный (P_err<=0.01)")
    plt.plot(ns, quant_q, marker="^", label="Квантовый DJ (1 запрос)")
    plt.xlabel("n")
    plt.ylabel("Запросов к оракулу")
    plt.title("Сложность задачи Дойча–Йожи")
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend()
    plt.tight_layout()
    plt.savefig("dj_complexity_variant_6.png", dpi=150)
    plt.close()

def inverse_qft(n_qubits):
    qc = QuantumCircuit(n_qubits, name="IQFT")
    for i in range(n_qubits // 2):
        qc.swap(i, n_qubits - 1 - i)
    for j in range(n_qubits):
        for k in range(j):
            qc.cp(-np.pi / (2 ** (j - k)), k, j)
        qc.h(j)
    return qc

def mod_mult_gate(b, N, n_bits):
    dim = 2 ** n_bits
    U = np.zeros((dim, dim), dtype=complex)
    for x in range(N):
        U[(b * x) % N, x] = 1.0
    for x in range(N, dim):
        U[x, x] = 1.0
    for x in range(N):
        vec = np.zeros(dim, dtype=complex)
        vec[x] = 1.0
        expected = np.zeros(dim, dtype=complex)
        expected[(b * x) % N] = 1.0
        assert np.allclose(U @ vec, expected)
    return UnitaryGate(U, label=f"M_{b}")

def build_shor_order_circuit(N, a, m, n_bits):
    qc = QuantumCircuit(m + n_bits, m)
    qc.x(m)
    qc.h(range(m))
    for k in range(m):
        b = pow(a, 2 ** k, N)
        if b != 1:
            qc.append(mod_mult_gate(b, N, n_bits).control(1),
                      [k] + list(range(m, m + n_bits)))
    qc.compose(inverse_qft(m), qubits=range(m), inplace=True)
    qc.measure(range(m), range(m))
    return qc

def quantum_order_finding(N, a, shots=512):
    n_bits = math.ceil(math.log2(N))
    m = 2 * n_bits
    qc = build_shor_order_circuit(N, a, m, n_bits)
    counts = run_counts(qc, shots=shots)
    for bitstr, _ in sorted(counts.items(), key=lambda it: it[1], reverse=True):
        y = int(bitstr, 2)
        r_cand = Fraction(y, 2 ** m).limit_denominator(N).denominator
        if r_cand > 1 and pow(a, r_cand, N) == 1:
            return r_cand
    return None

def shor_factor(N, bases):
    attempts = 0
    for a in bases:
        attempts += 1
        g = math.gcd(a, N)
        if 1 < g < N:
            return tuple(sorted((g, N // g))), a, attempts
        r = quantum_order_finding(N, a)
        if r is None or r % 2 != 0:
            continue
        x = pow(a, r // 2, N)
        if x == N - 1:
            continue
        for cand in (math.gcd(x - 1, N), math.gcd(x + 1, N)):
            if 1 < cand < N:
                return tuple(sorted((cand, N // cand))), a, attempts
    raise ValueError(f"Cannot factor N={N}")

def run_tasks_3_4_6():
    print("\n" + "=" * 72)
    print(f"ЗАДАНИЯ 3–4, 6. АЛГОРИТМ ШОРА (N = {SHOR_N}, a = {SHOR_A})")
    print("=" * 72)

    N, a = SHOR_N, SHOR_A
    assert math.gcd(a, N) == 1
    r_true = next(k for k in range(1, N) if pow(a, k, N) == 1)
    phi_r = sum(1 for k in range(1, r_true + 1) if math.gcd(k, r_true) == 1)
    print(f"[3.1] N={N}, a={a}, r={r_true}, phi(r)/r={phi_r / r_true:.4f}")

    n_bits = math.ceil(math.log2(N))
    m = 2 * n_bits
    qc = build_shor_order_circuit(N, a, m, n_bits)
    counts = run_counts(qc, shots=2000)

    valid = 0
    found_orders = {}
    for bs, cnt in counts.items():
        rc = Fraction(int(bs, 2), 2 ** m).limit_denominator(N).denominator
        if rc > 1 and pow(a, rc, N) == 1:
            valid += cnt
            found_orders[rc] = found_orders.get(rc, 0) + cnt
    print(f"[3.3] Доля успехов: {valid / 2000:.4f} (теория: {phi_r / r_true:.4f})")

    r_found = max(found_orders, key=found_orders.get)
    x = pow(a, r_found // 2, N)
    d1, d2 = math.gcd(x - 1, N), math.gcd(x + 1, N)
    print(f"[3.4] r={r_found}, x={x}, d1={d1}, d2={d2}")
    assert d1 * d2 == N and 1 < d1 < N and 1 < d2 < N

    print("\n[3.5] Влияние m:")
    for m_val in range(n_bits + 1, 2 * n_bits + 1):
        qm = build_shor_order_circuit(N, a, m_val, n_bits)
        cm = run_counts(qm, shots=2000)
        ok = sum(
            cnt for bs, cnt in cm.items()
            if (rc := Fraction(int(bs, 2), 2 ** m_val).limit_denominator(N).denominator) > 1
            and pow(a, rc, N) == 1
        )
        print(f"  m={m_val:2d}: {ok / 2000:.4f}")

    shares = []
    for seed in (107, 207, 307, 407, 507):
        res = run_counts(qc, shots=1024, seed=seed)
        ok = sum(
            cnt for bs, cnt in res.items()
            if (rc := Fraction(int(bs, 2), 2 ** m).limit_denominator(N).denominator) > 1
            and pow(a, rc, N) == 1
        )
        shares.append(ok / 1024)
    p_hat = float(np.mean(shares))
    s_hat = float(np.std(shares, ddof=1))
    T_min = math.ceil(math.log(0.01) / math.log(1 - phi_r / r_true))
    print(f"\n[4.1] p_hat = {p_hat:.4f} ± {s_hat:.4f}")
    print(f"[4.2] T = {T_min}")

    factors, used_a, tries = shor_factor(N, [N - 1, a, 3])
    p, q = factors
    assert p * q == N and 1 < p < N and 1 < q < N
    assert {p, q} == set(sympy.factorint(N).keys())
    print(f"\n[6] {N} = {p} * {q} (a={used_a}, попыток={tries})")

def print_answers():
    print("\n" + "=" * 72)
    print("ОТВЕТЫ НА КОНТРОЛЬНЫЕ ВОПРОСЫ")
    print("=" * 72)
    print("1. N=1009 (простое): алгоритм Шора не вернёт делитель, т.к. у простого")
    print("   числа нет делителей кроме 1 и N, а x^2 ≡ 1 (mod 1009) имеет только x=±1.")
    print("2. Нечётный r: разложение a^r - 1 = (a^{r/2}-1)(a^{r/2}+1) требует")
    print("   целого r/2, поэтому при нечётном r основание меняется.")
    print("3. Для 2048-битного N: 3*2048 = 6144 кубита (без анцилл).")

if __name__ == "__main__":
    run_task_1()
    run_task_2()
    run_tasks_3_4_6()
    print_answers()
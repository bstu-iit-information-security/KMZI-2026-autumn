# %% [markdown]
# # Лабораторная работа №6. Алгоритмы Дойча, Дойча–Йожи, Шора
#
# Вариант 11: Дойч — функция №1, Дойч–Йожи — $n=2$, Шор (таблица А) — $N=51$, $a=5$.

# %%
import math
import numpy as np
import matplotlib.pyplot as plt
from fractions import Fraction
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector, partial_trace
from qiskit.circuit.library import UnitaryGate
from qiskit_aer import AerSimulator

sim = AerSimulator()


def run_counts(qc, shots=1024, seed=None):
    return sim.run(qc, shots=shots, seed_simulator=seed).result().get_counts()


def top(counts):
    return max(counts, key=counts.get)


# %% [markdown]
# ## Задание 1. Алгоритм Дойча

# %%
def twobit_function(case):
    f = QuantumCircuit(2)
    if case in (2, 3):
        f.cx(0, 1)
    if case in (3, 4):
        f.x(1)
    return f


def classical_type(case):
    return {1: "постоянная", 2: "сбалансированная", 3: "сбалансированная", 4: "постоянная"}[case]


qc = QuantumCircuit(2, 1)
qc.x(1)
qc.h([0, 1])
qc.compose(twobit_function(1), inplace=True)
qc.h(0)
qc.measure(0, 0)
counts = run_counts(qc, 1024)
ans = "сбалансированная" if top(counts) == "1" else "постоянная"
print(f"1.1 f1: counts={counts} -> {ans}")
assert ans == classical_type(1)

# %%
print("1.2 редуцированное состояние кубита 0 после оракула:")
plus, minus = Statevector.from_label("+"), Statevector.from_label("-")
for case in (1, 2, 3, 4):
    q = QuantumCircuit(2)
    q.x(1); q.h([0, 1])
    q.compose(twobit_function(case), inplace=True)
    psi = partial_trace(Statevector.from_instruction(q), [1]).to_statevector()
    kind = "|+>" if np.isclose(abs(np.vdot(psi, plus)), 1) else "|->"
    print(f"  f{case}: {kind}")
    assert kind == ("|+>" if case in (1, 4) else "|->")

# %%
print("1.3 без вентиля X на целевом кубите:")
for case in (1, 2, 3, 4):
    q = QuantumCircuit(2, 1)
    q.h([0, 1])
    q.compose(twobit_function(case), inplace=True)
    q.h(0); q.measure(0, 0)
    c = run_counts(q, 1024)
    r = "сбалансированная" if top(c) == "1" else "постоянная"
    print(f"  f{case}: {r} (верно: {classical_type(case)})")

# %%
print("1.4 без первого H на управляющем кубите:")
for case in (1, 2, 3, 4):
    q = QuantumCircuit(2, 1)
    q.x(1); q.h(1)
    q.compose(twobit_function(case), inplace=True)
    q.h(0); q.measure(0, 0)
    c = run_counts(q, 1024)
    r = "сбалансированная" if top(c) == "1" else "постоянная"
    print(f"  f{case}: {r} (верно: {classical_type(case)})")

# %%
def deutsch_decide(oracle):
    gate = oracle.to_gate()
    gate.name = "U_f"
    q = QuantumCircuit(2, 1)
    q.x(1)
    q.h([0, 1])
    q.append(gate, [0, 1])
    q.h(0)
    q.measure(0, 0)
    assert q.count_ops().get("U_f", 0) == 1
    q = transpile(q, sim)
    return "сбалансированная" if top(run_counts(q, 256)) == "1" else "постоянная"


for case in (1, 2, 3, 4):
    assert deutsch_decide(twobit_function(case)) == classical_type(case)

rng = np.random.default_rng(11)
for _ in range(100):
    case = int(rng.integers(1, 5))
    oracle = twobit_function(case)
    f0 = int(top(Statevector.from_label("00").evolve(oracle).probabilities_dict())[0])
    f1 = int(top(Statevector.from_label("01").evolve(oracle).probabilities_dict())[0])
    truth = "постоянная" if f0 == f1 else "сбалансированная"
    assert deutsch_decide(oracle) == truth
print("1.5 deutsch_decide верен на 4 базовых и 100 случайных функциях")

# %% [markdown]
# ## Задание 2. Алгоритм Дойча–Йожи, $n=2$

# %%
def dj_function(n, rng):
    qc = QuantumCircuit(n + 1)
    if rng.integers(0, 2) == 0:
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


def run_dj(oracle, n, shots=1024):
    q = QuantumCircuit(n + 1, n)
    q.x(n)
    q.h(range(n + 1))
    q.compose(oracle, inplace=True)
    q.h(range(n))
    q.measure(range(n), range(n))
    return "постоянная" if top(run_counts(q, shots)) == "0" * n else "сбалансированная"


def true_type(oracle, n):
    out = []
    for x in range(2 ** n):
        q = QuantumCircuit(n + 1, 1)
        for i in range(n):
            if (x >> i) & 1:
                q.x(i)
        q.compose(oracle, inplace=True)
        q.measure(n, 0)
        out.append(top(run_counts(q, 1)))
    ones = out.count("1")
    kind = "постоянная" if ones in (0, 2 ** n) else ("сбалансированная" if ones == 2 ** (n - 1) else "иная")
    return "".join(out), kind


rng = np.random.default_rng(11)
print("2.1 пять случайных оракулов, n=2:")
for i in range(1, 6):
    oracle = dj_function(2, rng)
    bits, truth = true_type(oracle, 2)
    ans = run_dj(oracle, 2)
    assert ans == truth
    print(f"  {i}: f={bits}, алгоритм={ans}, истина={truth}, совпало")

# %%
def dj_from_truth_table(vals):
    n = int(round(math.log2(len(vals))))
    qc = QuantumCircuit(n + 1)
    for x, v in enumerate(vals):
        if v:
            zeros = [i for i in range(n) if not (x >> i) & 1]
            if zeros:
                qc.x(zeros)
            qc.mcx(list(range(n)), n)
            if zeros:
                qc.x(zeros)
    return qc


rng = np.random.default_rng(5)
for n in (2, 3, 4):
    size = 2 ** n
    for _ in range(50):
        c = int(rng.integers(0, 2))
        assert run_dj(dj_from_truth_table([c] * size), n, 64) == "постоянная"
    for _ in range(50):
        vals = [0] * (size // 2) + [1] * (size // 2)
        rng.shuffle(vals)
        assert run_dj(dj_from_truth_table(vals), n, 64) == "сбалансированная"
print("2.2 dj_from_truth_table: 300 тестов (n=2,3,4) пройдены")

# %%
print("2.3 функции вне обещания, n=3:")
for k in (1, 2, 3):
    vals = [1] * k + [0] * (8 - k)
    q = QuantumCircuit(4, 3)
    q.x(3)
    q.h(range(4))
    q.compose(dj_from_truth_table(vals), inplace=True)
    q.h(range(3))
    q.measure(range(3), range(3))
    p_sim = run_counts(q, 20000).get("000", 0) / 20000
    p_th = ((8 - 2 * k) / 8) ** 2
    print(f"  k={k}: P(000) теор={p_th:.4f}, симуляция={p_sim:.4f}")

# %%
print("2.4 масштабирование n=2..7:")
ns = list(range(2, 8))
det_q, prob_q, quant_q = [], [], []
rng = np.random.default_rng(77)
for n in ns:
    oracle = dj_function(n, rng)
    _, truth = true_type(oracle, n)
    q = QuantumCircuit(n + 1, n)
    q.x(n)
    q.h(range(n + 1))
    q.compose(oracle, inplace=True)
    q.h(range(n))
    q.measure(range(n), range(n))
    t = transpile(q, sim)
    ans = "постоянная" if top(run_counts(t, 256)) == "0" * n else "сбалансированная"
    assert ans == truth
    det = 2 ** (n - 1) + 1
    det_q.append(det)
    quant_q.append(1)
    for qq in range(1, det + 1):
        p_err = 2 * math.comb(2 ** (n - 1), qq) / math.comb(2 ** n, qq)
        if p_err <= 0.01:
            prob_q.append(qq)
            break
    print(f"  n={n}: кубитов={n+1}, глубина={t.depth()}, дет.={det}, вероятн.={prob_q[-1]}, квант.=1")

# %%
arr = np.array([0] * 4 + [1] * 4)
trials = 20000
err = sum(1 for _ in range(trials) if len(set(rng.choice(arr, 3, replace=False))) == 1)
print(f"Монте-Карло (n=3, q=3): {err/trials:.4f}, формула: {2*math.comb(4,3)/math.comb(8,3):.4f}")

plt.figure(figsize=(7, 4))
plt.plot(ns, det_q, "o-", label="детерминированный $2^{n-1}+1$")
plt.plot(ns, prob_q, "s-", label="вероятностный ($P_{err}\leq0.01$)")
plt.plot(ns, quant_q, "^-", label="квантовый Дойча–Йожи")
plt.xlabel("n"); plt.ylabel("запросов к оракулу"); plt.grid(True); plt.legend()
plt.tight_layout(); plt.show()

# %% [markdown]
# ## Задание 3. Алгоритм Шора: $N=51$, $a=5$

# %%
def inverse_qft(n):
    qc = QuantumCircuit(n, name="IQFT")
    for i in range(n // 2):
        qc.swap(i, n - 1 - i)
    for j in range(n):
        for k in range(j):
            qc.cp(-np.pi / 2 ** (j - k), k, j)
        qc.h(j)
    return qc


def mod_mult_gate(b, N, n_bits):
    dim = 2 ** n_bits
    U = np.zeros((dim, dim), dtype=complex)
    for x in range(N):
        U[(b * x) % N, x] = 1.0
    for x in range(N, dim):
        U[x, x] = 1.0
    return UnitaryGate(U, label=f"M_{b}")


def build_shor(N, a, m, n_bits):
    qc = QuantumCircuit(m + n_bits, m)
    qc.x(m)
    qc.h(range(m))
    for k in range(m):
        b = pow(a, 2 ** k, N)
        if b != 1:
            gate = mod_mult_gate(b, N, n_bits).control(1)
            qc.append(gate, [k] + list(range(m, m + n_bits)))
    qc.compose(inverse_qft(m), qubits=range(m), inplace=True)
    qc.measure(range(m), range(m))
    return qc


N, a = 51, 5
n_bits = math.ceil(math.log2(N))
m = 2 * n_bits
r_true = next(k for k in range(1, N) if pow(a, k, N) == 1)
phi_r = sum(1 for k in range(1, r_true + 1) if math.gcd(k, r_true) == 1)
print(f"3.1 N={N}=3*17, a={a}, gcd=1, порядок r={r_true}, phi(r)/r={phi_r/r_true:.4f}")

# %%
target = mod_mult_gate(pow(a, 1, N), N, n_bits).to_matrix()
print("проверка перестановки M_b:", np.allclose(np.abs(target[:, :N]).sum(axis=0), 1))

qc = build_shor(N, a, m, n_bits)
counts = run_counts(transpile(qc, sim), 2000)
valid = sum(c for bs, c in counts.items()
            if (rc := Fraction(int(bs, 2), 2 ** m).limit_denominator(N).denominator) > 1
            and pow(a, rc, N) == 1)
print(f"3.3 доля засчитанных измерений: {valid/2000:.4f} (phi(r)/r = {phi_r/r_true:.4f})")

# %%
x = pow(a, r_true // 2, N)
print(f"3.4 r={r_true}, x={x}, gcd(x-1,N)={math.gcd(x-1,N)}, gcd(x+1,N)={math.gcd(x+1,N)}")

# %%
print("3.5 влияние m:")
for m_val in range(n_bits + 1, 2 * n_bits + 1):
    c = run_counts(transpile(build_shor(N, a, m_val, n_bits), sim), 2000)
    ok = sum(cnt for bs, cnt in c.items()
             if (rc := Fraction(int(bs, 2), 2 ** m_val).limit_denominator(N).denominator) > 1
             and pow(a, rc, N) == 1)
    print(f"  m={m_val}: доля={ok/2000:.4f}")

# %% [markdown]
# ## Задание 4. Повторные запуски

# %%
tqc = transpile(qc, sim)
shares = []
for seed in (1, 2, 3, 4, 5):
    c = run_counts(tqc, 1024, seed)
    ok = sum(cnt for bs, cnt in c.items()
             if (rc := Fraction(int(bs, 2), 2 ** m).limit_denominator(N).denominator) > 1
             and pow(a, rc, N) == 1)
    shares.append(ok / 1024)
print(f"4.1 p_hat = {np.mean(shares):.4f} +- {np.std(shares, ddof=1):.4f}, phi(r)/r = {phi_r/r_true:.4f}")
T = math.ceil(math.log(0.01) / math.log(1 - phi_r / r_true))
print(f"4.2 T для P>=0.99: {T}")

# %% [markdown]
# ## Задание 6. Функция shor_factor

# %%
def shor_order(N, a, shots=1024):
    n = math.ceil(math.log2(N))
    mm = 2 * n
    c = run_counts(transpile(build_shor(N, a, mm, n), sim), shots)
    for bs, _ in sorted(c.items(), key=lambda it: it[1], reverse=True):
        rc = Fraction(int(bs, 2), 2 ** mm).limit_denominator(N).denominator
        if rc > 1 and pow(a, rc, N) == 1:
            return rc
    return None


def shor_factor(N, bases):
    tries = 0
    for a in bases:
        tries += 1
        g = math.gcd(a, N)
        if 1 < g < N:
            return (g, N // g), a, tries
        r = shor_order(N, a)
        if r is None or r % 2:
            continue
        y = pow(a, r // 2, N)
        for cand in (math.gcd(y - 1, N), math.gcd(y + 1, N)):
            if 1 < cand < N:
                return (cand, N // cand), a, tries
    raise ValueError("не удалось разложить")


factors, base, tries = shor_factor(51, [5, 2, 7])
p, q = sorted(factors)
assert p * q == N and 1 < p < N and 1 < q < N
print(f"6: 51 = {p} * {q}, основание a={base}, попыток={tries}")

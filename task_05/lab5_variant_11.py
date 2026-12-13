# %% [markdown]
# # Лабораторная работа №5. Квантовые сумматоры. Алгоритм Гровера
#
# Вариант 11: $F(A,B,C,D,E) = (A\land B)\lor(C\land D)\lor(E\land(A\oplus B))$, $N=2^6$, $|w\rangle=|001101\rangle$.

# %%
import math
import numpy as np
import matplotlib.pyplot as plt
from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector, Operator
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error

sim = AerSimulator()


def counts_of(qc, shots=1024, seed=None):
    return sim.run(qc, shots=shots, seed_simulator=seed).result().get_counts()


def top(counts):
    return max(counts, key=counts.get)


# %% [markdown]
# ## Задание 1. Полный сумматор

# %%
def full_adder(a, b, x):
    qc = QuantumCircuit(5, 2)
    if a: qc.x(0)
    if b: qc.x(1)
    if x: qc.x(2)
    qc.cx(0, 3); qc.cx(1, 3); qc.cx(2, 3)
    qc.ccx(0, 1, 4); qc.ccx(1, 2, 4); qc.ccx(0, 2, 4)
    return qc


qc = full_adder(1, 0, 1)
print("A=1, B=0, X=1, состояние без измерений:")
print({str(k): round(float(v), 3) for k, v in Statevector(qc).probabilities_dict().items()})
qcm = qc.copy()
qcm.measure(3, 0); qcm.measure(4, 1)
print("распределение (C,S):", counts_of(qcm))

# %%
truth = [(0, 0, 0, 0, 0), (0, 0, 1, 1, 0), (0, 1, 0, 1, 0), (0, 1, 1, 0, 1),
         (1, 0, 0, 1, 0), (1, 0, 1, 0, 1), (1, 1, 0, 0, 1), (1, 1, 1, 1, 1)]
print("A B X | S | C | проверка")
for a, b, x, es, ec in truth:
    q = full_adder(a, b, x)
    q.measure(3, 0); q.measure(4, 1)
    bits = top(counts_of(q))
    gc, gs = int(bits[0]), int(bits[1])
    assert (gs, gc) == (es, ec), (a, b, x, gs, gc)
    print(f"{a} {b} {x} | {gs} | {gc} | ok")

# %%
def half_adder(qc, a, b, s, c):
    qc.cx(a, s); qc.cx(b, s)
    qc.ccx(a, b, c)


def full_adder_ha(a, b, x):
    qc = QuantumCircuit(8, 2)
    if a: qc.x(0)
    if b: qc.x(1)
    if x: qc.x(2)
    half_adder(qc, 0, 1, 3, 4)
    half_adder(qc, 3, 2, 5, 6)
    qc.cx(4, 7); qc.cx(6, 7); qc.ccx(4, 6, 7)
    return qc


print("сумматор из двух полусумматоров")
for a, b, x, es, ec in truth:
    q = full_adder_ha(a, b, x)
    q.measure(5, 0); q.measure(7, 1)
    bits = top(counts_of(q))
    gc, gs = int(bits[0]), int(bits[1])
    assert (gs, gc) == (es, ec), (a, b, x, gs, gc)
    print(f"{a} {b} {x} | {gs} | {gc} | ok")

for name, q in (("X/CX/CCX", full_adder(0, 0, 0)), ("два полусумматора", full_adder_ha(0, 0, 0))):
    ops = q.count_ops()
    print(f"{name}: кубитов={q.num_qubits} CX={ops.get('cx', 0)} CCX={ops.get('ccx', 0)} глубина={q.depth()}")

# %%
def ripple_adder(n):
    qc = QuantumCircuit(4 * n + 1)
    for i in range(n):
        a, b, s, cin, cout = i, n + i, 2 * n + i, 3 * n + i, 3 * n + i + 1
        qc.cx(a, s); qc.cx(b, s); qc.cx(cin, s)
        qc.ccx(a, b, cout); qc.ccx(b, cin, cout); qc.ccx(a, cin, cout)
    return qc


def test_ripple(n):
    for a in range(2 ** n):
        for b in range(2 ** n):
            qc = QuantumCircuit(4 * n + 1, n + 1)
            for i in range(n):
                if (a >> i) & 1: qc.x(i)
                if (b >> i) & 1: qc.x(n + i)
            qc.compose(ripple_adder(n), inplace=True)
            qc.measure(4 * n, n)
            for i in range(n):
                qc.measure(2 * n + i, i)
            assert int(top(counts_of(qc, 100)), 2) == a + b, (n, a, b)


print("сумматор с цепью переноса")
for n in (2, 3, 4):
    test_ripple(n)
    q = ripple_adder(n)
    print(f"{n} бит: все {4**n} сумм верны, кубитов={q.num_qubits} "
          f"CX={q.count_ops().get('cx', 0)} CCX={q.count_ops().get('ccx', 0)} глубина={q.depth()}")

# %% [markdown]
# ## Задание 2. Вариант 11: $F = (A\land B)\lor(C\land D)\lor(E\land(A\oplus B))$

# %%
def F_classical(A, B, C, D, E):
    return ((A & B) | (C & D) | (E & (A ^ B))) & 1


def compute_basic():
    qc = QuantumCircuit(11)
    qc.ccx(0, 1, 5)
    qc.ccx(2, 3, 6)
    qc.cx(0, 7); qc.cx(1, 7)
    qc.ccx(4, 7, 8)
    qc.ccx(5, 6, 9); qc.cx(5, 9); qc.cx(6, 9)
    qc.ccx(9, 8, 10); qc.cx(9, 10); qc.cx(8, 10)
    return qc


def build_F(compute):
    inner = compute()
    qc = QuantumCircuit(inner.num_qubits + 1)
    qc.compose(inner, inplace=True)
    qc.cx(inner.num_qubits - 1, inner.num_qubits)
    qc.compose(inner.inverse(), inplace=True)
    return qc


def check_F(compute, name):
    circ = build_F(compute)
    good, clean = 0, True
    for bits in range(32):
        v = [(bits >> (4 - i)) & 1 for i in range(5)]
        qc = QuantumCircuit(circ.num_qubits, 1)
        for i, bit in enumerate(v):
            if bit: qc.x(i)
        qc.compose(circ, inplace=True)
        state = top(Statevector(qc).probabilities_dict())[::-1]
        got = int(state[-1])
        if int(state[5:-1] or "0", 2) != 0:
            clean = False
        if got == F_classical(*v):
            good += 1
    ops = circ.count_ops()
    print(f"{name}: {good}/32 верны, ancilla в |0>: {clean}, кубитов={circ.num_qubits} "
          f"CX={ops.get('cx', 0)} CCX={ops.get('ccx', 0)} глубина={circ.depth()}")
    return good == 32 and clean


assert check_F(compute_basic, "базовая")

# %%
def compute_opt():
    qc = QuantumCircuit(11)
    qc.ccx(0, 1, 5)
    qc.ccx(2, 3, 6)
    qc.cx(0, 8); qc.cx(1, 8)
    qc.ccx(4, 8, 7)
    qc.cx(5, 9); qc.cx(6, 9); qc.ccx(5, 6, 9)
    qc.cx(9, 10); qc.cx(7, 10); qc.ccx(9, 7, 10)
    return qc


assert check_F(compute_opt, "оптимизированная")

# %% [markdown]
# ### Задание 3. Моделирование шума

# %%
def F_noise(compute, p2, trials=3):
    circ = build_F(compute)
    tqc = transpile(circ, sim, basis_gates=["u", "cx"], optimization_level=1)
    noise = NoiseModel()
    noise.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ["u"])
    noise.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ["cx"])
    ok = 0
    for bits in range(32):
        v = [(bits >> (4 - i)) & 1 for i in range(5)]
        qc = QuantumCircuit(tqc.num_qubits, 1)
        for i, bit in enumerate(v):
            if bit: qc.x(i)
        qc.compose(tqc, inplace=True)
        qc.measure(circ.num_qubits - 1, 0)
        for _ in range(trials):
            if int(top(counts_of(qc, 128))) == F_classical(*v):
                ok += 1
    return ok / (32 * trials)


ps = [0, 0.001, 0.005, 0.01, 0.02]
res_basic, res_opt = [], []
print("p2      базовая  оптимизированная")
for p2 in ps:
    rb = F_noise(compute_basic, p2)
    ro = F_noise(compute_opt, p2)
    res_basic.append(rb); res_opt.append(ro)
    print(f"{p2:.3f}   {rb:.3f}     {ro:.3f}")

# %%
plt.figure(figsize=(7, 4))
plt.plot(ps, res_basic, "o-", label="базовая")
plt.plot(ps, res_opt, "s-", label="оптимизированная")
plt.xlabel("$p_2$"); plt.ylabel("доля правильных ответов")
plt.title("Двухкубитный деполяризующий шум на CX")
plt.grid(True); plt.legend(); plt.tight_layout(); plt.show()

for name, c in (("базовая", compute_basic), ("оптимизированная", compute_opt)):
    t = transpile(build_F(c), sim, basis_gates=["u", "cx"])
    print(f"{name}: после transpile CX={t.count_ops().get('cx', 0)}, глубина={t.depth()}")

# %% [markdown]
# ## Задание 4. Оракул и диффузор Гровера

# %%
def build_oracle(n, marked):
    qc = QuantumCircuit(n)
    for i in range(n):
        if marked[n - 1 - i] == "0":
            qc.x(i)
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    for i in range(n):
        if marked[n - 1 - i] == "0":
            qc.x(i)
    return qc


def build_diffuser(n):
    qc = QuantumCircuit(n)
    qc.h(range(n)); qc.x(range(n))
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    qc.x(range(n)); qc.h(range(n))
    return qc


for n in (2, 3, 4, 5):
    for bits in range(2 ** n):
        marked = format(bits, f"0{n}b")
        diag = np.real(np.diag(Operator(build_oracle(n, marked)).data))
        for x in range(2 ** n):
            assert abs(diag[x] - (-1 if x == bits else 1)) < 1e-9
    print(f"n={n}: оракул верен на всех {2**n} базисных состояниях")

# %%
N = np.ones(2 ** 3) / np.sqrt(2 ** 3)
D = Operator(build_diffuser(3)).data
target = 2 * np.outer(N, N) - np.eye(2 ** 3)
print("диффузор = 2|s><s| - I с точностью до знака:", np.allclose(D, target) or np.allclose(D, -target))

# %%
n, marked = 3, "101"
theta = math.asin(1 / np.sqrt(2 ** n))
for k in (1, 2):
    qc = QuantumCircuit(n); qc.h(range(n))
    for _ in range(k):
        qc.compose(build_oracle(n, marked), inplace=True)
        qc.compose(build_diffuser(n), inplace=True)
    p = Statevector(qc).probabilities_dict().get(marked, 0)
    print(f"k={k}: P={p:.4f}, sin^2((2k+1)theta)={math.sin((2*k+1)*theta)**2:.4f}")
    assert abs(p - math.sin((2 * k + 1) * theta) ** 2) < 1e-9

# %% [markdown]
# ## Задание 5. $N=2^7$, $|w\rangle=|1010011\rangle$

# %%
def grover_probs(n, marked, kmax=16, shots=1024):
    oracle, diffuser = build_oracle(n, marked), build_diffuser(n)
    exact, exp = [], []
    for k in range(kmax):
        qc = QuantumCircuit(n, n); qc.h(range(n))
        for _ in range(k):
            qc.compose(oracle, inplace=True)
            qc.compose(diffuser, inplace=True)
        exact.append(Statevector(qc).probabilities_dict().get(marked, 0))
        qc.measure(range(n), range(n))
        exp.append(counts_of(qc, shots).get(marked, 0) / shots)
    return exact, exp


n5, w5 = 7, "1010011"
theta = math.asin(1 / np.sqrt(2 ** n5))
exact, exp = grover_probs(n5, w5)
theory = [math.sin((2 * k + 1) * theta) ** 2 for k in range(16)]
print(f"N={2**n5}, pi/4*sqrt(N)={math.pi/4*math.sqrt(2**n5):.3f}, "
      f"round={round(math.pi/4*math.sqrt(2**n5))}, floor={math.floor(math.pi/4*math.sqrt(2**n5))}")
print(f"k точн={int(np.argmax(exact))}, k эксп={int(np.argmax(exp))}, P_max={max(exact):.4f}")
print("P точн по k:", np.round(exact, 3))

# %%
plt.figure(figsize=(9, 4))
plt.plot(range(16), exact, "o-", label="P точн")
plt.plot(range(16), exp, "x--", label="P эксп (1024 shots)")
plt.plot(range(16), theory, ":", label="sin^2((2k+1)theta)")
plt.xlabel("k"); plt.ylabel("P(|w>)"); plt.grid(True); plt.legend(); plt.tight_layout(); plt.show()

# %%
shots_levels = [16, 64, 256, 1024]
frac = []
for shots in shots_levels:
    hits = 0
    for seed in range(20):
        _, e = grover_probs(n5, w5, shots=shots)
        hits += int(np.argmax(e)) == int(np.argmax(exact))
    frac.append(hits / 20)
    print(f"shots={shots}: доля совпадений оптимума = {hits/20:.2f}")

# %%
plt.figure(figsize=(6, 4))
plt.plot(shots_levels, frac, "o-")
plt.xscale("log"); plt.ylim(0, 1.05); plt.grid(True)
plt.xlabel("shots"); plt.ylabel("доля верных оптимумов"); plt.tight_layout(); plt.show()

# %% [markdown]
# ## Задание 6. Несколько решений, $N=2^6$

# %%
def grover_multi(n, marks, kmax=16):
    oracle = QuantumCircuit(n)
    for m in marks:
        oracle.compose(build_oracle(n, m), inplace=True)
    diffuser = build_diffuser(n)
    probs = []
    for k in range(kmax):
        qc = QuantumCircuit(n); qc.h(range(n))
        for _ in range(k):
            qc.compose(oracle, inplace=True)
            qc.compose(diffuser, inplace=True)
        d = Statevector(qc).probabilities_dict()
        probs.append(sum(d.get(m, 0) for m in marks))
    return probs


rng = np.random.default_rng(11)
n6 = 6
print("M | k теор | k первого максимума | P")
for M in (1, 2, 3, 4, 8):
    idx = sorted(rng.choice(2 ** n6, M, replace=False))
    marks = [format(int(i), f"0{n6}b") for i in idx]
    P = grover_multi(n6, marks)
    first = next(k for k in range(1, 15) if P[k] > P[k - 1] and P[k] > P[k + 1])
    print(f"{M} | {math.floor(math.pi/4*math.sqrt(2**n6/M))} | {first} | {P[first]:.4f}")

# %%
for M in (32, 48):
    idx = sorted(rng.choice(2 ** n6, M, replace=False))
    marks = [format(int(i), f"0{n6}b") for i in idx]
    P = grover_multi(n6, marks)
    print(f"M={M}: max P={max(P):.4f} при k={int(np.argmax(P))}, P(0)={P[0]:.4f}")

# %% [markdown]
# ## Задание 7. Вариант 11: $N=2^6$, $|w\rangle=|001101\rangle$

# %%
n7, w7 = 6, "001101"
theta7 = math.asin(1 / np.sqrt(2 ** n7))
exact7, exp7 = grover_probs(n7, w7)
theory7 = [math.sin((2 * k + 1) * theta7) ** 2 for k in range(16)]
print(f"N={2**n7}, |w>=|{w7}>, k теор={math.floor(math.pi/4*math.sqrt(2**n7))}, "
      f"k точн={int(np.argmax(exact7))}, k эксп={int(np.argmax(exp7))}, max P={max(exact7):.4f}")
print("P точн по k:", np.round(exact7, 3))
print("P эксп по k:", np.round(exp7, 3))

# %%
plt.figure(figsize=(9, 4))
plt.plot(range(16), exact7, "o-", label="P точн")
plt.plot(range(16), exp7, "x--", label="P эксп")
plt.plot(range(16), theory7, ":", label="sin^2((2k+1)theta)")
plt.xlabel("k"); plt.ylabel("P(|w>)"); plt.title(f"Вариант 11, |w>=|{w7}>")
plt.grid(True); plt.legend(); plt.tight_layout(); plt.show()

# %%
print("шум на схеме варианта 11 при k = 4:")
base_circ = QuantumCircuit(n7)
base_circ.h(range(n7))
for _ in range(4):
    base_circ.compose(build_oracle(n7, w7), inplace=True)
    base_circ.compose(build_diffuser(n7), inplace=True)
tqc = transpile(base_circ, sim, basis_gates=["u", "cx"], optimization_level=1)
print("глубина после transpile:", tqc.depth(), " CX:", tqc.count_ops().get("cx", 0))
for p2 in (0, 0.005, 0.02):
    noise = NoiseModel()
    noise.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ["u"])
    noise.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ["cx"])
    qc = QuantumCircuit(n7, n7)
    qc.compose(tqc, inplace=True)
    qc.measure(range(n7), range(n7))
    p = sim.run(qc, shots=4096, noise_model=noise).result().get_counts().get(w7, 0) / 4096
    print(f"p2={p2}: P(верного ответа)={p:.3f}")

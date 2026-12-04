# ЛР6, вариант 10
# Дойч/Дойч-Йожа: как у вар.5 — оракулы 1 и 4, n=3
# Шор: N=45, a=7

import os
os.environ.setdefault("MPLBACKEND", "Agg")

import numpy as np
import matplotlib.pyplot as plt
from math import floor, gcd, log, ceil, log2, comb
from fractions import Fraction
from collections import Counter

from qiskit import QuantumCircuit, QuantumRegister, ClassicalRegister, transpile
from qiskit.circuit.library import UnitaryGate, QFT
from qiskit.quantum_info import Statevector, partial_trace, DensityMatrix
from qiskit_aer import AerSimulator

PLOT_DIR = os.path.join(os.path.dirname(__file__), "plots")
os.makedirs(PLOT_DIR, exist_ok=True)
sim = AerSimulator()
rng = np.random.default_rng(10)


def savefig(name):
    path = os.path.join(PLOT_DIR, name)
    plt.tight_layout()
    plt.savefig(path, dpi=120)
    plt.close()
    print("график:", path)


def euler_phi(n):
    return sum(1 for i in range(1, n + 1) if gcd(i, n) == 1)


# ===========================================================================
print("ЗАДАНИЕ 1. Алгоритм Дойча")
# ===========================================================================

def twobit_function(case: int):
    if case not in [1, 2, 3, 4]:
        raise ValueError("case 1..4")
    f = QuantumCircuit(2)
    if case in [2, 3]:
        f.cx(0, 1)
    if case in [3, 4]:
        f.x(1)
    return f


# типы: 1 const0, 2 balanced, 3 balanced, 4 const1
CLASSICAL_TYPE = {
    1: "постоянная",
    2: "сбалансированная",
    3: "сбалансированная",
    4: "постоянная",
}


def deutsch_circuit(oracle, measure=True, prep_target_x=True, hadamard_control=True):
    qc = QuantumCircuit(2, 1)
    if prep_target_x:
        qc.x(1)
    if hadamard_control:
        qc.h(0)
    qc.h(1)
    qc.compose(oracle, inplace=True)
    if measure:
        qc.h(0)
        qc.measure(0, 0)
    return qc


def deutsch_type_from_counts(counts):
    # '1' -> сбалансированная, '0' -> постоянная
    ones = counts.get('1', 0)
    zeros = counts.get('0', 0)
    return "сбалансированная" if ones >= zeros else "постоянная"


# --- 1.1 свои оракулы (вар.10 ~ вар.5: функции 1 и 4) ---
MY_CASES = [1, 4]
print("вариант 10: пункты 1-2 для функций", MY_CASES)

for case in MY_CASES:
    oracle = twobit_function(case)
    qc = deutsch_circuit(oracle)
    counts = sim.run(qc, shots=1024).result().get_counts()
    got = deutsch_type_from_counts(counts)
    exp = CLASSICAL_TYPE[case]
    print(f"1.1 case={case}: counts={counts} -> {got} (класс={exp})")
    assert got == exp
print("результат 1 на кубите 0: интерференция даёт |-> после оракула для balanced,")
print("после H это даёт |1>. Для constant кубит 0 в |+> -> после H |0>.")

# --- 1.2 Statevector после оракула, без H и measure ---
plus = np.array([1, 1]) / np.sqrt(2)
minus = np.array([1, -1]) / np.sqrt(2)
for case in MY_CASES:
    oracle = twobit_function(case)
    qc = QuantumCircuit(2)
    qc.x(1)
    qc.h(0)
    qc.h(1)
    qc.compose(oracle, inplace=True)
    sv = Statevector.from_instruction(qc)
    rho0 = partial_trace(sv, [1])
    # проекция на |+> / |-> в вычислительном базисе кубита 0
    # DensityMatrix 2x2
    dm = np.asarray(rho0.data)
    # fidelity with pure |+>, |->
    Fp = float(np.real(plus.conj() @ dm @ plus))
    Fm = float(np.real(minus.conj() @ dm @ minus))
    label = "|+>" if Fp > Fm else "|->"
    expect = "|+>" if CLASSICAL_TYPE[case] == "постоянная" else "|->"
    print(f"1.2 case={case}: F(+)= {Fp:.4f}, F(-)= {Fm:.4f} -> {label} (ожид. {expect})")
    assert label == expect
print("оракул даёт фазовый кикбек: |x>|-> -> (-1)^{f(x)}|x>|->, на кубите 0 это + или -")

# --- 1.3 без X на целевом ---
print("\n1.3 без X на целевом кубите")
print(f"{'case':>4} | {'результат':>16} | {'верно':>12} | ок?")
for case in (1, 2, 3, 4):
    qc = deutsch_circuit(twobit_function(case), prep_target_x=False)
    counts = sim.run(qc, shots=1024).result().get_counts()
    got = deutsch_type_from_counts(counts)
    exp = CLASSICAL_TYPE[case]
    ok = got == exp
    print(f"{case:>4} | {got:>16} | {exp:>12} | {'OK' if ok else 'FAIL'}")
print("без |-> на целевом нет фазового кикбека, алгоритм ломается")

# --- 1.4 без первого H на управляющем ---
print("\n1.4 без H на управляющем до оракула")
print(f"{'case':>4} | {'результат':>16} | {'верно':>12} | ок?")
for case in (1, 2, 3, 4):
    qc = deutsch_circuit(twobit_function(case), hadamard_control=False)
    counts = sim.run(qc, shots=1024).result().get_counts()
    got = deutsch_type_from_counts(counts)
    exp = CLASSICAL_TYPE[case]
    ok = got == exp
    print(f"{case:>4} | {got:>16} | {exp:>12} | {'OK' if ok else 'FAIL'}")
print("без суперпозиции на входе нет интерференции по всем x сразу")


def deutsch_decide(oracle):
    """Чёрный ящик: ровно один вызов oracle.to_gate()."""
    gate = oracle.to_gate()
    gate.label = "Uf"
    qc = QuantumCircuit(2, 1)
    qc.x(1)
    qc.h(range(2))
    qc.append(gate, [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    # ровно один вызов оракула в схеме
    n_oracle = sum(1 for d in qc.data if d.operation.name == gate.name)
    assert n_oracle == 1
    tqc = transpile(qc, sim)
    counts = sim.run(tqc, shots=1024).result().get_counts()
    return deutsch_type_from_counts(counts), qc


print("\n1.5 deutsch_decide")
for case in (1, 2, 3, 4):
    got, qc = deutsch_decide(twobit_function(case))
    assert got == CLASSICAL_TYPE[case]
print("4/4 OK")

# 100 случайных функций: f:{0,1}-> {0,1} как const или balanced
# реализуем через case-подобные схемы + случайные const/balanced на 1 бите


def random_twobit_oracle():
    # случайная f: либо const 0/1, либо balanced (id / not)
    kind = rng.integers(0, 4)
    f = QuantumCircuit(2)
    if kind == 0:
        return f, "постоянная"          # f=0
    if kind == 1:
        f.x(1)
        return f, "постоянная"          # f=1
    if kind == 2:
        f.cx(0, 1)
        return f, "сбалансированная"    # f=x
    f.cx(0, 1)
    f.x(1)
    return f, "сбалансированная"        # f=1-x


ok_rand = 0
for _ in range(100):
    ora, exp = random_twobit_oracle()
    got, _ = deutsch_decide(ora)
    assert got == exp
    ok_rand += 1
print(f"1.5 случайные: {ok_rand}/100 OK")


# ===========================================================================
print("\nЗАДАНИЕ 2. Дойч–Йожа")
# ===========================================================================

N_DJ = 3  # вариант 10 ~ вариант 5


def dj_function(num_qubits, seed=None):
    local = np.random.default_rng(seed)
    qc_dj = QuantumCircuit(num_qubits + 1)
    if local.integers(0, 2):
        if local.integers(0, 2):
            qc_dj.x(num_qubits)
        return qc_dj
    on_states = local.choice(range(2 ** num_qubits), 2 ** num_qubits // 2, replace=False)

    def add_cx(qc, bit_string):
        for qubit, bit in enumerate(reversed(bit_string)):
            if bit == "1":
                qc.x(qubit)
        return qc

    for state in on_states:
        qc_dj = add_cx(qc_dj, f"{state:0{num_qubits}b}")
        qc_dj.mcx(list(range(num_qubits)), num_qubits)
        qc_dj = add_cx(qc_dj, f"{state:0{num_qubits}b}")
    return qc_dj


def true_type_from_oracle(oracle, n):
    """Тип по схеме: прогнать все |x>|0> и прочитать последний кубит."""
    vals = []
    for x in range(2 ** n):
        qc = QuantumCircuit(n + 1, 1)
        for i in range(n):
            if (x >> i) & 1:
                qc.x(i)
        qc.compose(oracle, inplace=True)
        qc.measure(n, 0)
        c = sim.run(qc, shots=1).result().get_counts()
        vals.append(int(list(c.keys())[0]))
    s = sum(vals)
    if s == 0 or s == 2 ** n:
        return "постоянная", vals
    if s == 2 ** (n - 1):
        return "сбалансированная", vals
    return "другая", vals


def dj_decide(oracle, n, shots=1024):
    qc = QuantumCircuit(n + 1, n)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(oracle, inplace=True)
    qc.h(range(n))
    qc.measure(range(n), range(n))
    counts = sim.run(qc, shots=shots).result().get_counts()
    # исход все нули -> постоянная, иначе сбалансированная
    zeros = "0" * n
    if counts.get(zeros, 0) > shots // 2:
        return "постоянная", counts
    return "сбалансированная", counts


print(f"\n2.1 случайные оракулы n={N_DJ}")
print(f"{'#':>2} | {'алгоритм':>16} | {'истина':>16} | ok")
for i in range(5):
    ora = dj_function(N_DJ, seed=100 + i)
    truth, _ = true_type_from_oracle(ora, N_DJ)
    # генератор даёт только const/balanced
    got, _ = dj_decide(ora, N_DJ)
    ok = got == truth
    print(f"{i:>2} | {got:>16} | {truth:>16} | {'OK' if ok else 'FAIL'}")
    assert ok


def dj_from_truth_table(f_vals):
    """U_f |x>|y> = |x>|y ⊕ f(x)>, f_vals длина 2^n."""
    Nf = len(f_vals)
    n = int(log2(Nf))
    assert 2 ** n == Nf
    qc = QuantumCircuit(n + 1)
    for x, fx in enumerate(f_vals):
        if fx == 0:
            continue
        bits = f"{x:0{n}b}"
        for q, bit in enumerate(reversed(bits)):
            if bit == "0":
                qc.x(q)
        if n == 1:
            qc.cx(0, 1)
        else:
            qc.mcx(list(range(n)), n)
        for q, bit in enumerate(reversed(bits)):
            if bit == "0":
                qc.x(q)
    return qc


print("\n2.2 dj_from_truth_table, n=2,3,4")
for n in (2, 3, 4):
    for kind in ("постоянная", "сбалансированная"):
        for t in range(50):
            if kind == "постоянная":
                val = int(rng.integers(0, 2))
                f_vals = [val] * (2 ** n)
            else:
                ones = list(rng.choice(2 ** n, size=2 ** (n - 1), replace=False))
                f_vals = [1 if i in set(ones) else 0 for i in range(2 ** n)]
            ora = dj_from_truth_table(f_vals)
            got, _ = dj_decide(ora, n, shots=512)
            assert got == kind, (n, kind, t, got)
    print(f"n={n}: 50 const + 50 balanced OK")

# 2.3 несбалансированные / непостоянные
print("\n2.3 n=3, функции с 1,2,3 единицами")
for ones_count in (1, 2, 3):
    idx = list(range(ones_count))
    f_vals = [1 if i in idx else 0 for i in range(8)]
    s = sum((-1) ** f for f in f_vals)
    P0_th = (s / 8) ** 2
    ora = dj_from_truth_table(f_vals)
    _, counts = dj_decide(ora, 3, shots=20000)
    P0_exp = counts.get("000", 0) / 20000
    print(f"ones={ones_count}: sum(-1)^f={s}, P0_th={P0_th:.4f}, P0_exp={P0_exp:.4f}")
print("P(|0...0>)=(sum_x (-1)^{f(x)} / 2^n)^2; при нарушении условия")
print("ненулевая вероятность нулей не значит, что f постоянна")

# 2.4 сравнение запросов
print("\n2.4 сравнение классика / вероятность / квант")
rows = []
for n in range(2, 8):
    ora = dj_function(n, seed=50 + n)
    qc = QuantumCircuit(n + 1, n)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(ora, inplace=True)
    qc.h(range(n))
    qc.measure(range(n), range(n))
    tqc = transpile(qc, sim, optimization_level=1)
    got, _ = dj_decide(ora, n, shots=256)
    truth, _ = true_type_from_oracle(ora, n)
    assert got == truth
    # классический детерминированный худший случай: 2^{n-1}+1
    q_det = 2 ** (n - 1) + 1
    # вероятностный: мин q с P_err <= 0.01
    # P_err(q) = 2 * C(2^{n-1}, q) / C(2^n, q)  для q <= 2^{n-1}
    q_prob = None
    half = 2 ** (n - 1)
    full = 2 ** n
    for q in range(1, half + 1):
        Perr = 2 * comb(half, q) / comb(full, q)
        if Perr <= 0.01:
            q_prob = q
            break
    # при малых n формула не даёт ≤0.01 даже при q=2^{n-1}
    # тогда нужен ещё один запрос — как у детерминированного
    if q_prob is None:
        q_prob = q_det
    rows.append((n, tqc.num_qubits, tqc.depth(), q_det, q_prob, 1))
    print(f"n={n}: qubits={tqc.num_qubits}, depth={tqc.depth()}, "
          f"det={q_det}, prob={q_prob}, quantum=1, answer OK")

# Монте-Карло P_err для n=3, q=3
n_mc, q_mc = 3, 3
half, full = 2 ** (n_mc - 1), 2 ** n_mc
Perr_th = 2 * comb(half, q_mc) / comb(full, q_mc)
trials = 5000
errs = 0
for _ in range(trials):
    # сбалансированная: ровно 4 единицы из 8
    f = np.zeros(full, dtype=int)
    f[rng.choice(full, size=half, replace=False)] = 1
    xs = rng.choice(full, size=q_mc, replace=False)
    vals = f[xs]
    if len(set(vals.tolist())) == 1:
        errs += 1  # объявили постоянной по ошибке
Perr_mc = errs / trials
print(f"MC n=3 q=3: P_err th={Perr_th:.4f}, mc={Perr_mc:.4f}")

ns = [r[0] for r in rows]
plt.figure(figsize=(8, 4))
plt.plot(ns, [r[3] for r in rows], 'r-o', label='класс. детерм.')
plt.plot(ns, [r[4] for r in rows], 'g-s', label='класс. вер. (Perr≤0.01)')
plt.plot(ns, [r[5] for r in rows], 'b-^', label='квантовый')
plt.xlabel('n')
plt.ylabel('запросов к f')
plt.yscale('log')
plt.title('Дойч–Йожа: число запросов')
plt.legend()
plt.grid(alpha=0.4)
savefig('task2_queries.png')
print("вероятностный лучше детерминированного, квантовый — 1 запрос")


# ===========================================================================
print("\nЗАДАНИЕ 3. Шор: N=45, a=7")
# ===========================================================================

N = 45
a = 7
assert gcd(a, N) == 1
print(f"3.1 gcd({a},{N})={gcd(a,N)}")
print("N=45=5*9=3^2*5 — составное, иначе порядок не даст нетривиальных множителей")

# порядок перебором
x = 1
r_true = None
for rr in range(1, N):
    x = (x * a) % N
    if x == 1:
        r_true = rr
        break
print(f"порядок r={r_true}")


def a2kmodN(a, k, N):
    return pow(a, 2 ** k, N)


def mod_mult_gate(b, N):
    if gcd(b, N) > 1:
        raise ValueError(f"gcd({b},{N})>1")
    n = floor(log(N - 1, 2)) + 1
    U = np.zeros((2 ** n, 2 ** n))
    for x in range(N):
        U[(b * x) % N][x] = 1
    for x in range(N, 2 ** n):
        U[x][x] = 1
    G = UnitaryGate(U)
    G.name = f"M_{b}"
    return G


def num_qubits_for_N(N):
    return floor(log(N - 1, 2)) + 1


n_t = num_qubits_for_N(N)
print(f"n=ceil(log2 N) -> {n_t}")

# проверка M_b
print("3.2 проверка M_b")
for k in range(2 * n_t):
    b = a2kmodN(a, k, N)
    if b == 1:
        continue
    G = mod_mult_gate(b, N)
    qc = QuantumCircuit(n_t)
    qc.append(G, range(n_t))
    op = Statevector.from_instruction  # noqa — проверим через эволюцию базисных
    from qiskit.quantum_info import Operator
    mat = Operator(qc).data
    for x in range(N):
        vec = np.zeros(2 ** n_t, dtype=complex)
        vec[x] = 1
        y = int(np.argmax(np.abs(mat @ vec)))
        assert y == (b * x) % N
print("все M_b OK")


def build_shor_circuit(N, a, m):
    n = num_qubits_for_N(N)
    control = QuantumRegister(m, "C")
    target = QuantumRegister(n, "T")
    output = ClassicalRegister(m, "out")
    circuit = QuantumCircuit(control, target, output)
    circuit.x(m)  # |1> в младшем бите целевого
    for k in range(m):
        circuit.h(k)
        b = a2kmodN(a, k, N)
        if b == 1:
            continue
        circuit.append(mod_mult_gate(b, N).control(), [k] + list(range(m, m + n)))
    circuit.append(QFT(m, inverse=True), control)
    circuit.measure(control, output)
    return circuit


def process_counts(counts, N, a, m, r_true=None):
    total = sum(counts.values())
    good = 0
    candidates = Counter()
    for bitstring, cnt in counts.items():
        y = int(bitstring, 2)
        theta = y / (2 ** m)
        frac = Fraction(y, 2 ** m).limit_denominator(N)
        r = frac.denominator
        ok = r > 1 and pow(a, r, N) == 1
        if ok:
            good += cnt
            candidates[r] += cnt
    return good / total, candidates


def try_factor(a, N, r):
    if r % 2 == 1:
        return None, "r нечётный"
    x = pow(a, r // 2, N)
    if x == N - 1:
        return None, "a^{r/2} ≡ -1 (mod N)"
    d1 = gcd(x - 1, N)
    d2 = gcd(x + 1, N)
    factors = []
    if 1 < d1 < N:
        factors.append(d1)
    if 1 < d2 < N:
        factors.append(d2)
    if not factors:
        return None, "тривиальные делители"
    return factors, f"x={x}, d1={d1}, d2={d2}"


print("\n3.3 схема m=2n, shots=2000")
m_full = 2 * n_t
qc_shor = build_shor_circuit(N, a, m_full)
print(f"кубитов: {qc_shor.num_qubits}")
t_shor = transpile(qc_shor, sim)
counts = sim.run(t_shor, shots=2000).result().get_counts()
p_succ, cands = process_counts(counts, N, a, m_full)
phi_ratio = euler_phi(r_true) / r_true
print(f"доля засчитанных={p_succ:.4f}, φ(r)/r={phi_ratio:.4f}")
print(f"топ r: {cands.most_common(5)}")
print("φ(r)/r — доля k взаимно простых с r: только тогда continuous fraction")
print("даёт знаменатель ровно r (а не делитель r)")

# 3.4 факторизация
print("\n3.4 факторизация по r")
factors, msg = try_factor(a, N, r_true)
print(f"a={a}, r={r_true}: {msg}, factors={factors}")
if factors:
    f = factors[0]
    print(f"N={N} = {f} * {N // f}")
else:
    print("для данного a не вышло — ищем a'")
    for a2 in range(2, N):
        if gcd(a2, N) != 1:
            continue
        x = 1
        for r2 in range(1, N):
            x = (x * a2) % N
            if x == 1:
                break
        fac, msg2 = try_factor(a2, N, r2)
        if fac:
            print(f"a'={a2}, r={r2}: {msg2}, factors={fac}")
            a = a2
            r_true = r2
            qc_shor = build_shor_circuit(N, a, m_full)
            t_shor = transpile(qc_shor, sim)
            counts = sim.run(t_shor, shots=2000).result().get_counts()
            p_succ, cands = process_counts(counts, N, a, m_full)
            print(f"повтор схемы: p={p_succ:.4f}")
            break

# для вар.10 a=7 уже даёт 9 и 5 — успех
assert factors is not None

# 3.5 разные m
print("\n3.5 сравнение m")
print(f"{'m':>4} | {'p_succ':>8} | {'φ(r)/r':>8}")
m_list = [n_t + 1, 2 * n_t - 1, 2 * n_t]
p_by_m = {}
for m in m_list:
    qc = build_shor_circuit(N, a, m)
    tqc = transpile(qc, sim)
    c = sim.run(tqc, shots=2000).result().get_counts()
    p, _ = process_counts(c, N, a, m)
    p_by_m[m] = p
    print(f"{m:>4} | {p:>8.4f} | {phi_ratio:>8.4f}")
print("при малом m фаза y/2^m грубая — limit_denominator ошибается в r")


# ===========================================================================
print("\nЗАДАНИЕ 4. Статистика успеха")
# ===========================================================================

ps = []
for seed in range(5):
    c = sim.run(t_shor, shots=1024, seed_simulator=200 + seed).result().get_counts()
    p, _ = process_counts(c, N, a, m_full)
    ps.append(p)
    print(f"seed={seed}: p={p:.4f}")
p_mean = float(np.mean(ps))
p_std = float(np.std(ps, ddof=1))
print(f"среднее p̂={p_mean:.4f}, σ={p_std:.4f}, теория φ(r)/r={phi_ratio:.4f}")

# T: (1-p)^T <= 0.01 => T >= log(0.01)/log(1-p)
p = phi_ratio
T = int(ceil(np.log(0.01) / np.log(1 - p)))
print(f"T для P(хотя бы 1 успех)>=0.99: T={T}")
print(f"в эксперименте 5 прогонов; выгоднее повторять shots, чем наращивать m")

plt.figure(figsize=(7, 4))
plt.bar(range(5), ps, color='steelblue')
plt.axhline(phi_ratio, color='r', ls='--', label='φ(r)/r')
plt.xlabel('прогон')
plt.ylabel('доля успеха')
plt.title(f'Шор N={N}, a={a}: доля успеха')
plt.legend()
plt.grid(alpha=0.3)
savefig('task4_shor_success.png')

print("\nГотово.")

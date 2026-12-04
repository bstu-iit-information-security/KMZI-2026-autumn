# ЛР5, вариант 10
# F(A,B,C,D) = (A⊕B)⊕(C⊕D)
# Гровер: N=2^5, |w> = |01001>

import os
os.environ.setdefault("MPLBACKEND", "Agg")

import numpy as np
import matplotlib.pyplot as plt
from math import pi, floor, sin, asin, sqrt
from collections import Counter

from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector, Operator
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error

PLOT_DIR = os.path.join(os.path.dirname(__file__), "plots")
os.makedirs(PLOT_DIR, exist_ok=True)

sim = AerSimulator()


def savefig(name):
    path = os.path.join(PLOT_DIR, name)
    plt.tight_layout()
    plt.savefig(path, dpi=120)
    plt.close()
    print("график:", path)


# ---------------------------------------------------------------------------
print("ЗАДАНИЕ 1. Квантовые сумматоры")
# ---------------------------------------------------------------------------

# 1.1 полный сумматор A=1, B=0, X=1
qc = QuantumCircuit(5, 2)
qc.x(0)
qc.x(2)
qc.cx(0, 3)
qc.cx(1, 3)
qc.cx(2, 3)
qc.ccx(0, 1, 4)
qc.ccx(1, 2, 4)
qc.ccx(0, 2, 4)
qc.measure(3, 0)
qc.measure(4, 1)
res = sim.run(qc, shots=1024).result().get_counts()
print("1.1 A=1,B=0,X=1 ->", res, "(ожидалось '10': S=0, C=1)")


def full_adder_5q(a, b, x):
    qc = QuantumCircuit(5, 2)
    if a:
        qc.x(0)
    if b:
        qc.x(1)
    if x:
        qc.x(2)
    qc.cx(0, 3)
    qc.cx(1, 3)
    qc.cx(2, 3)
    qc.ccx(0, 1, 4)
    qc.ccx(1, 2, 4)
    qc.ccx(0, 2, 4)
    qc.measure(3, 0)
    qc.measure(4, 1)
    return qc


def half_adder(qc, a, b, s, c):
    qc.cx(a, s)
    qc.cx(b, s)
    qc.ccx(a, b, c)


def full_adder_ha(a, b, x):
    # два полусумматора + OR для переноса
    qc = QuantumCircuit(8, 2)
    if a:
        qc.x(0)
    if b:
        qc.x(1)
    if x:
        qc.x(2)
    half_adder(qc, 0, 1, 3, 4)
    half_adder(qc, 3, 2, 5, 6)
    # OR(c1,c2) через De Morgan
    qc.x(4)
    qc.x(6)
    qc.ccx(4, 6, 7)
    qc.x(7)
    qc.x(4)
    qc.x(6)
    qc.measure(5, 0)
    qc.measure(7, 1)
    return qc


truth = [
    (0, 0, 0, 0, 0),
    (0, 0, 1, 1, 0),
    (0, 1, 0, 1, 0),
    (0, 1, 1, 0, 1),
    (1, 0, 0, 1, 0),
    (1, 0, 1, 0, 1),
    (1, 1, 0, 0, 1),
    (1, 1, 1, 1, 1),
]

print("\n1.2. Полный сумматор: проверка всех входов")
print(f"{'A':>2}{'B':>2}{'X':>2} | {'S_ожид':>7}{'C_ожид':>7} | "
      f"{'S_5q':>5}{'C_5q':>5} | {'S_HA':>5}{'C_HA':>5} | статус")
all_ok = True
for a, b, x, es, ec in truth:
    c5 = sim.run(full_adder_5q(a, b, x), shots=512).result().get_counts()
    got5 = list(c5.keys())[0]
    gc5, gs5 = int(got5[0]), int(got5[1])
    ch = sim.run(full_adder_ha(a, b, x), shots=512).result().get_counts()
    goth = list(ch.keys())[0]
    gch, gsh = int(goth[0]), int(goth[1])
    ok = (gs5, gc5) == (es, ec) and (gsh, gch) == (es, ec)
    all_ok = all_ok and ok
    print(f"{a:>2}{b:>2}{x:>2} | {es:>7}{ec:>7} | "
          f"{gs5:>5}{gc5:>5} | {gsh:>5}{gch:>5} | {'OK' if ok else 'FAIL'}")
assert all_ok
print("1.2 5q и HA: все 8 входов OK")

qc5 = full_adder_5q(0, 0, 0)
qc5.remove_final_measurements()
qha = full_adder_ha(0, 0, 0)
qha.remove_final_measurements()
print(f"1.3 5q: qubits={qc5.num_qubits}, CX={qc5.count_ops().get('cx', 0)}, "
      f"CCX={qc5.count_ops().get('ccx', 0)}, depth={qc5.depth()}")
print(f"1.3 HA: qubits={qha.num_qubits}, CX={qha.count_ops().get('cx', 0)}, "
      f"CCX={qha.count_ops().get('ccx', 0)}, depth={qha.depth()}")

print("\n1.3. Сравнение реализаций полного сумматора")
print(f"{'реализация':>12} | {'qubits':>6} | {'CX':>3} | {'CCX':>3} | {'depth':>5}")
for nm, qcc in [("5q (direct)", qc5), ("2xHA + OR", qha)]:
    ops = qcc.count_ops()
    print(f"{nm:>12} | {qcc.num_qubits:>6} | {ops.get('cx', 0):>3} | "
          f"{ops.get('ccx', 0):>3} | {qcc.depth():>5}")


def ripple_adder(n):
    qc = QuantumCircuit(4 * n + 1)
    for i in range(n):
        ai, bi, si = i, n + i, 2 * n + i
        cin, cout = 3 * n + i, 3 * n + i + 1
        qc.cx(ai, si)
        qc.cx(bi, si)
        qc.cx(cin, si)
        qc.ccx(ai, bi, cout)
        qc.ccx(bi, cin, cout)
        qc.ccx(ai, cin, cout)
    return qc


def test_ripple(n):
    gates = ripple_adder(n)
    for a in range(2 ** n):
        for b in range(2 ** n):
            qc = QuantumCircuit(gates.num_qubits, n + 1)
            for i in range(n):
                if (a >> i) & 1:
                    qc.x(i)
                if (b >> i) & 1:
                    qc.x(n + i)
            qc.compose(gates, inplace=True)
            qc.measure(list(range(2 * n, 3 * n)) + [4 * n], list(range(n + 1)))
            c = sim.run(qc, shots=64).result().get_counts()
            assert int(list(c.keys())[0], 2) == a + b


print("\n1.4. Ripple-carry сумматор")
print(f"{'n':>2} | {'пар':>4} | {'qubits':>6} | {'CX':>4} | {'CCX':>4} | {'depth':>5}")
for n in (2, 3, 4):
    test_ripple(n)
    qc = ripple_adder(n)
    ops = qc.count_ops()
    print(f"{n:>2} | {4 ** n:>4} | {qc.num_qubits:>6} | {ops.get('cx', 0):>4} | "
          f"{ops.get('ccx', 0):>4} | {qc.depth():>5}")
print("1.4 все пары OK для n=2,3,4")


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 2. F(A,B,C,D) = (A XOR B) XOR (C XOR D)  [вариант 10]")
# ---------------------------------------------------------------------------

def F_classical(A, B, C, D):
    return ((A ^ B) ^ (C ^ D)) & 1


def gate_XOR(qc, a, b, out):
    qc.cx(a, out)
    qc.cx(b, out)


def F_quantum_basic():
    # q0..q3 = A B C D, q4 = F, q5 = A⊕B, q6 = C⊕D
    qc = QuantumCircuit(7, 1)
    gate_XOR(qc, 0, 1, 5)
    gate_XOR(qc, 2, 3, 6)
    gate_XOR(qc, 5, 6, 4)
    # uncompute анциллы
    gate_XOR(qc, 2, 3, 6)
    gate_XOR(qc, 0, 1, 5)
    qc.measure(4, 0)
    return qc


def F_quantum_opt():
    # напрямую F = A⊕B⊕C⊕D, без анцилл
    qc = QuantumCircuit(5, 1)
    qc.cx(0, 4)
    qc.cx(1, 4)
    qc.cx(2, 4)
    qc.cx(3, 4)
    qc.measure(4, 0)
    return qc


def _run_F(builder, A, B, C, D):
    b0 = builder()
    b0.remove_final_measurements(inplace=True)
    qc = QuantumCircuit(b0.num_qubits)
    if A:
        qc.x(0)
    if B:
        qc.x(1)
    if C:
        qc.x(2)
    if D:
        qc.x(3)
    qc.compose(b0, inplace=True)
    sv = Statevector.from_instruction(qc)
    idx = int(np.argmax(sv.probabilities()))
    # анциллы (если есть) должны быть |0>
    aux_ok = all(((idx >> q) & 1) == 0 for q in range(5, qc.num_qubits))
    return (idx >> 4) & 1, aux_ok


print("\n2. F(A,B,C,D) = (A⊕B)⊕(C⊕D)")
print(f"{'A':>1}{'B':>1}{'C':>1}{'D':>1} | {'F_класс':>7} | {'F_basic':>7} | "
      f"{'F_opt':>5} | anc | статус")
ok_all = True
for bits in range(16):
    A = (bits >> 3) & 1
    B = (bits >> 2) & 1
    C = (bits >> 1) & 1
    D = bits & 1
    exp = F_classical(A, B, C, D)
    fb, ab = _run_F(F_quantum_basic, A, B, C, D)
    fo, ao = _run_F(F_quantum_opt, A, B, C, D)
    ok = (fb == exp) and (fo == exp) and ab and ao
    ok_all = ok_all and ok
    print(f"{A}{B}{C}{D} | {exp:>7} | {fb:>7} | {fo:>5} | "
          f"{'0' if (ab and ao) else '!0'} | {'OK' if ok else 'FAIL'}")
assert ok_all
print("2.x basic и opt: 16/16 OK, анциллы чистые")

qc_b = F_quantum_basic()
qc_b.remove_final_measurements()
qc_o = F_quantum_opt()
qc_o.remove_final_measurements()

print("\nТаблица 2.y. Сравнение реализаций F")
print(f"{'версия':>6} | {'qubits':>6} | {'CX':>3} | {'CCX':>3} | {'depth':>5}")
for nm, qcc in [("basic", qc_b), ("opt", qc_o)]:
    ops = qcc.count_ops()
    print(f"{nm:>6} | {qcc.num_qubits:>6} | {ops.get('cx', 0):>3} | "
          f"{ops.get('ccx', 0):>3} | {qcc.depth():>5}")
print("opt лучше: меньше кубитов и CX (4 против 10), depth меньше")


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 3. Шум")
# ---------------------------------------------------------------------------

def eval_noise(builder, p2, shots=512):
    nm = NoiseModel()
    nm.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ['rz', 'sx', 'x'])
    if p2 > 0:
        nm.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ['cx'])
    tqc = transpile(builder(), basis_gates=['rz', 'sx', 'x', 'cx'], optimization_level=1)
    avg = 0.0
    for bits in range(16):
        A = (bits >> 3) & 1
        B = (bits >> 2) & 1
        C = (bits >> 1) & 1
        D = bits & 1
        exp = F_classical(A, B, C, D)
        qc = QuantumCircuit(tqc.num_qubits, 1)
        if A:
            qc.x(0)
        if B:
            qc.x(1)
        if C:
            qc.x(2)
        if D:
            qc.x(3)
        qc.compose(tqc, inplace=True)
        c = sim.run(qc, shots=shots, noise_model=nm).result().get_counts()
        avg += c.get(str(exp), 0) / shots
    return avg / 16, tqc.count_ops().get('cx', 0)


p2_list = [0, 0.001, 0.005, 0.01, 0.02]
rb, ro = [], []
print(f"{'p2':>6} | {'basic':>7} ({'CX':>3}) | {'opt':>7} ({'CX':>3})")
for p2 in p2_list:
    pb, cxb = eval_noise(F_quantum_basic, p2)
    po, cxo = eval_noise(F_quantum_opt, p2)
    rb.append(pb)
    ro.append(po)
    print(f"{p2:>6.3f} | {pb:>7.3f} ({cxb:>3}) | {po:>7.3f} ({cxo:>3})")

print("больше CX -> сильнее падает доля правильных ответов")
print("opt устойчивее: меньше двухкубитных вентилей")

plt.figure(figsize=(8, 4))
plt.plot(p2_list, rb, 'r--o', label='basic')
plt.plot(p2_list, ro, 'b-s', label='opt')
plt.xlabel('p2')
plt.ylabel('P(правильно)')
plt.title('Вариант 10: влияние шума на F')
plt.legend()
plt.grid(alpha=0.4)
savefig('task3_noise_F.png')


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 4. Оракул, диффузор, Гровер")
# ---------------------------------------------------------------------------

def build_oracle(n, marked):
    """U_w|x> = -|x> при x==marked. В Qiskit q0 — младший бит."""
    qc = QuantumCircuit(n)
    for i, bit in enumerate(reversed(marked)):
        if bit == '0':
            qc.x(i)
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    for i, bit in enumerate(reversed(marked)):
        if bit == '0':
            qc.x(i)
    return qc


def build_diffuser(n):
    qc = QuantumCircuit(n)
    qc.h(range(n))
    qc.x(range(n))
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    qc.x(range(n))
    qc.h(range(n))
    return qc


def build_grover(n, marked, k):
    qc = QuantumCircuit(n)
    qc.h(range(n))
    for _ in range(k):
        qc.compose(build_oracle(n, marked), inplace=True)
        qc.compose(build_diffuser(n), inplace=True)
    return qc


print("\nОракул и диффузор: проверка матриц")
print(f"{'n':>2} | {'оракул':>8} | {'диффузор':>10} | {'||D±target||':>14}")
for n in (2, 3, 4, 5):
    ok_oracle = True
    for bits in range(2 ** n):
        marked = format(bits, f'0{n}b')
        op = Operator(build_oracle(n, marked)).data
        diag = np.real(np.diag(op))
        for x in range(2 ** n):
            if abs(diag[x] - (-1 if x == bits else 1)) >= 1e-10:
                ok_oracle = False
    op_d = Operator(build_diffuser(n)).data
    s = np.ones(2 ** n) / np.sqrt(2 ** n)
    target = 2 * np.outer(s, s) - np.eye(2 ** n)
    d_plus = np.linalg.norm(op_d - target)
    d_minus = np.linalg.norm(op_d + target)
    assert ok_oracle
    assert np.allclose(op_d, target) or np.allclose(op_d, -target)
    print(f"{n:>2} | {'OK':>8} | {'OK':>10} | {min(d_plus, d_minus):>14.2e}")

print("знак диффузора: общая фаза от реализации MCZ через H-MCX-H, на |P|^2 не влияет")

print("\nГровер: P(w) после k итераций, n=3, |w>=|101>, M=1")
print(f"{'k':>2} | {'P_точн':>10} | {'sin²((2k+1)θ)':>14} | {'|Δ|':>10} | статус")
n = 3
marked = '101'
N = 2 ** n
theta = asin(1 / np.sqrt(N))
idx = int(marked[::-1], 2)
for k in (1, 2):
    qc = build_grover(n, marked, k)
    sv = Statevector.from_instruction(qc)
    P = float(abs(sv.data[idx]) ** 2)
    P_th = sin((2 * k + 1) * theta) ** 2
    d = abs(P - P_th)
    ok = d < 1e-9
    print(f"{k:>2} | {P:>10.6f} | {P_th:>14.6f} | {d:>10.2e} | {'OK' if ok else 'FAIL'}")
    assert ok
print("4.3 P(k) совпадает с теорией — OK")


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 5. |w> = |1010011>, N=2^7")
# ---------------------------------------------------------------------------

n5, m5 = 7, "1010011"
N5 = 2 ** n5
theta5 = asin(1 / np.sqrt(N5))
k_round = round(pi / 4 * np.sqrt(N5))
k_floor = floor(pi / 4 * np.sqrt(N5))
oracle5 = build_oracle(n5, m5)
diffuser5 = build_diffuser(n5)

P_ex5, P_exp5 = [], []
for k in range(16):
    qc = QuantumCircuit(n5)
    qc.h(range(n5))
    for _ in range(k):
        qc.compose(oracle5, inplace=True)
        qc.compose(diffuser5, inplace=True)
    sv = Statevector.from_instruction(qc)
    P_ex5.append(float(sv.probabilities_dict().get(m5, 0.0)))
    qc2 = qc.copy()
    qc2.measure_all()
    c = sim.run(qc2, shots=1024).result().get_counts()
    # measure_all: ключ без пробелов, порядок как у marked
    key = m5
    # qiskit measure_all кладёт пробелы между регистрами; один регистр — без пробела
    P_exp5.append(c.get(key, 0) / 1024)

th5 = [sin((2 * k + 1) * theta5) ** 2 for k in range(16)]
k_exact5 = int(np.argmax(P_ex5))
k_exp5 = int(np.argmax(P_exp5))
print(f"5 N={N5}, round(π/4√N)={k_round}, floor={k_floor}")
print(f"5 k_точн={k_exact5}, max P={max(P_ex5):.4f}")
print(f"5 k_эксп={k_exp5}, max P={max(P_exp5):.4f}")
print(f"5 sin² при floor={th5[k_floor]:.4f}, при round={th5[k_round]:.4f}")
print("оптимум по формуле — тот k, где sin² больше (часто floor или round рядом)")

plt.figure(figsize=(9, 4))
plt.plot(range(16), P_ex5, 'b-o', label='P_exact')
plt.plot(range(16), P_exp5, 'r--x', label='P_exp (1024)')
plt.plot(range(16), th5, 'g:', label='sin²((2k+1)θ)')
plt.axvline(k_floor, color='gray', ls='--', label=f'k_floor={k_floor}')
plt.title('Задание 5: N=128, |w>=|1010011>')
plt.xlabel('k')
plt.ylabel('P(|w>)')
plt.legend()
plt.grid(alpha=0.4)
savefig('task5_grover_n7.png')

# 20 запусков, разные shots
print("\n5. доля совпадения оптимума с теор. (20 seed)")
shot_levels = [16, 64, 256, 1024]
agree = []
for shots in shot_levels:
    hits = 0
    for seed in range(20):
        Pks = []
        for k in range(16):
            qc = QuantumCircuit(n5)
            qc.h(range(n5))
            for _ in range(k):
                qc.compose(oracle5, inplace=True)
                qc.compose(diffuser5, inplace=True)
            qc.measure_all()
            c = sim.run(qc, shots=shots, seed_simulator=seed + 1000 * shots).result().get_counts()
            Pks.append(c.get(m5, 0) / shots)
        if int(np.argmax(Pks)) == k_exact5:
            hits += 1
    frac = hits / 20
    agree.append(frac)
    print(f"shots={shots:>4}: доля={frac:.2f}")

min90 = None
for s, f in zip(shot_levels, agree):
    if f >= 0.9:
        min90 = s
        break
print(f"мин. shots с долей >= 0.9: {min90}")
print("при близких P(k) выборка 1024 может сдвинуть argmax на соседнее k")

plt.figure(figsize=(7, 4))
plt.plot(shot_levels, agree, 'bo-')
plt.axhline(0.9, color='gray', ls='--')
plt.xlabel('shots')
plt.ylabel('доля совпадений с k_точн')
plt.title('Задание 5: устойчивость оптимума')
plt.grid(alpha=0.4)
savefig('task5_shots_agree.png')


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 6. M решений, N=64")
# ---------------------------------------------------------------------------

n6 = 6
N6 = 2 ** n6
rng = np.random.default_rng(42)


def first_local_max(P):
    for i in range(1, len(P) - 1):
        if P[i] >= P[i - 1] and P[i] >= P[i + 1]:
            return i
    return int(np.argmax(P))


print(f"{'M':>3} | {'k_теор':>6} | {'k_1loc':>6} | {'k_glob':>6} | {'P_max':>7} | {'P(0)':>7}")
Ms = [1, 2, 3, 4, 8]
for M in Ms:
    marked_set = [format(int(x), '06b') for x in rng.choice(N6, size=M, replace=False)]
    oracle = QuantumCircuit(n6)
    for ms in marked_set:
        oracle.compose(build_oracle(n6, ms), inplace=True)
    diffuser = build_diffuser(n6)
    P = []
    for k in range(16):
        qc = QuantumCircuit(n6)
        qc.h(range(n6))
        for _ in range(k):
            qc.compose(oracle, inplace=True)
            qc.compose(diffuser, inplace=True)
        sv = Statevector.from_instruction(qc)
        p = sum(float(sv.probabilities_dict().get(m, 0.0)) for m in marked_set)
        P.append(p)
    k_teor = floor(pi / 4 * sqrt(N6 / M))
    k1 = first_local_max(P)
    kg = int(np.argmax(P))
    print(f"{M:>3} | {k_teor:>6} | {k1:>6} | {kg:>6} | {max(P):>7.4f} | {P[0]:>7.4f}")

# M = N/2 и 3N/4
for M in (N6 // 2, 3 * N6 // 4):
    marked_set = [format(i, '06b') for i in range(M)]
    oracle = QuantumCircuit(n6)
    for ms in marked_set:
        oracle.compose(build_oracle(n6, ms), inplace=True)
    diffuser = build_diffuser(n6)
    P = []
    for k in range(8):
        qc = QuantumCircuit(n6)
        qc.h(range(n6))
        for _ in range(k):
            qc.compose(oracle, inplace=True)
            qc.compose(diffuser, inplace=True)
        sv = Statevector.from_instruction(qc)
        p = sum(float(sv.probabilities_dict().get(m, 0.0)) for m in marked_set)
        P.append(p)
    print(f"M={M}: k_opt={int(np.argmax(P))}, P={P}, "
          f"при M~N/2 Гровер почти бесполезен (уже P(0)=M/N)")


# ---------------------------------------------------------------------------
print("\nЗАДАНИЕ 7. Вариант 10: N=32, |w>=|01001>")
# ---------------------------------------------------------------------------

n7, m7 = 5, "01001"
N7 = 2 ** n7
theta7 = asin(1 / np.sqrt(N7))
k_opt7 = floor(pi / 4 * np.sqrt(N7))
print(f"7 N={N7}, k_opt={k_opt7}")
oracle7 = build_oracle(n7, m7)
diffuser7 = build_diffuser(n7)

P_ex7, P_exp7 = [], []
counts_opt7 = None
for k in range(16):
    qc = QuantumCircuit(n7)
    qc.h(range(n7))
    for _ in range(k):
        qc.compose(oracle7, inplace=True)
        qc.compose(diffuser7, inplace=True)
    sv = Statevector.from_instruction(qc)
    P_ex7.append(float(sv.probabilities_dict().get(m7, 0.0)))
    qc2 = qc.copy()
    qc2.measure_all()
    c = sim.run(qc2, shots=1024).result().get_counts()
    P_exp7.append(c.get(m7, 0) / 1024)
    if k == k_opt7:
        counts_opt7 = c

th7 = [sin((2 * k + 1) * theta7) ** 2 for k in range(16)]
print(f"7 k_exact={int(np.argmax(P_ex7))}, P_max={max(P_ex7):.4f}")
print(f"7 k_exp ={int(np.argmax(P_exp7))}, P_max={max(P_exp7):.4f}")
print(f"7 Топ-3 при k={k_opt7}: {Counter(counts_opt7).most_common(3)}")

print("\nВариант 10: N=2^5, |w>=|01001>")
print(f"{'величина':>26} | {'значение':>10}")
print(f"{'N':>26} | {N7:>10}")
print(f"{'|w>':>26} | {m7:>10}")
print(f"{'k_теор = floor(π/4·√N)':>26} | {k_opt7:>10}")
print(f"{'k_точн (argmax P_exact)':>26} | {int(np.argmax(P_ex7)):>10}")
print(f"{'k_эксп (argmax P_exp)':>26} | {int(np.argmax(P_exp7)):>10}")
print(f"{'max P_точн':>26} | {max(P_ex7):>10.4f}")
print(f"{'max P_эксп':>26} | {max(P_exp7):>10.4f}")
print("при M=1 k_opt не зависит от конкретного |w>, только от N")
print("k_эксп может плавать из-за статистики shots")

plt.figure(figsize=(9, 4))
plt.plot(range(16), P_ex7, 'b-o', label='P_exact')
plt.plot(range(16), P_exp7, 'r--x', label='P_exp (1024)')
plt.plot(range(16), th7, 'g:', label='sin²((2k+1)θ)')
plt.axvline(k_opt7, color='gray', ls='--', label=f'k_opt={k_opt7}')
plt.title('Вариант 10: N=32, |w>=|01001>')
plt.xlabel('k')
plt.ylabel('P(|w>)')
plt.legend()
plt.grid(alpha=0.4)
savefig('task7_grover_v10.png')

print("\nВлияние двухкубитного шума (p1 не задан отдельно — только CX)")
print(f"{'p2':>6} | {'k_max':>6} | {'P_max':>7} | {'P(k_opt)':>9}")
print(f"{0.0:>6.3f} | {int(np.argmax(P_ex7)):>6} | {max(P_ex7):>7.4f} | "
      f"{P_ex7[k_opt7]:>9.4f}")

plt.figure(figsize=(9, 4))
plt.plot(range(16), P_ex7, 'k--', label='без шума')
for p2 in (0.005, 0.02):
    nm = NoiseModel()
    nm.add_all_qubit_quantum_error(depolarizing_error(p2, 2), ['cx'])
    P_noisy = []
    for k in range(16):
        qc = QuantumCircuit(n7)
        qc.h(range(n7))
        for _ in range(k):
            qc.compose(oracle7, inplace=True)
            qc.compose(diffuser7, inplace=True)
        qc.measure_all()
        tqc = transpile(qc, sim, basis_gates=['u', 'cx'])
        c = sim.run(tqc, shots=1024, noise_model=nm).result().get_counts()
        P_noisy.append(c.get(m7, 0) / 1024)
    print(f"{p2:>6.3f} | {int(np.argmax(P_noisy)):>6} | {max(P_noisy):>7.4f} | "
          f"{P_noisy[k_opt7]:>9.4f}")
    plt.plot(range(16), P_noisy, 'o-', label=f'p2={p2}')
plt.title('Вариант 10: влияние шума на Гровер')
plt.xlabel('k')
plt.ylabel('P(|w>)')
plt.legend()
plt.grid(alpha=0.4)
savefig('task7_noise_grover.png')
print("шум режет максимум и может сдвинуть оптимум: MCZ -> много CX, глубина растёт")

print("\nГотово.")

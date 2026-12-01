from __future__ import annotations

import argparse
import inspect
import os
import sys
import time
from collections import Counter
from fractions import Fraction
from math import ceil, comb, gcd, log, log2, pi, sqrt

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import sympy
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister, transpile
from qiskit.circuit.library import UnitaryGate
from qiskit.quantum_info import Statevector, partial_trace
from qiskit_aer import AerSimulator

# Чтобы русский текст не падал в консоли Windows с cp1251.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# КОНСТАНТЫ ВАРИАНТА

N = 35
A = 11
N_QUBITS = ceil(log2(N))      # 6
M = 2 * N_QUBITS             # 12
SHOTS = 2000

SIM = AerSimulator()
SAVE_PLOTS = False

# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ДЛЯ ВЫВОДА

def section(title: str) -> None:
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def subtitle(title: str) -> None:
    print("\n--- " + title + " ---")


def print_table(headers, rows) -> None:
    rows = list(rows)
    print(" | ".join(str(h) for h in headers))
    print("-" * 100)
    for row in rows:
        print(" | ".join(str(x) for x in row))


def short_counts(counts, limit: int = 6):
    items = sorted(counts.items(), key=lambda kv: -kv[1])
    return dict(items[:limit])


# 1. АЛГОРИТМЫ ДОЙЧА И ДОЙЧА–ЙОЖИ

def twobit_function(case: int) -> QuantumCircuit:
    """Оракул U_f для одной из четырёх функций f: {0,1} -> {0,1}."""
    if case not in [1, 2, 3, 4]:
        raise ValueError("case должен быть 1, 2, 3 или 4")
    f = QuantumCircuit(2)
    if case in [2, 3]:
        f.cx(0, 1)
    if case in [3, 4]:
        f.x(1)
    return f


def oracle_from_truth_table_1bit(f_vals) -> QuantumCircuit:
    """Оракул для функции одного бита по таблице [f(0), f(1)]."""
    if len(f_vals) != 2:
        raise ValueError("Нужно ровно два значения")
    f = QuantumCircuit(2)
    if f_vals[0]:
        f.x(1)
    if f_vals[0] != f_vals[1]:
        f.cx(0, 1)
    return f


def truth_table_from_oracle(oracle: QuantumCircuit, n: int):
    """Истинная таблица значений оракула, восстановленная по самой схеме.

    Для каждого x готовим |x>|0>, применяем оракул и смотрим последний кубит.
    """
    vals = []
    for x in range(2 ** n):
        qc = QuantumCircuit(n + 1)
        for j in range(n):
            if (x >> j) & 1:
                qc.x(j)
        qc.compose(oracle, qubits=list(range(n + 1)), inplace=True)
        probs = Statevector(qc).probabilities([n])
        vals.append(int(np.argmax(probs)))
    return vals


def function_type_from_truth_table(vals):
    """'constant', 'balanced' или 'other' по таблице значений."""
    ones = sum(vals)
    if ones == 0 or ones == len(vals):
        return "constant"
    if ones * 2 == len(vals):
        return "balanced"
    return "other"


def run_counts(qc: QuantumCircuit, shots: int = 1024, seed: int | None = None):
    """Запуск схемы на локальном AerSimulator и возврат counts."""
    kwargs = {"shots": shots}
    if seed is not None:
        kwargs["seed_simulator"] = seed
    return SIM.run(qc, **kwargs).result().get_counts()


def deutsch_circuit(oracle: QuantumCircuit, with_x: bool = True,
                    first_h: bool = True, measure: bool = True) -> QuantumCircuit:
    """Схема алгоритма Дойча.

    with_x=False  — убрать подготовку целевого кубита в |1>;
    first_h=False — убрать первый H на управляющем кубите;
    measure=False — не измерять (для Statevector).
    """
    qc = QuantumCircuit(2, 1 if measure else 0)
    if with_x:
        qc.x(1)
    qc.h(1)
    if first_h:
        qc.h(0)
    qc.barrier()
    qc.compose(oracle, inplace=True)
    qc.barrier()
    qc.h(0)
    if measure:
        qc.measure(0, 0)
    return qc


def deutsch_decide(oracle: QuantumCircuit, shots: int = 1024,
                   seed: int | None = None):
    """Определяет тип функции одним вызовом оракула.

    Возвращает (вердикт, схема, counts). Оракул вызывается ровно один раз.
    """
    gate = oracle.to_gate()
    gate.name = "U_f"
    gate.label = "U_f"
    qc = QuantumCircuit(2, 1)
    qc.x(1)
    qc.h(0)
    qc.h(1)
    qc.append(gate, [0, 1])
    qc.h(0)
    qc.measure(0, 0)
    qc_run = qc.decompose(gates_to_decompose=["U_f"])
    counts = run_counts(qc_run, shots=shots, seed=seed)
    verdict = "сбалансированная" if "1" in counts else "постоянная"
    return verdict, qc, counts


def dj_function(n: int, rng=None) -> QuantumCircuit:
    """Случайный оракул Дойча–Йожи: постоянный или сбалансированный."""
    if rng is None:
        rng = np.random.default_rng()
    qc = QuantumCircuit(n + 1)
    if rng.integers(0, 2):
        if rng.integers(0, 2):
            qc.x(n)
        return qc
    on_states = rng.choice(2 ** n, 2 ** n // 2, replace=False)
    for state in on_states:
        state = int(state)
        for j in range(n):
            if (state >> j) & 1:
                qc.x(j)
        qc.mcx(list(range(n)), n)
        for j in range(n):
            if (state >> j) & 1:
                qc.x(j)
    return qc


def dj_from_truth_table(f_vals) -> QuantumCircuit:
    """Оракул U_f|x>|y> = |x>|y xor f(x)> по таблице значений."""
    n = int(round(log2(len(f_vals))))
    if 2 ** n != len(f_vals):
        raise ValueError("Длина таблицы должна быть степенью двойки")
    qc = QuantumCircuit(n + 1)
    for x, val in enumerate(f_vals):
        if val:
            for j in range(n):
                if ((x >> j) & 1) == 0:
                    qc.x(j)
            qc.mcx(list(range(n)), n)
            for j in range(n):
                if ((x >> j) & 1) == 0:
                    qc.x(j)
    return qc


def dj_circuit(oracle: QuantumCircuit, n: int,
               measure: bool = True) -> QuantumCircuit:
    """Схема алгоритма Дойча–Йожи."""
    qc = QuantumCircuit(n + 1, n if measure else 0)
    qc.x(n)
    qc.h(range(n + 1))
    qc.barrier()
    qc.compose(oracle, inplace=True)
    qc.barrier()
    qc.h(range(n))
    if measure:
        qc.measure(range(n), range(n))
    return qc


def dj_answer(oracle: QuantumCircuit, n: int, shots: int = 1024,
              seed: int | None = None):
    """Вердикт Дойча–Йожи и counts."""
    qc = dj_circuit(oracle, n, measure=True)
    counts = run_counts(qc, shots=shots, seed=seed)
    bits = max(counts, key=counts.get)
    verdict = "постоянная" if set(bits) <= {"0"} else "сбалансированная"
    return verdict, counts, qc

# 2. АЛГОРИТМ ШОРА

def mod_mult_matrix(b: int, N: int) -> np.ndarray:
    """Матрица перестановки M_b: |x> -> |b*x mod N> для x < N."""
    if gcd(b, N) != 1:
        raise ValueError(f"gcd({b}, {N}) != 1")
    n = ceil(log2(N))
    dim = 2 ** n
    U = np.zeros((dim, dim), dtype=complex)
    for x in range(dim):
        if x < N:
            U[(b * x) % N, x] = 1.0
        else:
            U[x, x] = 1.0
    return U


def mod_mult_gate(b: int, N: int) -> UnitaryGate:
    """UnitaryGate для M_b (перестановка на n кубитах)."""
    g = UnitaryGate(mod_mult_matrix(b, N))
    g.label = f"M_{b}"
    return g


def controlled_mult_matrix(b: int, N: int) -> np.ndarray:
    """Полная матрица управляемого M_b на n+1 кубитах.

    Управляющий кубит — старший в локальном порядке матрицы.
    Такая матрица нужна потому, что Aer не умеет напрямую
    выполнять c-unitary для 6-кубитного блока; полная 7-кубитная
    унитарная матрица эквивалентна управляемому оператору.
    """
    n = ceil(log2(N))
    Ub = mod_mult_matrix(b, N)
    dim = 2 ** n
    U = np.eye(2 ** (n + 1), dtype=complex)
    U[dim:2 * dim, dim:2 * dim] = Ub
    return U


def controlled_mod_mult_gate(b: int, N: int) -> UnitaryGate:
    g = UnitaryGate(controlled_mult_matrix(b, N))
    g.label = f"C-M_{b}"
    return g


def qft_circuit(m: int) -> QuantumCircuit:
    """Прямое квантовое преобразование Фурье на m кубитах.

    Swaps в начале, затем H и управляемые фазовые сдвиги; при выбранном
    порядке вентилей это даёт стандартную матрицу ДПФ (проверено
    сравнением с Operator).
    """
    qc = QuantumCircuit(m)
    for i in range(m // 2):
        qc.swap(i, m - 1 - i)
    for j in range(m):
        qc.h(j)
        for k in range(j + 1, m):
            qc.cp(pi / 2 ** (k - j), j, k)
    return qc


def build_order_circuit(N: int, a: int, m: int):
    """Схема определения порядка: m управляющих + n целевых кубитов."""
    n = ceil(log2(N))
    ctrl = QuantumRegister(m, "c")
    tgt = QuantumRegister(n, "t")
    out = ClassicalRegister(m, "out")
    qc = QuantumCircuit(ctrl, tgt, out)

    qc.x(m)

    b_list = []
    b = a % N
    for _ in range(m):
        b_list.append(b)
        b = (b * b) % N

    for k in range(m):
        qc.h(k)
        if b_list[k] != 1:
            qc.append(controlled_mod_mult_gate(b_list[k], N),
                      list(tgt) + [k])

    qc.compose(qft_circuit(m).inverse(), qubits=ctrl, inplace=True)
    qc.measure(ctrl, out)
    return qc, b_list


def analyze_order_counts(counts, a: int, N: int, m: int):
    """Разбор результатов: y, theta, непрерывная дробь, кандидат r, успех."""
    records = []
    total = sum(counts.values())
    valid_total = 0
    r_counter = Counter()
    for bits, count in counts.items():
        y = int(bits, 2)
        theta = y / (2 ** m)
        frac = Fraction(y, 2 ** m).limit_denominator(N)
        r = frac.denominator
        valid = (r > 1) and (pow(a, r, N) == 1)
        if valid:
            valid_total += count
            r_counter[r] += count
        records.append({
            "bits": bits, "y": y, "count": count, "theta": theta,
            "frac": frac, "r": r, "valid": valid,
        })
    records.sort(key=lambda x: -x["count"])
    p_hat = valid_total / total if total else 0.0
    best_r = max(r_counter, key=r_counter.get) if r_counter else None
    return {
        "records": records, "p_hat": p_hat, "best_r": best_r,
        "r_counter": r_counter, "total": total, "valid_total": valid_total,
    }


def run_order(N: int, a: int, m: int, shots: int = 2000,
              seed: int | None = 123):
    qc, b_list = build_order_circuit(N, a, m)
    counts = run_counts(qc, shots=shots, seed=seed)
    analysis = analyze_order_counts(counts, a, N, m)
    return qc, b_list, counts, analysis


def quantum_order(N: int, a: int, m: int | None = None,
                  shots: int = 2000, seed: int | None = 123):
    """Возвращает наиболее частый корректный порядок r, полученный схемой."""
    if m is None:
        m = 2 * ceil(log2(N))
    qc, b_list, counts, analysis = run_order(N, a, m, shots=shots, seed=seed)
    return analysis["best_r"], analysis["p_hat"], qc, b_list, counts, analysis


def is_valid_order_bitstring(bits: str, a: int, N: int, m: int) -> bool:
    y = int(bits, 2)
    r = Fraction(y, 2 ** m).limit_denominator(N).denominator
    return r > 1 and pow(a, r, N) == 1


def exact_order_success(N: int, a: int, m: int):
    """Точная (без шума) вероятность засчитанного r для схемы порядка.

    Строит схему без измерения, берёт Statevector и суммирует вероятности
    всех y, для которых Fraction(y, 2**m).limit_denominator(N) даёт
    корректный порядок. Возвращает (p_exact, распределение по r).
    """
    qc, _ = build_order_circuit(N, a, m)
    qc.remove_final_measurements(inplace=True)
    probs = Statevector(qc).probabilities(list(range(m)))
    total = 0.0
    r_mass = Counter()
    for y, p in enumerate(probs):
        if p < 1e-14:
            continue
        r = Fraction(y, 2 ** m).limit_denominator(N).denominator
        if r > 1 and pow(a, r, N) == 1:
            total += float(p)
            r_mass[r] += float(p)
    return total, r_mass


def shor_factor(N: int, bases, m: int | None = None,
                shots: int = 2000, seed: int | None = 123):
    """Факторизация N алгоритмом Шора по списку оснований.

    Для N < 64 порядок ищется квантовой схемой (таблица А).
    Возвращает ((p, q), основание, число попыток) или (None, None, attempts).
    """
    attempts = 0
    for a in bases:
        attempts += 1
        if gcd(a, N) != 1:
            d = gcd(a, N)
            if 1 < d < N:
                return (d, N // d), a, attempts
            continue
        r, _, _, _, _, _ = quantum_order(N, a, m=m, shots=shots, seed=seed)
        if r is None or r <= 1 or r % 2 == 1:
            continue
        x = pow(a, r // 2, N)
        if x == N - 1:          # x == -1 mod N
            continue
        d1 = gcd(x - 1, N)
        d2 = gcd(x + 1, N)
        for d in (d1, d2):
            if 1 < d < N:
                return (d, N // d), a, attempts
    return None, None, attempts


def phi(n: int) -> int:
    return int(sympy.totient(n))


def format_density_matrix(rho) -> str:
    data = np.asarray(rho.data)
    return "\n".join(
        "  [" + ", ".join(f"{v.real:+.3f}{v.imag:+.3f}j" for v in row) + "]"
        for row in data
    )

# ГРАФИКИ

def _finish_figure(fig, filename: str) -> None:
    if SAVE_PLOTS:
        os.makedirs("images", exist_ok=True)
        fig.savefig(os.path.join("images", filename), dpi=160, bbox_inches="tight")
        print(f"Сохранён график: images/{filename}")
    else:
        print("График построен (для сохранения запустите с --save-plots).")
    plt.close(fig)


def plot_queries(ns, det, prob, quant) -> None:
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.plot(ns, det, "o-", linewidth=2, label="классический детерминированный")
    ax.plot(ns, prob, "s-", linewidth=2,
            label="классический вероятностный (P_err <= 0.01)")
    ax.plot(ns, quant, "^-", linewidth=2, label="квантовый (Дойч–Йожи)")
    ax.set_yscale("log")
    ax.set_xlabel("n — число входных битов")
    ax.set_ylabel("число запросов к оракулу")
    ax.set_title("Число запросов к оракулу: три алгоритма", fontsize=11)
    ax.grid(True, which="both", alpha=0.3)
    ax.legend(fontsize=8)
    fig.tight_layout()
    _finish_figure(fig, "queries_vs_n.png")


def plot_success(mvals, p2, p11, target2, target11) -> None:
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.plot(mvals, p2, "o-", label="a=2, эксперимент")
    ax.plot(mvals, p11, "s-", label="a=11, эксперимент")
    ax.axhline(target2, color="C0", linestyle="--", alpha=0.5,
               label=f"phi(12)/12 = {target2:.3f}")
    ax.axhline(target11, color="C1", linestyle="--", alpha=0.5,
               label=f"phi(3)/3 = {target11:.3f}")
    ax.set_xlabel("m — число управляющих кубитов")
    ax.set_ylabel("доля засчитанных измерений")
    ax.set_title("Точность определения порядка от m (N=35, 2000 shots)")
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8)
    fig.tight_layout()
    _finish_figure(fig, "shor_success_vs_m.png")

# ЗАДАНИЕ 1

def task1_deutsch() -> None:
    section("ЗАДАНИЕ 1. АЛГОРИТМ ДОЙЧА")
    case = 3
    oracle = twobit_function(case)
    tt = truth_table_from_oracle(oracle, 1)
    print(f"Рабочий оракул: функция №{case}, таблица [f(0), f(1)] = {tt}")
    print("Истинный тип:", function_type_from_truth_table(tt))

    subtitle("1.1. Схема и запуск (1024 shots)")
    qc = deutsch_circuit(oracle, measure=True)
    print("Схема (текст):")
    print(qc.draw("text"))
    counts = run_counts(qc, shots=1024, seed=123)
    print("Counts:", counts)
    verdict, qc_dec, counts_dec = deutsch_decide(oracle, shots=1024, seed=123)
    print("Вердикт deutsch_decide:", verdict)
    print("Counts deutsch_decide:", counts_dec)
    print("Число вызовов оракула в собранной схеме:",
          qc_dec.count_ops().get("U_f", 0))
    assert function_type_from_truth_table(tt) == "balanced"
    assert verdict == "сбалансированная"
    assert qc_dec.count_ops().get("U_f", 0) == 1
    print("Assert-проверки 1.1 пройдены.")

    subtitle("1.2. Редуцированное состояние кубита 0 после оракула")
    plus = np.array([[0.5, 0.5], [0.5, 0.5]], dtype=complex)
    minus = np.array([[0.5, -0.5], [-0.5, 0.5]], dtype=complex)
    rows = []
    for c in [1, 2, 3, 4]:
        o = twobit_function(c)
        qc2 = QuantumCircuit(2)
        qc2.x(1)
        qc2.h(0)
        qc2.h(1)
        qc2.compose(o, inplace=True)
        rho = partial_trace(Statevector(qc2), [1])
        rho_np = np.asarray(rho.data)
        tt2 = truth_table_from_oracle(o, 1)
        typ = function_type_from_truth_table(tt2)
        if np.allclose(rho_np, plus):
            state_name = "|+><+|"
        elif np.allclose(rho_np, minus):
            state_name = "|-><-|"
        else:
            state_name = "другое"
        rows.append([c, tt2, typ, state_name])
        print(f"Функция {c}: f={tt2}, тип={typ}, состояние кубита 0 = {state_name}")
        print(format_density_matrix(rho))
    print_table(["№", "[f(0), f(1)]", "Тип", "Состояние кубита 0"], rows)

    subtitle("1.3. Без вентиля X (целевой кубит не в |1>)")
    rows = []
    for c in [1, 2, 3, 4]:
        o = twobit_function(c)
        cnt = run_counts(deutsch_circuit(o, with_x=False, measure=True),
                         shots=1024, seed=10 + c)
        tt2 = truth_table_from_oracle(o, 1)
        answer = "1" if cnt.get("1", 0) > cnt.get("0", 0) else "0"
        rows.append([c, tt2, function_type_from_truth_table(tt2), cnt, answer])
    print_table(["№", "[f(0), f(1)]", "Истинный тип", "Counts",
                 "Ответ алгоритма"], rows)

    subtitle("1.4. Без первого H на управляющем кубите")
    rows = []
    for c in [1, 2, 3, 4]:
        o = twobit_function(c)
        cnt = run_counts(deutsch_circuit(o, first_h=False, measure=True),
                         shots=1024, seed=20 + c)
        rows.append([c, truth_table_from_oracle(o, 1),
                     function_type_from_truth_table(truth_table_from_oracle(o, 1)),
                     cnt])
    print_table(["№", "[f(0), f(1)]", "Истинный тип", "Counts"], rows)

    subtitle("1.5. deutsch_decide: 4 функции + 100 случайных")
    rows = []
    for c in [1, 2, 3, 4]:
        o = twobit_function(c)
        verdict2, qc2, cnt2 = deutsch_decide(o, shots=1024, seed=100 + c)
        rows.append([c, truth_table_from_oracle(o, 1), verdict2,
                     qc2.count_ops().get("U_f", 0)])
        assert qc2.count_ops().get("U_f", 0) == 1
    print_table(["№", "[f(0), f(1)]", "Вердикт", "Вызовов оракула"], rows)
    rng = np.random.default_rng(42)
    ok = 0
    for i in range(100):
        vals = list(map(int, rng.integers(0, 2, size=2)))
        o = oracle_from_truth_table_1bit(vals)
        verdict2, qc2, cnt2 = deutsch_decide(o, shots=1024, seed=1000 + i)
        true_type = "сбалансированная" if vals[0] != vals[1] else "постоянная"
        assert verdict2 == true_type, (i, vals, verdict2, cnt2)
        assert qc2.count_ops().get("U_f", 0) == 1
        ok += 1
    print(f"Случайных функций проверено: {ok}; все ответы совпали.")

# ЗАДАНИЕ 2

def task2_dj() -> None:
    section("ЗАДАНИЕ 2. АЛГОРИТМ ДОЙЧА–ЙОЖИ")
    n = 4
    print(f"Рабочее значение: n = {n} (вариант 8 -> 3 mod 5).")
    print("Дополнительно исследуются n = 2..7.")

    subtitle("2.1. Пять случайных оракулов dj_function(4)")
    rows = []
    for i in range(5):
        rng = np.random.default_rng(200 + i)
        o = dj_function(n, rng)
        tt = truth_table_from_oracle(o, n)
        true_type = function_type_from_truth_table(tt)
        verdict, cnt, _ = dj_answer(o, n, shots=1024, seed=300 + i)
        best_bits = max(cnt, key=cnt.get)
        match = ((true_type == "constant" and verdict == "постоянная") or
                 (true_type == "balanced" and verdict == "сбалансированная"))
        rows.append([i + 1, "".join(map(str, tt)), best_bits,
                     cnt[best_bits], verdict, true_type, match])
        assert match, (i, true_type, verdict, cnt)
    print_table(["Оракул", "f(x)", "Частый исход", "Голоса",
                 "Ответ", "Истинный тип", "Совпадение"], rows)

    subtitle("2.2. dj_from_truth_table: 50+50 функций для n=2,3,4")

    def random_truth_table(nn, kind, rng):
        if kind == "constant":
            v = int(rng.integers(0, 2))
            return [v] * (2 ** nn)
        f = [0] * (2 ** nn)
        ones = rng.choice(2 ** nn, 2 ** (nn - 1), replace=False)
        for i in ones:
            f[int(i)] = 1
        return f

    rows = []
    for nn in [2, 3, 4]:
        for kind in ["constant", "balanced"]:
            checked = 0
            for t in range(50):
                seed = 10000 + nn * 1000 + t + (0 if kind == "constant" else 500)
                rng = np.random.default_rng(seed)
                f = random_truth_table(nn, kind, rng)
                o = dj_from_truth_table(f)
                assert truth_table_from_oracle(o, nn) == f, (nn, kind, t)
                verdict, cnt, _ = dj_answer(o, nn, shots=1024, seed=seed)
                true_type = function_type_from_truth_table(f)
                assert ((true_type == "constant" and verdict == "постоянная") or
                        (true_type == "balanced" and verdict == "сбалансированная")), \
                    (nn, kind, t, verdict, cnt)
                checked += 1
            rows.append([nn, kind, checked])
    print_table(["n", "Тип функции", "Проверено"], rows)
    print("Все assert для n=2,3,4 пройдены.")

    subtitle("2.3. Функции вне обещания (n=3, 20 000 shots)")
    rows = []
    for ones in [1, 2, 3]:
        f = [1] * ones + [0] * (2 ** 3 - ones)
        o = dj_from_truth_table(f)
        cnt = run_counts(dj_circuit(o, 3), shots=20000, seed=400 + ones)
        total = sum(cnt.values())
        p0_exp = cnt.get("000", 0) / total
        s = sum((-1) ** v for v in f)
        p0_formula = (s / 2 ** 3) ** 2
        rows.append([ones, "".join(map(str, f)), cnt.get("000", 0),
                     f"{p0_exp:.5f}", f"{p0_formula:.4f}"])
        assert abs(p0_exp - p0_formula) < 0.02
    print_table(["Число единиц", "f(x)", "Исход 000",
                 "P(000) эксперимент", "P(000) формула"], rows)

    subtitle("2.4. Масштабирование, классические запросы и график")

    def p_err(nn, q):
        if q > 2 ** (nn - 1):
            return 0.0
        return 2 * comb(2 ** (nn - 1), q) / comb(2 ** nn, q)

    rows = []
    ns = list(range(2, 8))
    det, prob, quant = [], [], []
    for nn in ns:
        f = [1] * (2 ** (nn - 1)) + [0] * (2 ** (nn - 1))
        o = dj_from_truth_table(f)
        qc = dj_circuit(o, nn, measure=True)
        trans = transpile(qc, backend=AerSimulator(), optimization_level=1)
        rng = np.random.default_rng(500 + nn)
        o_rand = dj_function(nn, rng)
        tt = truth_table_from_oracle(o_rand, nn)
        true_type = function_type_from_truth_table(tt)
        verdict, cnt, _ = dj_answer(o_rand, nn, shots=1024, seed=600 + nn)
        ok = ((true_type == "constant" and verdict == "постоянная") or
              (true_type == "balanced" and verdict == "сбалансированная"))
        qmin = next(q for q in range(1, 2 ** (nn - 1) + 2)
                    if p_err(nn, q) <= 0.01)
        det.append(2 ** (nn - 1) + 1)
        prob.append(qmin)
        quant.append(1)
        rows.append([nn, qc.num_qubits, trans.depth(), trans.size(),
                     det[-1], qmin, 1, ok])
    print_table(["n", "Кубитов", "Глубина transpile", "Размер",
                 "Класс. детерм.", "Класс. вероятн. q*", "Квантовый",
                 "Корректность"], rows)

    rng = np.random.default_rng(777)
    nn, q, trials = 3, 3, 200000
    errors = 0
    for _ in range(trials):
        f = np.zeros(2 ** nn, dtype=int)
        f[rng.choice(2 ** nn, 2 ** (nn - 1), replace=False)] = 1
        vals = f[rng.choice(2 ** nn, q, replace=False)]
        if np.all(vals == vals[0]):
            errors += 1
    mc = errors / trials
    formula = p_err(3, 3)
    print(f"P_err(3,3): формула = {formula:.6f}, Монте-Карло = {mc:.6f}")
    assert abs(mc - formula) < 0.005
    plot_queries(ns, det, prob, quant)

# ЗАДАНИЕ 3

def task3_shor() -> None:
    section("ЗАДАНИЕ 3. ОПРЕДЕЛЕНИЕ ПОРЯДКА ДЛЯ N=35, a=11")
    subtitle("3.1. gcd, разложение N и порядок a")
    print("gcd(a, N) =", gcd(A, N))
    print("sympy.factorint(N) =", sympy.factorint(N))
    r_brute = next(r for r in range(1, N + 1) if pow(A, r, N) == 1)
    print("Порядок a=11 по модулю 35: r =", r_brute)
    print_table(["k", "a^k mod N"],
                [(k, pow(A, k, N)) for k in range(1, r_brute + 1)])
    print(f"phi(r)/r = {phi(r_brute)}/{r_brute} = {phi(r_brute) / r_brute:.6f}")

    subtitle("3.2. Построение схемы и проверка M_b")
    qc, b_list = build_order_circuit(N, A, M)
    print(f"n = {N_QUBITS}, m = {M}, кубитов = {qc.num_qubits}")
    print("b_k = a^(2^k) mod N:", b_list)
    print("Уникальные b:", sorted(set(b_list)))
    print("Операторы схемы:", dict(qc.count_ops()))
    print("Глубина до транспиляции:", qc.depth(), "размер:", qc.size())
    for b in sorted(set(b_list)):
        if b == 1:
            continue
        U = mod_mult_matrix(b, N)
        for x in range(N):
            assert int(np.argmax(np.abs(U[:, x]))) == (b * x) % N
        gate = mod_mult_gate(b, N)
        for x in range(N):
            test = QuantumCircuit(N_QUBITS)
            for j in range(N_QUBITS):
                if (x >> j) & 1:
                    test.x(j)
            test.append(gate, range(N_QUBITS))
            idx = int(np.argmax(np.abs(Statevector(test).data)))
            assert idx == (b * x) % N, (b, x, idx)
    print("Проверено: каждый M_b переводит |x> в |b*x mod N> для всех x < N. OK")

    subtitle("3.3. Запуск для a=11, m=12, 2000 shots")
    qc11, bs11, counts11, an11 = run_order(N, A, M, shots=SHOTS, seed=2024)
    rows = []
    for rec in an11["records"][:12]:
        rows.append([rec["bits"], rec["y"], f"{rec['theta']:.6f}",
                     f"{rec['frac'].numerator}/{rec['frac'].denominator}",
                     rec["r"], rec["count"], rec["valid"]])
    print_table(["bits", "y", "theta", "дробь", "r", "count", "засчитано"],
                rows)
    expected11 = phi(3) / 3
    print(f"Доля засчитанных: {an11['p_hat']:.6f}; phi(r)/r = {expected11:.6f}; "
          f"разность = {an11['p_hat'] - expected11:+.6f}")
    print("Распределение кандидатов r:", dict(an11["r_counter"]))
    print("Наиболее частый корректный r:", an11["best_r"])

    subtitle("3.4. Нечётный r и переход к a'=2")
    candidates = []
    for b in range(2, N):
        if gcd(b, N) != 1:
            continue
        rb = next(r for r in range(1, N) if pow(b, r, N) == 1)
        if rb % 2 == 0:
            xb = pow(b, rb // 2, N)
            if xb != N - 1:
                candidates.append([b, rb, xb, gcd(xb - 1, N), gcd(xb + 1, N)])
    print_table(["a", "r", "x=a^(r/2) mod N", "gcd(x-1,N)", "gcd(x+1,N)"],
                candidates)
    a2 = 2
    r2 = next(r for r in range(1, N) if pow(a2, r, N) == 1)
    print("Выбрано a' =", a2, ", его порядок r =", r2)
    print("phi(r)/r =", f"{phi(r2)}/{r2} =", phi(r2) / r2)
    qc2, bs2, counts2, an2 = run_order(N, a2, M, shots=SHOTS, seed=2025)
    rows = []
    for rec in an2["records"][:12]:
        rows.append([rec["bits"], rec["y"], f"{rec['theta']:.6f}",
                     f"{rec['frac'].numerator}/{rec['frac'].denominator}",
                     rec["r"], rec["count"], rec["valid"]])
    print_table(["bits", "y", "theta", "дробь", "r", "count", "засчитано"],
                rows)
    print(f"Доля засчитанных: {an2['p_hat']:.6f}; ожидание {phi(r2) / r2:.6f}")
    print("Наиболее частый корректный r:", an2["best_r"])
    x = pow(a2, r2 // 2, N)
    d1, d2 = gcd(x - 1, N), gcd(x + 1, N)
    print(f"x = 2^(r/2) mod 35 = {x}")
    print(f"d1 = gcd(x-1, 35) = {d1}")
    print(f"d2 = gcd(x+1, 35) = {d2}")
    assert sorted([d1, d2]) == [5, 7]
    print("Найдены нетривиальные множители 35 = 5 * 7.")

    subtitle("3.5. Зависимость от m")
    rows = []
    for a_try, r_true in [(2, 12), (11, 3)]:
        for mm in [N_QUBITS + 1, 2 * N_QUBITS - 1, 2 * N_QUBITS]:
            _, _, _, an = run_order(N, a_try, mm, shots=SHOTS,
                                    seed=3000 + mm + 100 * a_try)
            rows.append([a_try, r_true, mm, f"{an['p_hat']:.4f}",
                         f"{phi(r_true) / r_true:.6f}", an["best_r"]])
    print("Обязательные точки m = n+1, 2n-1, 2n:")
    print_table(["a", "r", "m", "доля успеха", "phi(r)/r", "частый r"], rows)

    sweep, sweep2 = [], []
    for mm in range(N_QUBITS, 2 * N_QUBITS + 1):
        _, _, _, an = run_order(N, 2, mm, shots=SHOTS, seed=4000 + mm)
        sweep.append([mm, an["p_hat"], an["best_r"]])
        _, _, _, an11b = run_order(N, 11, mm, shots=SHOTS, seed=5000 + mm)
        sweep2.append([mm, an11b["p_hat"], an11b["best_r"]])
    print("Полный диапазон m (эксперимент):")
    print_table(["m", "a=2", "a=11", "phi(12)/12", "phi(3)/3"],
                [[m, f"{p2:.4f}", f"{p11:.4f}", "0.333333", "0.666667"]
                 for (m, p2, _), (_, p11, _) in zip(sweep, sweep2)])

    exact_rows = []
    for a_try, r_true in [(2, 12), (11, 3)]:
        for mm in range(N_QUBITS, 2 * N_QUBITS + 1):
            p_exact, _ = exact_order_success(N, a_try, mm)
            exact_rows.append([a_try, r_true, mm, f"{p_exact:.6f}",
                               f"{phi(r_true) / r_true:.6f}",
                               f"{p_exact / (phi(r_true) / r_true):.4f}"])
    print("Точный расчёт без шума:")
    print_table(["a", "r", "m", "p_exact", "phi(r)/r", "p_exact / (phi/r)"],
                exact_rows)

    print("Минимальное m среди обязательных точек (критерий 2 sigma):")
    for a_try, r_true in [(2, 12), (11, 3)]:
        target = phi(r_true) / r_true
        sigma = sqrt(target * (1 - target) / SHOTS)
        found = None
        for mm in [N_QUBITS + 1, 2 * N_QUBITS - 1, 2 * N_QUBITS]:
            _, _, _, an = run_order(N, a_try, mm, shots=SHOTS,
                                    seed=3000 + mm + 100 * a_try)
            if abs(an["p_hat"] - target) <= 2 * sigma:
                found = mm
                break
        print(f"  a={a_try}: минимальное m = {found} "
              f"(2 sigma = {2 * sigma:.4f})")

    plot_success([m for m, _, _ in sweep], [p for _, p, _ in sweep],
                 [p for _, p, _ in sweep2], 1 / 3, 2 / 3)

# ЗАДАНИЕ 4

def task4_statistics() -> None:
    section("ЗАДАНИЕ 4. СТАТИСТИКА И ПОВТОРНЫЕ ИЗМЕРЕНИЯ")
    subtitle("4.1. Пять независимых запусков (a=2, m=12, 1024 shots)")
    ps = []
    rows = []
    for i in range(5):
        _, _, _, an = run_order(N, 2, M, shots=1024, seed=5000 + i)
        ps.append(an["p_hat"])
        rows.append([i + 1, f"{an['p_hat']:.6f}", an["best_r"]])
    print_table(["Запуск", "Доля успеха", "Частый r"], rows)
    ps = np.array(ps)
    print(f"Средняя доля: {ps.mean():.6f}")
    print(f"Стандартное отклонение (выборочное): {ps.std(ddof=1):.6f}")
    print(f"Ожидание phi(12)/12 = {1 / 3:.6f}")
    print(f"Отличие среднего от 1/3: {ps.mean() - 1 / 3:+.6f}")
    p_exact = exact_order_success(N, 2, M)[0]
    print(f"Точная вероятность при m=12: {p_exact:.6f}; "
          f"отличие среднего от неё: {ps.mean() - p_exact:+.6f}")

    subtitle("4.2. Сколько повторов нужно для 99%")
    p = 1 / 3
    T = ceil(log(0.01) / log(1 - p))
    print("p =", p, "; T =", T)
    print("P(хотя бы один успех за T):", 1 - (1 - p) ** T)
    qc_single, _ = build_order_circuit(N, 2, M)
    attempts = []
    for t in range(20):
        for k in range(1, 200):
            cnt = run_counts(qc_single, shots=1, seed=8000 + t * 1000 + k)
            bits = next(iter(cnt))
            if is_valid_order_bitstring(bits, 2, N, M):
                attempts.append(k)
                break
    print("Число попыток до первого успеха в 20 сериях:", attempts)
    print(f"Среднее: {np.mean(attempts):.2f}, максимум: {max(attempts)}")
    print("Все уложились в T =", T, ":", max(attempts) <= T)

# ЗАДАНИЕ 6

def task6_shor_factor() -> None:
    section("ЗАДАНИЕ 6. ФУНКЦИЯ shor_factor")
    res = shor_factor(N, [A, 2], m=M, shots=SHOTS, seed=6000)
    print("Результат shor_factor(35, [11, 2]):", res)
    (p, q), base_used, attempts_used = res
    print(f"p = {p}, q = {q}, p*q = {p * q}")
    print("Основание, давшее разложение:", base_used)
    print("Число испробованных оснований:", attempts_used)
    assert p * q == N
    assert 1 < p < N and 1 < q < N
    assert sorted([p, q]) == sorted(sympy.factorint(N).keys())
    src = inspect.getsource(shor_factor)
    assert "factorint" not in src
    print("Проверки p*q=N, 1<p<N, 1<q<N и совпадения с factorint пройдены.")
    print("Внутри shor_factor нет вызова factorint.")
    res_bad = shor_factor(N, [A], m=M, shots=SHOTS, seed=6000)
    print("shor_factor(35, [11]) =", res_bad)
    assert res_bad[0] is None
    print("\nОтветы на вопросы задания 6:")
    print("1. Для простого N=1009 нетривиального множителя не будет:")
    print("   у простого N только корни 1 и -1, gcd(x±1,N) тривиальны.")
    print("2. Нечётный r не даёт множителей: r/2 не целое, нельзя")
    print("   разложить a^r-1=(a^(r/2)-1)(a^(r/2)+1) на целые множители.")
    print("3. Для 2048-битного N нужно 3*2048 = 6144 логических кубита.")


def main() -> None:
    global SAVE_PLOTS
    parser = argparse.ArgumentParser(
        description="Лабораторная работа №6, вариант 8: Дойч, Дойч–Йожи, Шор."
    )
    parser.add_argument(
        "--save-plots", action="store_true",
        help="сохранить графики в папку images/ (по умолчанию не сохраняются)"
    )
    args = parser.parse_args()
    SAVE_PLOTS = args.save_plots

    t0 = time.time()
    print("Лабораторная работа №6, вариант 8")
    print(f"N={N}, a={A}, n={N_QUBITS}, m={M}")
    task1_deutsch()
    task2_dj()
    task3_shor()
    task4_statistics()
    task6_shor_factor()
    print(f"\nВсе задания выполнены. Время: {time.time() - t0:.1f} с.")


if __name__ == "__main__":
    main()

"""Оркестрация заданий 3, 4 и 6 (вариант 3: N=21, a=2)."""

from __future__ import annotations

import math
from math import gcd

import numpy as np

from .quantum_utils import print_table
from .shor import (
    assert_mod_mult_gate,
    accepted_fraction,
    brute_order,
    build_order_circuit,
    factors_from_order,
    order_outcome_table,
    parse_order_outcome,
    run_order_circuit,
    shor_factor,
    theoretical_accepted_probability,
    trial_factor,
)


def euler_phi(n: int) -> int:
    """Функция Эйлера для небольших n."""
    return sum(1 for k in range(1, n + 1) if gcd(k, n) == 1)


def run_task3(shots: int = 2000, seed: int = 12345) -> dict[str, object]:
    print("=" * 78)
    print("Задание 3. Определение порядка: N = 21, a = 2")
    print("=" * 78)

    N, a = 21, 2
    n = math.ceil(math.log2(N))
    m = 2 * n

    # 3.1. Классическая подготовка.
    print("\n3.1. Классическая проверка")
    assert gcd(a, N) == 1
    prime_factors = trial_factor(N)
    r = brute_order(a, N)
    phi = euler_phi(r)
    print(f"НОД({a}, {N}) = 1")
    print(f"Простые множители N: {prime_factors}")
    print(f"Порядок r: {a}^r ≡ 1 (mod {N}) при r = {r}")
    print(f"φ(r) = φ({r}) = {phi}; φ(r)/r = {phi}/{r} = {phi / r:.6f}")

    # 3.2. Схема QPE и проверка операторов M_b.
    print(f"\n3.2. Схема определения порядка: n={n}, m={m}")
    circuit, meta = build_order_circuit(N, a, m, measure=True)
    print(f"b_k = 2^(2^k) mod {N}: {meta['b_list']}")
    for b in sorted(set(meta["b_list"])):
        if b == 1:
            continue
        assert_mod_mult_gate(b, N)
        print(f"M_{b}: проверено для всех x < {N}")
    print(f"Кубитов в схеме: {circuit.num_qubits} (m={m} управляющих + n={n} целевых)")

    # 3.3. Запуск схемы.
    print(f"\n3.3. Запуск на AerSimulator, shots={shots}")
    counts, _, meta = run_order_circuit(N, a, m, shots=shots, seed=seed)
    rows = order_outcome_table(counts, m, N, a)
    fraction, accepted = accepted_fraction(counts, m, N, a)
    print(f"Засчитанных измерений: {accepted}/{shots} = {fraction:.6f}")
    print(f"Теоретическая доля φ(r)/r = {phi / r:.6f}")
    print("Первый локальный максимум P(y) соответствует фазе 1/6:")
    print_table(
        ("y (bin)", "y", "θ = y/2^m", "Дробь", "r", "Count", "Засчитан"),
        [
            (
                row["bits"],
                row["y"],
                f"{row['phase']:.6f}",
                f"{row['fraction'].numerator}/{row['fraction'].denominator}",
                row["r"],
                row["count"],
                "да" if row["valid"] else "нет",
            )
            for row in rows[:15]
        ],
    )

    # 3.4. Извлечение множителей.
    print("\n3.4. Извлечение множителей")
    factors = factors_from_order(a, r, N)
    assert factors["ok"], factors
    p, q = int(factors["d1"]), int(factors["d2"])
    print(f"r = {r}, x = a^(r/2) mod N = {factors['x']}")
    print(f"d1 = gcd(x-1, N) = {p}, d2 = gcd(x+1, N) = {q}")
    assert p * q == N and 1 < p < N and 1 < q < N
    print(f"Разложение: {N} = {p} * {q}")

    print("\nПроверка условий отказа на других основаниях:")
    failure_rows = []
    for other_a in (4, 5):
        if gcd(other_a, N) != 1:
            continue
        other_r = brute_order(other_a, N)
        result = factors_from_order(other_a, other_r, N)
        failure_rows.append(
            (
                other_a,
                other_r,
                result["x"],
                result["d1"],
                result["d2"],
                "OK" if result["ok"] else result["reason"],
            )
        )
    print_table(("a", "r", "x=a^(r/2)", "d1", "d2", "Причина отказа"), failure_rows)
    print("Для a=2 условия выполняются, поэтому дополнительное основание не требуется.")

    # 3.5. Зависимость от m.
    print("\n3.5. Зависимость доли засчитанных измерений от m")
    p_theory = phi / r
    m_results = []
    for m_value in (n + 1, 2 * n - 1, 2 * n):
        counts_m, _, meta_m = run_order_circuit(
            N,
            a,
            m_value,
            shots=shots,
            seed=seed + 100 * m_value,
        )
        fraction_m, accepted_m = accepted_fraction(counts_m, meta_m["m"], N, a)
        exact_m = theoretical_accepted_probability(N, a, m_value)
        sigma = math.sqrt(max(p_theory * (1.0 - p_theory), 0.0) / shots)
        sigma_exact = math.sqrt(max(exact_m * (1.0 - exact_m), 0.0) / shots)
        deviation = abs(fraction_m - p_theory)
        m_results.append(
            {
                "m": m_value,
                "fraction": fraction_m,
                "accepted": accepted_m,
                "exact": exact_m,
                "sigma": sigma,
                "sigma_exact": sigma_exact,
                "deviation": deviation,
                "deviation_exact": abs(fraction_m - exact_m),
                "within_2sigma": deviation <= 2.0 * sigma,
                "within_exact_2sigma": abs(fraction_m - exact_m) <= 2.0 * sigma_exact,
            }
        )
    print_table(
        ("m", "Доля", "Точно (кон. рег.)", "σ", "|p-φ(r)/r|", "2σ к φ/r", "2σ к точно"),
        [
            (
                row["m"],
                f"{row['fraction']:.6f}",
                f"{row['exact']:.6f}",
                f"{row['sigma']:.6f}",
                f"{row['deviation']:.6f}",
                "да" if row["within_2sigma"] else "нет",
                "да" if row["within_exact_2sigma"] else "нет",
            )
            for row in m_results
        ],
    )
    within = [row["m"] for row in m_results if row["within_2sigma"]]
    minimal_m = min(within) if within else None
    print(f"Минимальное m в пределах 2σ: {minimal_m}")

    return {
        "N": N,
        "a": a,
        "n": n,
        "m": m,
        "r": r,
        "phi": phi,
        "p_theory": p_theory,
        "circuit": circuit,
        "meta": meta,
        "counts": counts,
        "rows": rows,
        "fraction": fraction,
        "accepted": accepted,
        "factors": factors,
        "failure_rows": failure_rows,
        "m_results": m_results,
        "minimal_m": minimal_m,
    }


def run_task4(shots: int = 1024, runs: int = 5, seed: int = 2026) -> dict[str, object]:
    print("=" * 78)
    print("Задание 4. Повторные запуски и вероятность успеха")
    print("=" * 78)

    N, a = 21, 2
    n = math.ceil(math.log2(N))
    m = 2 * n
    r = brute_order(a, N)
    p_theory = euler_phi(r) / r
    p_exact = theoretical_accepted_probability(N, a, m)
    print(f"N={N}, a={a}, r={r}, p=φ(r)/r={p_theory:.6f}")
    print(f"Точная доля для конечного регистра m={m}: {p_exact:.6f}")

    rows = []
    fractions = []
    first_counts = None
    for run_index in range(runs):
        run_seed = seed + 1000 + run_index
        counts, _, meta = run_order_circuit(N, a, m, shots=shots, seed=run_seed)
        fraction, accepted = accepted_fraction(counts, m, N, a)
        fractions.append(fraction)
        rows.append((run_index + 1, run_seed, accepted, shots, f"{fraction:.6f}"))
        if first_counts is None:
            first_counts = counts
    mean = float(np.mean(fractions))
    std = float(np.std(fractions, ddof=1))
    print_table(
        ("Запуск", "Seed", "Засчитано", "Shots", "Доля"),
        rows,
    )
    print(f"Средняя доля: {mean:.6f}; стандартное отклонение: {std:.6f}")
    print(f"Сравнение с φ(r)/r = {p_theory:.6f}: |Δ| = {abs(mean - p_theory):.6f}")
    sigma_mean = math.sqrt(max(p_exact * (1.0 - p_exact), 0.0) / (shots * runs))
    print(
        f"Сравнение с точной долей {p_exact:.6f}: |Δ| = {abs(mean - p_exact):.6f}, "
        f"σ среднего = {sigma_mean:.6f}"
    )
    assert abs(mean - p_exact) <= 3.0 * sigma_mean + 1e-9, (mean, p_exact, sigma_mean)

    T = math.ceil(math.log(0.01) / math.log(1.0 - p_theory))
    print(f"\nT = ceil(ln 0.01 / ln(1-p)) = {T} для вероятности успеха >= 99%")

    # Моделирование одиночных измерений по эмпирическому распределению.
    assert first_counts is not None
    values = np.array([int(key, 2) for key in first_counts], dtype=int)
    weights = np.array([first_counts[key] for key in first_counts], dtype=float)
    weights /= weights.sum()
    rng = np.random.default_rng(seed + 999)
    repetitions = []
    for _ in range(2000):
        count = 0
        while True:
            count += 1
            y = int(rng.choice(values, p=weights))
            parsed = parse_order_outcome(y, m, N, a)
            if parsed["valid"]:
                repetitions.append(count)
                break
    repetitions_array = np.asarray(repetitions)
    print(
        f"Моделирование одиночных измерений: среднее число повторов "
        f"{repetitions_array.mean():.2f}, медиана {np.median(repetitions_array):.1f}, "
        f"максимум {repetitions_array.max()}."
    )
    print("T — консервативная оценка для гарантии 99%; отдельные измерения дешевле.")

    return {
        "rows": rows,
        "fractions": fractions,
        "mean": mean,
        "std": std,
        "p_theory": p_theory,
        "p_exact": p_exact,
        "T": T,
        "repetitions_mean": float(repetitions_array.mean()),
        "repetitions_median": float(np.median(repetitions_array)),
        "repetitions_max": int(repetitions_array.max()),
    }


def run_task6(shots: int = 2000, seed: int = 2026) -> dict[str, object]:
    print("=" * 78)
    print("Задание 6. shor_factor")
    print("=" * 78)

    result_2, base_2, attempts_2 = shor_factor(21, [2], shots=shots, seed=seed)
    print(f"shor_factor(21, [2]) = {result_2}, основание {base_2}, попыток {attempts_2}")
    assert result_2 == (3, 7)
    assert base_2 == 2 and attempts_2 == 1
    p, q = result_2
    assert p * q == 21 and 1 < p < 21 and 1 < q < 21
    assert sorted(trial_factor(21)) == [p, q]

    try:
        from sympy import factorint

        sympy_factors = sorted(
            int(prime)
            for prime, multiplicity in factorint(21).items()
            for _ in range(multiplicity)
        )
        assert sympy_factors == [p, q], (sympy_factors, (p, q))
        print(f"sympy.factorint(21) = {factorint(21)}; результат совпадает: {sympy_factors}")
    except ImportError:
        print("sympy не установлен; сверка с factorint пропущена, использован перебор.")

    result_42, base_42, attempts_42 = shor_factor(21, [4, 2], shots=shots, seed=seed)
    print(f"shor_factor(21, [4, 2]) = {result_42}, основание {base_42}, попыток {attempts_42}")
    assert result_42 == (3, 7)
    assert base_42 == 2 and attempts_42 == 2

    result_52, base_52, attempts_52 = shor_factor(21, [5, 2], shots=shots, seed=seed)
    print(f"shor_factor(21, [5, 2]) = {result_52}, основание {base_52}, попыток {attempts_52}")
    assert result_52 == (3, 7)
    assert base_52 == 2 and attempts_52 == 2

    print("\nОтветы на вопросы задания 6")
    print(
        "1. Для простого N=1009 любой порядок r даёт x=a^(r/2) mod N, "
        "поэтому gcd(x-1,N) и gcd(x+1,N) могут быть только 1 или N;"
    )
    print("   нетривиального множителя у простого числа не существует.")
    print(
        "2. При нечётном r величина r/2 не целая: разложение "
        "a^r-1=(a^(r/2)-1)(a^(r/2)+1) невозможно, gcd даёт тривиальные 1 и N."
    )
    bits = 2048
    qubits = 3 * bits
    print(
        f"3. Для N длиной {bits} бит нужно 3*ceil(log2 N) = 3*{bits} = {qubits} кубитов "
        "(без вспомогательных кубитов арифметики)."
    )

    return {
        "first": (result_2, base_2, attempts_2),
        "with_4": (result_42, base_42, attempts_42),
        "with_5": (result_52, base_52, attempts_52),
    }

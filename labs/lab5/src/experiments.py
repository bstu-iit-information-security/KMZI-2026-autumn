"""Задания 4-7: проверки Гровера и вычислительные эксперименты."""

from __future__ import annotations

import math
import random
from typing import Sequence

import numpy as np

from .grover import (
    build_grover,
    diffuser_comparison,
    first_local_max,
    marked_index,
    probabilities_for_set,
    probability_marked,
    sample_marked,
    theory_iterations,
    theta_for,
    verify_oracle,
)
from .noise import noisy_grover_probability
from .quantum_utils import print_table, probabilities_of


# Варианты 1-10 при N = 2^5.
VARIANTS = {
    1: "01010",
    2: "10101",
    3: "11001",
    4: "00110",
    5: "11100",
    6: "00011",
    7: "10010",
    8: "01101",
    9: "10110",
    10: "01001",
}


def run_task4() -> dict[str, object]:
    print("=" * 78)
    print("Задание 4. Оракул, диффузор и формула Гровера")
    print("=" * 78)

    oracle_checks = {}
    for n in (2, 3, 4, 5):
        verify_oracle(n)
        oracle_checks[n] = 1 << n
        print(f"Оракул n={n}: проверены все {1 << n} базисных состояний.")

    diffusers = {}
    for n in (2, 3, 4, 5):
        result = diffuser_comparison(n)
        assert result["verified"], result
        diffusers[n] = result
        print(
            f"Диффузор n={n}: max|U - (2|s><s|-I)| = {result['diff_plus']:.2e}, "
            f"max|U + (2|s><s|-I)| = {result['diff_minus']:.2e}, знак {result['sign']}"
        )

    n = 3
    marked = "101"
    theta = theta_for(1 << n)
    formula = {}
    for k in (1, 2):
        probability = probability_marked(build_grover(n, marked, k), marked)
        theory = math.sin((2 * k + 1) * theta) ** 2
        assert abs(probability - theory) < 1e-9, (k, probability, theory)
        formula[k] = {"probability": probability, "theory": theory}
        print(f"n=3, k={k}: P = {probability:.9f}, sin^2((2k+1)theta) = {theory:.9f}")

    print("\nЗнак минус у диффузора: H X MCZ X H = I - 2|s><s| = -(2|s><s| - I).")
    print("Глобальный знак не влияет на вероятности |amplitude|^2.")
    return {
        "oracle_checks": oracle_checks,
        "diffusers": diffusers,
        "formula": formula,
    }


def run_task5(
    shots: int = 1024,
    seed: int = 12345,
    runs: int = 20,
    shot_levels: Sequence[int] = (16, 64, 256, 1024),
) -> dict[str, object]:
    print("=" * 78)
    print("Задание 5. |w> = |1010011>, N = 2^7")
    print("=" * 78)

    n = 7
    marked = "1010011"
    N = 1 << n
    kmax = 15
    index = marked_index(marked)
    theta = theta_for(N)

    probability_arrays = [
        probabilities_of(build_grover(n, marked, k)) for k in range(kmax + 1)
    ]
    exact = [float(probabilities[index]) for probabilities in probability_arrays]
    experimental = [
        sample_marked(probabilities, marked, shots, seed + 17 * k) / shots
        for k, probabilities in enumerate(probability_arrays)
    ]
    theory = [math.sin((2 * k + 1) * theta) ** 2 for k in range(kmax + 1)]

    k_exact = int(np.argmax(exact))
    k_experimental = int(np.argmax(experimental))
    k_floor = theory_iterations(N)
    k_round = int(round(math.pi / 4.0 * math.sqrt(N)))

    print(f"N = {N}, theta = {theta:.9f}")
    print(f"k_точн = {k_exact}, k_эксп = {k_experimental}")
    print(f"floor(pi/4*sqrt(N)) = {k_floor}, round(pi/4*sqrt(N)) = {k_round}")
    print(
        f"P_точн({k_floor}) = {exact[k_floor]:.9f}, "
        f"P_точн({k_round}) = {exact[k_round]:.9f}"
    )

    print("\nP(k) около оптимума:")
    print_table(
        ("k", "P точн.", "P эксп.", "sin^2"),
        [
            (k, f"{exact[k]:.6f}", f"{experimental[k]:.6f}", f"{theory[k]:.6f}")
            for k in range(max(0, k_exact - 2), min(kmax, k_exact + 2) + 1)
        ],
    )

    levels: dict[int, float] = {}
    for shots_level in shot_levels:
        hits = 0
        for run in range(runs):
            run_seed = seed + 100000 + run * 1000 + int(shots_level)
            sampled = [
                sample_marked(probability_arrays[k], marked, shots_level, run_seed + k)
                / shots_level
                for k in range(kmax + 1)
            ]
            if int(np.argmax(sampled)) == k_exact:
                hits += 1
        levels[int(shots_level)] = hits / runs

    min_shots = None
    for shots_level in sorted(levels):
        if levels[shots_level] >= 0.9:
            min_shots = shots_level
            break

    print("\nСовпадение экспериментального оптимума с точным (20 запусков):")
    for shots_level in sorted(levels):
        print(f"shots={shots_level:5d}: доля = {levels[shots_level]:.2f}")
    print(f"Минимальное shots с долей >= 0.9: {min_shots}")

    return {
        "k": list(range(kmax + 1)),
        "exact": exact,
        "experimental": experimental,
        "theory": theory,
        "k_exact": k_exact,
        "k_experimental": k_experimental,
        "k_floor": k_floor,
        "k_round": k_round,
        "theta": theta,
        "levels": levels,
        "min_shots": min_shots,
    }


def run_task6(kmax: int = 15) -> dict[str, object]:
    print("=" * 78)
    print("Задание 6. Несколько решений, N = 2^6")
    print("=" * 78)

    n = 6
    N = 1 << n
    rows = []
    curves: dict[int, list[float]] = {}
    marked_sets: dict[int, list[int]] = {}

    for M in (1, 2, 3, 4, 8):
        rng = random.Random(2026 + M)
        indices = sorted(rng.sample(range(N), M))
        marked = [format(index, f"0{n}b") for index in indices]
        probabilities = [
            probabilities_for_set(n, marked, k) for k in range(kmax + 1)
        ]
        P = [float(sum(probabilities[k][index] for index in indices)) for k in range(kmax + 1)]
        curves[M] = P
        marked_sets[M] = indices
        k_first = first_local_max(P)
        k_theor = theory_iterations(N, M)
        k_global = int(np.argmax(P))
        rows.append(
            {
                "M": M,
                "k_theor": k_theor,
                "k_first": k_first,
                "P_first": P[k_first],
                "k_global": k_global,
                "P_global": P[k_global],
                "marked": marked,
            }
        )

    print("Случайные отмеченные состояния (seed фиксирован):")
    print_table(
        ("M", "k теор.", "k первый max", "P в нём", "k глоб. max", "P глоб."),
        [
            (row["M"], row["k_theor"], row["k_first"], f"{row['P_first']:.6f}", row["k_global"], f"{row['P_global']:.6f}")
            for row in rows
        ],
    )

    revival = [row for row in rows if row["k_global"] != row["k_first"]]
    if revival:
        print("\nСлучаи, где глобальный максимум не совпал с первым локальным:")
        for row in revival:
            print(
                f"M={row['M']}: первый max k={row['k_first']}, "
                f"глобальный max k={row['k_global']} (P={row['P_global']:.6f})"
            )
        print("После оптимума вероятность снова растёт из-за периодичности поворота.")
    else:
        print("\nНа отрезке 0..15 глобальный максимум совпал с первым локальным.")

    special = {}
    print("\nM = N/2 и M = 3N/4:")
    for M in (N // 2, 3 * N // 4):
        rng = random.Random(900 + M)
        indices = sorted(rng.sample(range(N), M))
        marked = [format(index, f"0{n}b") for index in indices]
        probabilities = [
            probabilities_for_set(n, marked, k) for k in range(kmax + 1)
        ]
        P = [float(sum(probabilities[k][index] for index in indices)) for k in range(kmax + 1)]
        P_max = max(P)
        candidates = [k for k, value in enumerate(P) if value >= P_max - 1e-9]
        k_best = min(candidates)
        special[M] = {
            "k_best": k_best,
            "P_best": P_max,
            "P": P,
            "k_theor": theory_iterations(N, M),
            "degenerate": len(candidates) > 1,
            "candidates": candidates,
        }
        print(
            f"M={M}: k_theor={theory_iterations(N, M)}, "
            f"k_best={k_best}, max P={P_max:.6f}, P(0)={P[0]:.6f}, "
            f"плато: {'да' if len(candidates) > 1 else 'нет'}"
        )

    print("\nПри M ~ N/2 усиления нет: стартовая вероятность уже около 0.5.")
    print("При M = 3N/4 стартовая вероятность 0.75, итерации Гровера не улучшают её.")
    return {
        "rows": rows,
        "curves": curves,
        "marked_sets": marked_sets,
        "revival": revival,
        "special": special,
    }


def run_task7(shots: int = 1024, seed: int = 777) -> dict[str, object]:
    print("=" * 78)
    print("Задание 7, вариант 3: N = 2^5, |w> = |11001>")
    print("=" * 78)

    n = 5
    N = 1 << n
    kmax = 15
    marked = VARIANTS[3]
    index = marked_index(marked)
    theta = theta_for(N)

    probability_arrays = [
        probabilities_of(build_grover(n, marked, k)) for k in range(kmax + 1)
    ]
    exact = [float(probabilities[index]) for probabilities in probability_arrays]
    experimental = [
        sample_marked(probabilities, marked, shots, seed + 31 * k) / shots
        for k, probabilities in enumerate(probability_arrays)
    ]
    theory = [math.sin((2 * k + 1) * theta) ** 2 for k in range(kmax + 1)]

    k_theor = theory_iterations(N)
    k_exact = int(np.argmax(exact))
    k_exp = int(np.argmax(experimental))
    print(f"Вариант 3: |w> = |{marked}>, N = {N}")
    print(f"k_теор = floor(pi/4*sqrt(N)) = {k_theor}")
    print(f"k_точн (первый максимум) = {first_local_max(exact)}, argmax = {k_exact}")
    print(f"k_эксп = {k_exp}, max P_точн = {exact[k_exact]:.9f}")

    print("\nP(k) варианта 3:")
    print_table(
        ("k", "P точн.", "P эксп.", "sin^2"),
        [
            (k, f"{exact[k]:.6f}", f"{experimental[k]:.6f}", f"{theory[k]:.6f}")
            for k in range(kmax + 1)
        ],
    )

    # Сравнение вариантов 1-10 при одном N.
    group_rows = []
    for variant, state in VARIANTS.items():
        probabilities_variant = [
            probabilities_of(build_grover(n, state, k)) for k in range(kmax + 1)
        ]
        exact_variant = [float(p[marked_index(state)]) for p in probabilities_variant]
        experimental_variant = [
            sample_marked(p, state, shots, seed + 1000 * variant + k) / shots
            for k, p in enumerate(probabilities_variant)
        ]
        group_rows.append(
            {
                "variant": variant,
                "state": state,
                "k_theor": theory_iterations(N),
                "k_exact": int(np.argmax(exact_variant)),
                "k_exp": int(np.argmax(experimental_variant)),
                "max_P": float(np.max(exact_variant)),
                "exact": exact_variant,
                "experimental": experimental_variant,
            }
        )

    print("\nГруппа N=32 (варианты 1-10):")
    print_table(
        ("Вариант", "|w>", "k теор.", "k точн.", "k эксп.", "max P точн."),
        [
            (row["variant"], row["state"], row["k_theor"], row["k_exact"], row["k_exp"], f"{row['max_P']:.6f}")
            for row in group_rows
        ],
    )
    exact_ks = sorted({row["k_exact"] for row in group_rows})
    exp_ks = sorted({row["k_exp"] for row in group_rows})
    print(f"Разброс k_точн: {exact_ks}; разброс k_эксп: {exp_ks}")
    print("При M=1 точное оптимальное k зависит только от N, не от |w>.")
    print("Различия k_эксп внутри группы объясняются конечной выборкой shots.")

    # 7.4. Шум для варианта 1.
    print("\n7.4. Шум для варианта 1 (|01010>), p2 на CX:")
    noise_curves = {}
    noise_metrics = {}
    for p2 in (0.005, 0.02):
        probabilities = []
        metrics = []
        for k in range(kmax + 1):
            probability, metric = noisy_grover_probability(
                n, VARIANTS[1], p2, k, shots=shots, seed=50000 + int(p2 * 1e6) + k
            )
            probabilities.append(probability)
            metrics.append(metric)
        k_best = int(np.argmax(probabilities))
        noise_curves[p2] = probabilities
        noise_metrics[p2] = metrics
        print(
            f"p2={p2}: max P={max(probabilities):.6f} при k={k_best}; "
            f"CX в схеме k=0: {metrics[0]['cx']}, k=15: {metrics[-1]['cx']}; "
            f"глубина k=15: {metrics[-1]['depth']}"
        )

    print("\nШум уменьшает максимум P и может сдвинуть оптимум к меньшим k:")
    print("чем больше итераций, тем глубже схема и тем больше CX, на которые действует шум.")
    return {
        "variant": 3,
        "state": marked,
        "N": N,
        "k": list(range(kmax + 1)),
        "exact": exact,
        "experimental": experimental,
        "theory": theory,
        "k_theor": k_theor,
        "k_exact": k_exact,
        "k_exp": k_exp,
        "max_P": float(np.max(exact)),
        "group": group_rows,
        "noise_curves": noise_curves,
        "noise_metrics": noise_metrics,
    }

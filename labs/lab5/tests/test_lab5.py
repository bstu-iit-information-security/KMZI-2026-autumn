"""Assert-проверки корректности схем ЛР5."""

from __future__ import annotations

import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.adders import (
    full_adder_from_half_adders,
    full_adder_5q,
    ripple_carry_adder,
    verify_full_adder_5q,
    verify_full_adder_half_adders,
    verify_ripple_carry,
)
from src.grover import (
    build_grover,
    build_oracle,
    diffuser_comparison,
    probability_marked,
    theory_iterations,
    theta_for,
    verify_oracle,
)
from src.logic_variant3 import build_variant3, verify_variant3
from src.quantum_utils import probabilities_of


def test_adders() -> None:
    assert len(verify_full_adder_5q()) == 8
    assert len(verify_full_adder_half_adders()) == 8
    assert full_adder_5q().num_qubits == 5
    assert full_adder_from_half_adders().num_qubits == 8
    for n in (2, 3, 4):
        result = verify_ripple_carry(n)
        assert result["pairs"] == 4 ** n
    assert ripple_carry_adder(4)[0].num_qubits == 17


def test_variant3() -> None:
    for optimized in (False, True):
        vc = build_variant3(optimized=optimized)
        rows = verify_variant3(vc, shots=100)
        assert len(rows) == 16
        assert all(row["status"] == "OK" for row in rows)


def test_oracle_and_diffuser() -> None:
    for n in (2, 3, 4, 5):
        verify_oracle(n)
        result = diffuser_comparison(n)
        assert result["verified"], result


def test_grover_formula() -> None:
    n = 3
    marked = "101"
    theta = theta_for(1 << n)
    for k in (1, 2):
        probability = probability_marked(build_grover(n, marked, k), marked)
        theory = math.sin((2 * k + 1) * theta) ** 2
        assert abs(probability - theory) < 1e-9, (k, probability, theory)


def test_task5_exact_formula() -> None:
    n = 7
    marked = "1010011"
    theta = theta_for(1 << n)
    for k in range(4):
        probability = probability_marked(build_grover(n, marked, k), marked)
        theory = math.sin((2 * k + 1) * theta) ** 2
        assert abs(probability - theory) < 1e-9, (k, probability, theory)


def test_theory_iterations() -> None:
    assert theory_iterations(32) == 4
    assert theory_iterations(128) == 8


def main() -> None:
    test_adders()
    print("adders: OK")
    test_variant3()
    print("variant3: OK")
    test_oracle_and_diffuser()
    print("oracle/diffuser: OK")
    test_grover_formula()
    print("grover formula: OK")
    test_task5_exact_formula()
    print("task5 exact formula: OK")
    test_theory_iterations()
    print("theory iterations: OK")
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()

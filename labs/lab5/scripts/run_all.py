"""Полный прогон заданий ЛР5 без notebook."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.adders import run_task1
from src.experiments import run_task4, run_task5, run_task6, run_task7
from src.logic_variant3 import run_task2
from src.noise import run_task3


def main() -> None:
    run_task1()
    print()
    run_task2()
    print()
    run_task3()
    print()
    run_task4()
    print()
    run_task5()
    print()
    run_task6()
    print()
    run_task7()


if __name__ == "__main__":
    main()

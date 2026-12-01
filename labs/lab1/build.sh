#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cmake -S . -B build
cmake --build build -j
echo "OK: ./build/lab1  and  ./build/lab1_tests"

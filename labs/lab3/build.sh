#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
CXX="${CXX:-g++}" cmake -S . -B build
cmake --build build -j
echo "OK: ./build/lab3  and  ./build/lab3_tests"

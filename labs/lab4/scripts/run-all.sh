#!/usr/bin/env bash
# Полный прогон ЛР №4, вариант 3.
# Внимание: шаг 1 создаёт новый CA. Если нужно сохранить текущий стенд,
# не запускайте run-all.sh, а выполняйте шаги по отдельности.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LAB_DIR="${LAB_DIR:-$HOME/lab4}"

echo "### Шаг 1: CA и сертификаты"
bash "$SCRIPT_DIR/01-setup-ca.sh"

echo
echo "### Шаг 2: проверка цепочки"
bash "$SCRIPT_DIR/02-check-chain.sh"

echo
echo "### Шаг 3: nginx TLS 1.3"
bash "$SCRIPT_DIR/03-nginx.sh"

echo
echo "### Шаг 4: захват рукопожатия"
bash "$SCRIPT_DIR/04-capture.sh"

echo
echo "### Шаг 5: CRL"
bash "$SCRIPT_DIR/05-crl.sh"

echo
echo "Готово. Отчёт: labs/lab4/report.md"

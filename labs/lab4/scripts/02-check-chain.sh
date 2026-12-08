#!/usr/bin/env bash
# Шаг 2: проверка цепочки, полей X.509 и негативные проверки.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"
cd "$LAB_DIR"
mkdir -p logs
LOG="$LAB_DIR/logs/02-check-chain.log"
exec > >(tee "$LOG") 2>&1

echo "== Полная цепочка =="
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt

echo
echo "== Неполная цепочка (негативный тест) =="
set +e
openssl verify -CAfile root/root.crt server/server.crt
rc=$?
set -e
echo "rc=$rc (ожидается 2: unable to get local issuer certificate)"

echo
echo "== Просроченный сертификат через 400 дней (негативный тест) =="
T=$(date -d '+400 days' +%s)
echo "attime=$T ($(date -d "@$T" -u))"
set +e
openssl verify -attime "$T" \
    -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
rc=$?
set -e
echo "rc=$rc (ожидается 2: certificate has expired)"

echo
echo "== Поля корневого сертификата =="
openssl x509 -in root/root.crt -noout -text | \
    grep -E -A2 'Signature Algorithm|Public Key Algorithm|Basic Constraints|Key Usage|Subject Key Identifier|Authority Key Identifier'

echo
echo "== Поля промежуточного сертификата =="
openssl x509 -in inter/inter.crt -noout -text | \
    grep -E -A2 'Signature Algorithm|Public Key Algorithm|Basic Constraints|Key Usage|Subject Key Identifier|Authority Key Identifier'

echo
echo "== Поля серверного сертификата =="
openssl x509 -in server/server.crt -noout -text | \
    grep -E -A2 'Signature Algorithm|Public Key Algorithm|Basic Constraints|Key Usage|Extended Key Usage|Subject Alternative Name|Subject Key Identifier|Authority Key Identifier'

echo
echo "== Subject/issuer/serial серверного сертификата =="
openssl x509 -in server/server.crt -noout -subject -issuer -serial

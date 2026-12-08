#!/usr/bin/env bash
# Шаг 5: задание варианта 3 — отзыв тестового листа через CRL.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"
PORT="${PORT:-8443}"
CRL_PORT="${CRL_PORT:-8453}"
cd "$LAB_DIR"
mkdir -p logs

[[ -f inter/ca.cnf ]] || {
    echo "Нет $LAB_DIR/inter/ca.cnf. Сначала выполните scripts/01-setup-ca.sh" >&2
    exit 1
}

echo "== Выпуск тестового листа revoked.crt =="
openssl genpkey -algorithm ED25519 -out server/revoked.key
chmod 600 server/revoked.key
openssl req -new -key server/revoked.key \
    -subj '/C=BY/O=Lab PKI/CN=localhost' -out server/revoked.csr
openssl ca -config inter/ca.cnf -batch \
    -in server/revoked.csr -extfile server/server.ext -notext \
    -out server/revoked.crt
chmod 644 server/revoked.crt server/revoked.csr

echo
echo "== До отзыва =="
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt

echo
echo "== Отзыв и CRL промежуточного CA =="
openssl ca -config inter/ca.cnf -revoke server/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/crl.pem
chmod 644 inter/crl.pem

echo
echo "== CRL =="
openssl crl -in inter/crl.pem -noout -text

echo
echo "== index.txt =="
cat inter/index.txt

echo
echo "== Проверка отозванного листа (негативный тест) =="
set +e
openssl verify -crl_check -CRLfile inter/crl.pem \
    -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt
rc=$?
set -e
echo "rc=$rc (ожидается 2: certificate revoked)"
[[ "$rc" -eq 2 ]] || { echo "ОШИБКА: ожидался rc=2" >&2; exit 1; }

echo
echo "== Проверка рабочего листа =="
openssl verify -crl_check -CRLfile inter/crl.pem \
    -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt

echo
echo "== CRL корневого CA (для CRL_CHECK_ALL в curl) =="
touch root/index.txt
echo 1000 > root/serial
echo 01 > root/crlnumber
cat > root/ca.cnf <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $LAB_DIR/root
database         = \$dir/index.txt
new_certs_dir    = \$dir
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
certificate      = \$dir/root.crt
private_key      = \$dir/root.key
default_md       = sha384
default_crl_days = 30
policy           = policy_any

[ policy_any ]
commonName       = supplied
EOF

openssl ca -config root/ca.cnf -gencrl -out root/crl.pem
chmod 644 root/crl.pem
cat inter/crl.pem root/crl.pem > inter/crl-bundle.pem
chmod 644 inter/crl-bundle.pem

echo
echo "== verify -crl_check_all: рабочий лист =="
openssl verify -crl_check_all -CRLfile inter/crl-bundle.pem \
    -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt

echo
echo "== verify -crl_check_all: отозванный лист (негативный тест) =="
set +e
openssl verify -crl_check_all -CRLfile inter/crl-bundle.pem \
    -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt
rc=$?
set -e
echo "rc=$rc (ожидается 2: certificate revoked)"
[[ "$rc" -eq 2 ]] || { echo "ОШИБКА: ожидался rc=2" >&2; exit 1; }

echo
echo "== curl --crlfile без CRL корня (негативный тест) =="
set +e
curl -sS --noproxy '*' --cacert root/root.crt --crlfile inter/crl.pem \
    "https://localhost:$PORT/"
rc=$?
set -e
echo "rc=$rc (ожидается 60: unable to get certificate CRL)"

echo
echo "== curl --crlfile с полным bundle: рабочий nginx =="
if curl -sS --noproxy '*' --cacert root/root.crt \
    --crlfile inter/crl-bundle.pem "https://localhost:$PORT/" >/dev/null 2>&1; then
    echo "OK: рабочий сертификат прошёл проверку с CRL"
else
    echo "ПРЕДУПРЕЖДЕНИЕ: nginx на порту $PORT не запущен или проверка не прошла" >&2
    echo "Запустите scripts/03-nginx.sh, затем повторите шаг 5." >&2
fi

echo
echo "== Отозванный лист через openssl s_server:$CRL_PORT (негативный тест) =="
if ss -ltn "sport = :$CRL_PORT" | grep -q LISTEN; then
    echo "Порт $CRL_PORT занят. Задайте CRL_PORT=... и повторите." >&2
    exit 1
fi

openssl s_server -accept "$CRL_PORT" \
    -cert server/revoked.crt -key server/revoked.key \
    -cert_chain inter/inter.crt \
    -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 \
    -groups X25519 -www > logs/s_server-revoked.log 2>&1 &
SPID=$!
trap 'kill "$SPID" 2>/dev/null || true' EXIT
sleep 1

set +e
curl -sS --noproxy '*' --cacert root/root.crt \
    --crlfile inter/crl-bundle.pem "https://localhost:$CRL_PORT/"
rc=$?
set -e
echo "rc=$rc (ожидается 60: certificate revoked)"
[[ "$rc" -eq 60 ]] || { echo "ОШИБКА: ожидался rc=60" >&2; exit 1; }

kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true

echo
echo "Задание варианта 3 выполнено: CRL отзывает тестовый лист, curl получает certificate revoked."

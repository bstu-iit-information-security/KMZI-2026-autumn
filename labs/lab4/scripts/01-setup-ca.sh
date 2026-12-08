#!/usr/bin/env bash
# Лабораторная работа №4, вариант 3.
# Шаг 1: корневой CA (ECDSA P-384), промежуточный CA (ECDSA P-384),
# серверный сертификат (Ed25519) с SAN localhost/127.0.0.1.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="$(cd "$SCRIPT_DIR/../configs" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"

[[ -n "$LAB_DIR" && "$LAB_DIR" != "/" ]] || {
    echo "Некорректный LAB_DIR: '$LAB_DIR'" >&2
    exit 1
}

if [[ -e "$LAB_DIR/root/root.crt" && "${FORCE:-0}" != "1" ]]; then
    echo "CA уже существует в $LAB_DIR." >&2
    echo "Для перегенерации: FORCE=1 bash $0" >&2
    exit 1
fi

if [[ "${FORCE:-0}" == "1" ]]; then
    rm -rf "$LAB_DIR/root" "$LAB_DIR/inter" "$LAB_DIR/server"
    rm -f "$LAB_DIR/client/handshake.pcap" "$LAB_DIR/client/keys.log"
fi

mkdir -p "$LAB_DIR"/{root,inter,server,client,logs}
cd "$LAB_DIR"
umask 077

echo "== Корневой CA (ECDSA P-384) =="
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root/root.key
chmod 600 root/root.key
openssl req -new -x509 -key root/root.key -sha384 -days 3650 \
    -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -out root/root.crt
chmod 644 root/root.crt

echo "== Промежуточный CA (ECDSA P-384, pathlen:0) =="
cp "$CONFIG_DIR/inter.ext" inter/inter.ext
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out inter/inter.key
chmod 600 inter/inter.key
openssl req -new -key inter/inter.key \
    -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' \
    -out inter/inter.csr
openssl x509 -req -in inter/inter.csr \
    -CA root/root.crt -CAkey root/root.key -CAcreateserial \
    -sha384 -days 1825 -extfile inter/inter.ext -out inter/inter.crt
chmod 644 inter/inter.crt

echo "== База промежуточного CA =="
touch inter/index.txt
echo 01 > inter/crlnumber
echo 1000 > inter/serial

cat > inter/ca.cnf <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $LAB_DIR/inter
database         = \$dir/index.txt
new_certs_dir    = \$dir
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
certificate      = \$dir/inter.crt
private_key      = \$dir/inter.key
default_md       = sha384
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any

[ policy_any ]
commonName       = supplied
EOF

echo "== База корневого CA (для CRL промежуточного сертификата) =="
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

echo "== Серверный сертификат (Ed25519, SAN localhost/127.0.0.1) =="
cp "$CONFIG_DIR/server.ext" server/server.ext
openssl genpkey -algorithm ED25519 -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key \
    -subj '/C=BY/O=Lab PKI/CN=localhost' \
    -out server/server.csr
openssl ca -config inter/ca.cnf -batch \
    -in server/server.csr -extfile server/server.ext -notext \
    -out server/server.crt
chmod 644 server/server.crt server/server.csr

cat server/server.crt inter/inter.crt > server/fullchain.pem
chmod 644 server/fullchain.pem

echo
echo "== Проверка цепочки =="
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt

echo
echo "Готово. Каталог: $LAB_DIR"
echo "Сертификат сервера: $LAB_DIR/server/fullchain.pem"
echo "Ключ сервера:       $LAB_DIR/server/server.key"

#!/usr/bin/env bash
# ЛР4 вариант 10: CA (ECDSA P-384) + server (RSA-2048) + TLS1.3
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"
CFG="$ROOT_DIR/configs"

echo "== lab4 v10 setup -> $LAB_DIR =="
rm -rf "$LAB_DIR"
mkdir -p "$LAB_DIR"/{root,inter,server,client}
cd "$LAB_DIR"

# 1. корневой CA: ECDSA P-384
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -out root/root.key
chmod 600 root/root.key
openssl req -new -x509 -key root/root.key -sha384 -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt

# 2. промежуточный CA: ECDSA P-384, pathlen:0
cp "$CFG/inter.ext" inter/inter.ext
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -out inter/inter.key
chmod 600 inter/inter.key
openssl req -new -key inter/inter.key \
  -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' \
  -out inter/inter.csr
openssl x509 -req -in inter/inter.csr \
  -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -sha384 -days 1825 -extfile inter/inter.ext -out inter/inter.crt

# 3. база openssl ca
touch inter/index.txt
echo 01 > inter/crlnumber
echo 1000 > inter/serial
sed "s|__INTER_DIR__|$LAB_DIR/inter|g" "$CFG/ca.cnf.in" > inter/ca.cnf

# 4. серверный сертификат: RSA-2048, SAN localhost
cp "$CFG/server.ext" server/server.ext
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key \
  -subj '/C=BY/O=Lab PKI/CN=localhost' \
  -out server/server.csr
openssl ca -config inter/ca.cnf -batch \
  -in server/server.csr -extfile server/server.ext -notext \
  -out server/server.crt
cat server/server.crt inter/inter.crt > server/fullchain.pem

# 5. лист только с clientAuth (задача варианта 10)
cp "$CFG/eku_client_only.ext" server/eku_client_only.ext
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out server/bad_eku.key
chmod 600 server/bad_eku.key
openssl req -new -key server/bad_eku.key \
  -subj '/C=BY/O=Lab PKI/CN=localhost-eku' \
  -out server/bad_eku.csr
openssl ca -config inter/ca.cnf -batch \
  -in server/bad_eku.csr -extfile server/eku_client_only.ext -notext \
  -out server/bad_eku.crt

# 6. конфиг nginx
sed "s|__LAB_DIR__|$LAB_DIR|g" "$CFG/lab4.conf.in" > server/lab4.conf

echo
echo "готово: $LAB_DIR"
echo "nginx: sudo cp $LAB_DIR/server/lab4.conf /etc/nginx/conf.d/lab4.conf"
echo "       sudo nginx -t && sudo systemctl restart nginx"
echo "проверки: LAB_DIR=$LAB_DIR $ROOT_DIR/check.sh"

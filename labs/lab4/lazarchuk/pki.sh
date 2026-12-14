#!/usr/bin/env bash
# Вариант 5: корень, промежуточный CA и сервер на RSA-2048
set -euo pipefail
LAB=${LAB:-$HOME/lab4}
[ -e "$LAB/root/root.key" ] && { echo "$LAB уже содержит PKI, удалите каталог для перевыпуска"; exit 1; }
mkdir -p "$LAB"/{root,inter,server,client}; cd "$LAB"
key() { openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1" 2>/dev/null; chmod 600 "$1"; }

# 1. Корневой CA
key root/root.key
openssl req -new -x509 -key root/root.key -sha256 -days 3650 -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' -out root/root.crt

# 2. Промежуточный CA
cat > inter/inter.ext <<'X'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
X
key inter/inter.key
openssl req -new -key inter/inter.key -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' -out inter/inter.csr
openssl x509 -req -in inter/inter.csr -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -sha256 -days 1825 -extfile inter/inter.ext -out inter/inter.crt

# 3. База промежуточного CA
touch inter/index.txt; echo 01 > inter/crlnumber; echo 1000 > inter/serial
cat > inter/ca.cnf <<X
[ ca ]
default_ca = CA_default
[ CA_default ]
dir              = $LAB/inter
database         = \$dir/index.txt
new_certs_dir    = \$dir
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
certificate      = \$dir/inter.crt
private_key      = \$dir/inter.key
default_md       = sha256
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any
[ policy_any ]
commonName       = supplied
X

# 4. Листовые сертификаты: issue <имя> <CN> <SAN>
issue() {
  cat > server/$1.ext <<X
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=$3
X
  key server/$1.key
  openssl req -new -key server/$1.key -subj "/C=BY/O=Lab PKI/CN=$2" -out server/$1.csr
  openssl ca -config inter/ca.cnf -batch -in server/$1.csr -extfile server/$1.ext -notext -out server/$1.crt
}
issue server  localhost 'DNS:localhost,IP:127.0.0.1'
issue revoked localhost 'DNS:localhost'          # для проверки отзыва
issue cnonly  localhost 'DNS:other.lab.local'    # задача варианта: имя есть только в CN
cat server/server.crt inter/inter.crt > server/fullchain.pem

# Отзыв тестового листа и выпуск CRL
openssl ca -config inter/ca.cnf -revoke server/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/inter.crl

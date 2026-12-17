#!/usr/bin/env bash
# Лабораторная работа №4. Вариант 13: PKI, HTTPS/TLS 1.3 и HelloRetryRequest.
set -euo pipefail

BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB="${LAB_DIR:-$HOME/lab4}"
PORT="${PORT:-8443}"
HRR_PORT="${HRR_PORT:-8453}"
LOG="$BASE/result.txt"

exec > >(tee "$LOG") 2>&1

need() { command -v "$1" >/dev/null 2>&1 || { echo "НЕТ: $1" >&2; exit 1; }; }
need openssl
need curl
need nginx
need tcpdump
need tshark

echo "==> [0] Подготовка каталогов: $LAB"
rm -rf "$LAB"
mkdir -p "$LAB"/{root,inter,server,client,test}
cd "$LAB"

echo "==> [1] Корневой CA (Ed25519)"
openssl genpkey -algorithm ED25519 -out root/root.key
chmod 600 root/root.key
openssl req -new -x509 -key root/root.key -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt
openssl x509 -in root/root.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in root/root.crt -noout -text | grep -E 'Public Key Algorithm|Signature Algorithm' | head -2

echo "==> [2] Промежуточный CA (Ed25519, pathlen:0)"
cat > inter/inter.ext <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
openssl genpkey -algorithm ED25519 -out inter/inter.key
chmod 600 inter/inter.key
openssl req -new -key inter/inter.key \
  -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' -out inter/inter.csr
openssl x509 -req -in inter/inter.csr \
  -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -days 1825 -extfile inter/inter.ext -out inter/inter.crt
openssl x509 -in inter/inter.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in inter/inter.crt -noout -text | grep -E 'Public Key Algorithm|Signature Algorithm' | head -2

echo "==> [3] База промежуточного CA"
touch inter/index.txt
echo 01 > inter/crlnumber
echo 1000 > inter/serial
cat > inter/ca.cnf <<EOF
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
default_md       = NULL
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any
[ policy_any ]
commonName       = supplied
EOF

echo "==> [4] Серверный сертификат (ECDSA P-256, SAN=localhost,127.0.0.1)"
cat > server/server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key \
  -subj '/C=BY/O=Lab PKI/CN=localhost' -out server/server.csr
openssl ca -config inter/ca.cnf -batch -in server/server.csr \
  -extfile server/server.ext -notext -out server/server.crt
cat server/server.crt inter/inter.crt > server/fullchain.pem

echo "==> [5] Проверка цепочки"
echo "--- ожидаемо OK ---"
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
echo "--- ожидаемо FAIL (без промежуточного) ---"
openssl verify -CAfile root/root.crt server/server.crt || true
echo "--- расширения листа ---"
openssl x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints
echo "--- алгоритм подписи листа (Ed25519 от промежуточного CA) ---"
openssl x509 -in server/server.crt -noout -text | grep -E 'Signature Algorithm|Public Key Algorithm' | head -4

echo "==> [6] nginx: TLS 1.3, TLS_AES_128_GCM_SHA256, X25519"
NGINX_CONF=/etc/nginx/conf.d/lab4.conf
sudo tee "$NGINX_CONF" >/dev/null <<EOF
server {
    listen $PORT ssl;
    server_name localhost;
    ssl_certificate     $LAB/server/fullchain.pem;
    ssl_certificate_key $LAB/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok\n'; }
}
EOF
sudo nginx -t
sudo systemctl restart nginx

echo "==> [7] curl (ожидаемо 200 + tls13 ok)"
curl -sS --cacert root/root.crt "https://localhost:$PORT/"
echo
echo "--- негативные тесты ---"
curl https://localhost:$PORT/ || true
curl --cacert root/root.crt https://127.0.0.2:$PORT/ || true
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/other.key
openssl req -new -x509 -key /tmp/other.key -subj '/CN=Other Root' -days 1 -out /tmp/other.crt
curl --cacert /tmp/other.crt "https://localhost:$PORT/" || true
( sleep 1 ) | openssl s_client -connect localhost:$PORT -tls1_2 -CAfile root/root.crt 2>&1 \
  | grep -E 'alert|Protocol' || true

echo "--- истёкший сертификат (attime +400 дней) ---"
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -attime "$(date -d '+400 days' +%s)" server/server.crt || true

echo "--- отзыв через CRL ---"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out test/revoked.key
chmod 600 test/revoked.key
openssl req -new -key test/revoked.key -subj '/CN=revoked.lab.local' -out test/revoked.csr
cat > test/revoked.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:revoked.lab.local
EOF
openssl ca -config inter/ca.cnf -batch -in test/revoked.csr \
  -extfile test/revoked.ext -notext -out test/revoked.crt
openssl ca -config inter/ca.cnf -revoke test/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/crl.pem
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -crl_check -CRLfile inter/crl.pem test/revoked.crt || true

echo "==> [8] Захват рукопожатия + журнал ключей"
cd "$LAB/client"
sudo tcpdump -i lo -w handshake.pcap "tcp port $PORT" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 1
SSLKEYLOGFILE="$LAB/client/keys.log" curl -sS --cacert ../root/root.crt \
  "https://localhost:$PORT/" >/dev/null
sleep 1
sudo kill "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
sudo chown "$(whoami)" handshake.pcap keys.log 2>/dev/null || true
echo "Метки в keys.log:"
cut -d' ' -f1 keys.log | sort -u

echo "==> [9] tshark"
echo "--- Без ключей ---"
tshark -r handshake.pcap -Y 'tls.handshake.type' -T fields \
  -e frame.number -e tls.record.content_type -e tls.handshake.type
echo "--- С ключами ---"
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y tls.handshake -T fields \
  -e frame.number -e tls.handshake.type
echo "--- Cipher / group ---"
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 2' \
  -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group
echo "--- SNI ---"
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 1' \
  -T fields -e tls.handshake.extensions_server_name
echo "--- SAN из Certificate ---"
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 11' -V \
  | grep -E 'dNSName|iPAddress' || true
echo "--- CertificateVerify sig alg ---"
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 15' \
  -T fields -e tls.handshake.sig_hash_alg

echo "==> [10] Вариант 13: HelloRetryRequest (клиент P-256, сервер X25519)"
cd "$LAB"

echo "=== Обычное рукопожатие (клиент X25519, сервер X25519) ==="
( sleep 4 ) | openssl s_server -accept $HRR_PORT \
  -cert server/server.crt -key server/server.key \
  -cert_chain inter/inter.crt \
  -tls1_3 -groups X25519 \
  -ciphersuites TLS_AES_128_GCM_SHA256 -www >/dev/null 2>&1 &
SS_PID=$!
sleep 1

cd "$LAB/client"
sudo tcpdump -i lo -w normal.pcap "tcp port $HRR_PORT" >/dev/null 2>&1 &
TD_PID=$!
sleep 1
( sleep 1 ) | openssl s_client -connect localhost:$HRR_PORT \
  -servername localhost -CAfile ../root/root.crt \
  -tls1_3 -groups X25519 \
  -keylogfile normal_keys.log -brief 2>&1 | tee normal_client.log || true
sleep 1
sudo kill "$TD_PID" 2>/dev/null || true
wait "$TD_PID" 2>/dev/null || true
sudo chown "$(whoami)" normal.pcap normal_keys.log normal_client.log 2>/dev/null || true
kill "$SS_PID" 2>/dev/null || true
wait "$SS_PID" 2>/dev/null || true

echo "--- Обычное: итог ---"
grep -E 'Server Temp Key|Protocol|Ciphersuite|Verification' normal_client.log || true
NORMAL_CH=$(tshark -r normal.pcap -Y 'tls.handshake.type == 1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
NORMAL_SH=$(tshark -r normal.pcap -Y 'tls.handshake.type == 2' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
echo "Обычное: ClientHello=$NORMAL_CH, ServerHello=$NORMAL_SH"

echo "=== HRR: клиент P-256, сервер X25519 ==="
cd "$LAB"
( sleep 4 ) | openssl s_server -accept $HRR_PORT \
  -cert server/server.crt -key server/server.key \
  -cert_chain inter/inter.crt \
  -tls1_3 -groups X25519 \
  -ciphersuites TLS_AES_128_GCM_SHA256 -www >/dev/null 2>&1 &
SS_PID=$!
sleep 1

cd "$LAB/client"
sudo tcpdump -i lo -w hrr.pcap "tcp port $HRR_PORT" >/dev/null 2>&1 &
TD_PID=$!
sleep 1
( sleep 1 ) | openssl s_client -connect localhost:$HRR_PORT \
  -servername localhost -CAfile ../root/root.crt \
  -tls1_3 -groups P-256 \
  -keylogfile hrr_keys.log -brief 2>&1 | tee hrr_client.log || true
sleep 1
sudo kill "$TD_PID" 2>/dev/null || true
wait "$TD_PID" 2>/dev/null || true
sudo chown "$(whoami)" hrr.pcap hrr_keys.log hrr_client.log 2>/dev/null || true
kill "$SS_PID" 2>/dev/null || true
wait "$SS_PID" 2>/dev/null || true

echo "--- HRR: итог ---"
grep -E 'Server Temp Key|Protocol|Ciphersuite|Verification' hrr_client.log || true
HRR_CH=$(tshark -r hrr.pcap -Y 'tls.handshake.type == 1' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
HRR_SH=$(tshark -r hrr.pcap -Y 'tls.handshake.type == 2' -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
echo "HRR: ClientHello=$HRR_CH, ServerHello=$HRR_SH"

echo "--- HRR: ServerHello'ы (первый — HelloRetryRequest) ---"
tshark -r hrr.pcap -Y 'tls.handshake.type == 2' \
  -T fields -e frame.number -e tls.handshake.ciphersuite \
  -e tls.handshake.extensions_key_share_group \
  -e tls.handshake.random 2>/dev/null || true

echo "--- HRR: ClientHello key_share (первый P-256, второй X25519) ---"
tshark -r hrr.pcap -Y 'tls.handshake.type == 1' -V 2>/dev/null \
  | grep -E 'Key Share|Group:|key_exchange' | head -20 || true

echo "--- HRR: сообщения с ключами ---"
tshark -r hrr.pcap -o tls.keylog_file:hrr_keys.log -Y tls.handshake \
  -T fields -e frame.number -e tls.handshake.type 2>/dev/null || true

echo "==> [11] Структура серверного сертификата"
openssl x509 -in "$LAB/server/server.crt" -noout -text

echo "==> Готово. Результат сохранён в $LOG"
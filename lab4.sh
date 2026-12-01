#!/usr/bin/env bash

set -euo pipefail

LAB="$HOME/lab4"
USER_NAME="$(whoami)"
PORT=8443
HRR_PORT=8453
CTRL_PORT=8454

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "НЕТ: $1 — установи: sudo apt install -y $2"; exit 1; }; }
need openssl  openssl
need nginx    nginx-light
need curl     curl
need tcpdump  tcpdump
need tshark   tshark

tsh() { tshark "$@" 2>/dev/null; }

echo "==> [0] Подготовка каталогов"
rm -rf "$LAB"
mkdir -p "$LAB"/{root,inter,server,client,logs,test}
cd "$LAB"

if [ "$(id -u)" -eq 0 ]; then
  chmod 755 "$HOME" "$LAB" "$LAB/server" 2>/dev/null || true
fi

echo "==> [1] Корневой CA (ECDSA P-384)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root/root.key
chmod 600 root/root.key

openssl req -new -x509 -key root/root.key -sha256 -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt

openssl x509 -in root/root.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in root/root.crt -noout -text \
  | grep -E 'Public Key Algorithm|ASN1 OID|NIST CURVE'

echo "==> [2] Промежуточный CA (ECDSA P-384, pathlen:0)"
cat > inter/inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out inter/inter.key
chmod 600 inter/inter.key

openssl req -new -key inter/inter.key \
  -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' \
  -out inter/inter.csr

openssl x509 -req -in inter/inter.csr \
  -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -sha256 -days 1825 -extfile inter/inter.ext \
  -out inter/inter.crt

openssl x509 -in inter/inter.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in inter/inter.crt -noout -text \
  | grep -E 'Public Key Algorithm|ASN1 OID|NIST CURVE'

echo "==> [3] База промежуточного CA (index.txt, serial, crlnumber)"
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
default_md       = sha256
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any

[ policy_any ]
commonName       = supplied
EOF

echo "==> [4] Серверный сертификат (P-256, SAN=localhost,127.0.0.1)"
cat > server/server.ext <<'EOF'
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
  -subj '/C=BY/O=Lab PKI/CN=localhost' \
  -out server/server.csr

openssl ca -config inter/ca.cnf -batch \
  -in server/server.csr -extfile server/server.ext \
  -notext -out server/server.crt

cat server/server.crt inter/inter.crt > server/fullchain.pem

echo "==> [5] Проверка цепочки"
echo "--- ожидаемо OK ---"
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
echo "--- ожидаемо FAIL (без промежуточного) ---"
openssl verify -CAfile root/root.crt server/server.crt || true
echo "--- расширения листа ---"
openssl x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints

echo "==> [5b] Отзыв тестового листа и CRL"
sed 's/DNS:localhost,IP:127.0.0.1/DNS:revoked.lab.local/' server/server.ext > server/revoked.ext
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server/revoked.key
chmod 600 server/revoked.key
openssl req -new -key server/revoked.key \
  -subj '/C=BY/O=Lab PKI/CN=revoked.lab.local' -out server/revoked.csr
openssl ca -config inter/ca.cnf -batch \
  -in server/revoked.csr -extfile server/revoked.ext \
  -notext -out server/revoked.crt
openssl ca -config inter/ca.cnf -revoke server/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/inter.crl

echo "--- CRL (фрагмент) ---"
openssl crl -in inter/inter.crl -noout -text | head -20 || true
echo "--- живой серверный лист ---"
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -crl_check -CRLfile inter/inter.crl server/server.crt
echo "--- отозванный лист (ожидаемо revoked) ---"
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -crl_check -CRLfile inter/inter.crl server/revoked.crt || true

echo "==> [6] nginx: TLS 1.3, TLS_AES_256_GCM_SHA384, P-384"
NGINX_CONF=/etc/nginx/conf.d/lab4.conf
$SUDO tee "$NGINX_CONF" >/dev/null <<EOF
server {
    listen $PORT ssl;
    server_name localhost;
    ssl_certificate     $LAB/server/fullchain.pem;
    ssl_certificate_key $LAB/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve P-384;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}
EOF

$SUDO nginx -t
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  $SUDO systemctl restart nginx
else
  $SUDO nginx -s stop 2>/dev/null || true
  sleep 1
  $SUDO nginx
fi

echo "==> [7] curl (ожидаемо 200 + tls13 ok)"
curl -sS --cacert root/root.crt "https://localhost:$PORT/"
echo
echo "--- Негативные тесты (ожидаемо ошибки) ---"
curl -sS "https://localhost:$PORT/" || true
curl -sS --cacert root/root.crt "https://127.0.0.2:$PORT/" || true
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/other.key
openssl req -new -x509 -key /tmp/other.key -subj '/CN=Other Root' -days 1 -out /tmp/other.crt
curl -sS --cacert /tmp/other.crt "https://localhost:$PORT/" || true
( sleep 1 ) | openssl s_client -connect "localhost:$PORT" -tls1_2 -CAfile root/root.crt 2>&1 \
  | grep -E 'alert|Protocol' || true

echo "==> [8] Захват рукопожатия + журнал ключей"
cd "$LAB/client"
$SUDO tcpdump -i lo -w handshake.pcap "tcp port $PORT" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 2

SSLKEYLOGFILE="$LAB/client/keys.log" curl -sS --cacert ../root/root.crt \
  "https://localhost:$PORT/" >/dev/null

sleep 2
$SUDO kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
$SUDO chown "$USER_NAME" handshake.pcap 2>/dev/null || true
echo "Метки в keys.log:"; cut -d' ' -f1 keys.log | sort -u

echo "==> [9] tshark"
echo "--- Без ключей (тип 1 и 2) ---"
tsh -r handshake.pcap -Y 'tls.handshake.type' -T fields \
  -e frame.number -e tls.record.content_type -e tls.handshake.type

echo "--- С ключами (8,11,15,20) ---"
tsh -r handshake.pcap -o tls.keylog_file:keys.log -Y tls.handshake -T fields \
  -e frame.number -e tls.handshake.type

echo "--- Cipher / group ---"
tsh -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 2' \
  -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group

echo "--- SNI и key_share клиента ---"
tsh -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 1' \
  -T fields -e tls.handshake.extensions_server_name -e tls.handshake.extensions_key_share_group

echo "--- SAN из Certificate ---"
tsh -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 11' -V \
  | grep -E 'dNSName|iPAddress' || true

echo "--- CertificateVerify sig alg ---"
tsh -r handshake.pcap -o tls.keylog_file:keys.log -Y 'tls.handshake.type == 15' \
  -T fields -e tls.handshake.sig_hash_alg

echo "==> [10] HelloRetryRequest (сервер P-384, клиент X25519:P-384)"
cd "$LAB"
openssl s_server -accept "$HRR_PORT" \
  -cert server/server.crt -key server/server.key -cert_chain inter/inter.crt \
  -tls1_3 -groups P-384 -ciphersuites TLS_AES_256_GCM_SHA384 \
  -www -naccept 1 > logs/s_server_8453.log 2>&1 &
SPID=$!
sleep 1

$SUDO tcpdump -i lo -w client/hrr.pcap "tcp port $HRR_PORT" >/dev/null 2>&1 &
TPID=$!
sleep 2

( sleep 1 ) | openssl s_client -connect "localhost:$HRR_PORT" \
  -servername localhost -CAfile root/root.crt -tls1_3 \
  -groups X25519:P-384 -brief || true

sleep 2
$SUDO kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true

echo "--- handshake в hrr.pcap ---"
tsh -r client/hrr.pcap -Y tls.handshake -T fields \
  -e frame.number -e tls.handshake.type

echo "--- ServerHello: cipher / selected_group / key_share ---"
tsh -r client/hrr.pcap -Y 'tls.handshake.type == 2' -T fields \
  -e frame.number -e tls.handshake.ciphersuite \
  -e tls.handshake.extensions_key_share_selected_group \
  -e tls.handshake.extensions_key_share_group

echo "--- ClientHello: key_share ---"
tsh -r client/hrr.pcap -Y 'tls.handshake.type == 1' -T fields \
  -e frame.number -e tls.handshake.extensions_key_share_group

echo "--- Hello Retry Request / Selected Group ---"
tsh -r client/hrr.pcap -Y 'tls.handshake.type == 2' -V \
  | grep -E 'Hello Retry Request|Selected Group|Random|Cipher Suite' | head -8 || true

echo "--- Контроль: сервер X25519, без HRR ---"
openssl s_server -accept "$CTRL_PORT" \
  -cert server/server.crt -key server/server.key -cert_chain inter/inter.crt \
  -tls1_3 -groups X25519 -ciphersuites TLS_AES_256_GCM_SHA384 \
  -www -naccept 1 > logs/s_server_8454.log 2>&1 &
SPID=$!
sleep 1

$SUDO tcpdump -i lo -w client/hrr_control.pcap "tcp port $CTRL_PORT" >/dev/null 2>&1 &
TPID=$!
sleep 2

( sleep 1 ) | openssl s_client -connect "localhost:$CTRL_PORT" \
  -servername localhost -CAfile root/root.crt -tls1_3 \
  -groups X25519:P-384 -brief || true

sleep 2
$SUDO kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true

tsh -r client/hrr_control.pcap -Y tls.handshake -T fields \
  -e frame.number -e tls.handshake.type

echo
echo "==> [11] Структура серверного сертификата"
openssl x509 -in server/server.crt -noout -text

echo
echo "==> Готово."

#!/usr/bin/env bash
# lab4-variant10.sh — лабораторная №4, вариант 10 (EKU)
# Стенд: Ubuntu 24.04, OpenSSL 3.0.13, nginx 1.24.0, curl 8.5.0, tshark 4.2.2
#
# Параметры варианта 10:
#   root/inter  — ECDSA P-384 (secp384r1), подпись SHA-384
#   server      — RSA-2048
#   ECDHE       — X25519
#   шифр        — TLS_AES_256_GCM_SHA384 (0x1302)
#   протокол    — только TLSv1.3
#   задача      — EKU: лист только с clientAuth, openssl verify -purpose sslserver
#                 даёт "unsuitable certificate purpose"
#   порты       — 8443 (нормальный сервер), 9443 (сервер с clientAuth-листом), каталог — ~/lab4

set -eu
LAB="${LAB:-$HOME/lab4}"
PORT="${PORT:-8443}"
PORT_EKU="${PORT_EKU:-9443}"
SUDO="${SUDO-sudo}"
ME="$(id -un)"

log() { printf '\n=== %s ===\n' "$*"; }

# запуск негативного теста: печатает команду и exit-код, но не роняет скрипт
neg() {
  printf '\n$ %s\n' "$*"
  set +e
  "$@" 2>&1
  local rc=$?
  set -e
  printf '[exit=%s]\n' "$rc"
}

restart_nginx() {
  if command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
    $SUDO systemctl restart nginx
  else
    $SUDO nginx -s stop 2>/dev/null || true
    sleep 1
    $SUDO nginx
  fi
}

check_deps() {
  for t in openssl curl nginx tshark tcpdump; do
    command -v "$t" >/dev/null || { echo "не найден: $t"; exit 1; }
  done
  openssl version | grep -q '^OpenSSL 3\.' || { echo 'нужен OpenSSL 3.x'; exit 1; }
}

# ---------- clean ----------
do_clean() {
  log "clean: сносим $LAB и /etc/nginx/conf.d/lab4.conf"
  rm -rf "$LAB"
  $SUDO rm -f /etc/nginx/conf.d/lab4.conf
  restart_nginx 2>/dev/null || true
}

# ---------- ca ----------
do_ca() {
  log "ca: корневой и промежуточный CA (ECDSA P-384)"
  mkdir -p "$LAB"/{root,inter,server,client,structure}
  cd "$LAB"

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root/root.key
  chmod 600 root/root.key
  openssl req -new -x509 -key root/root.key -sha384 -days 3650 \
    -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -out root/root.crt

  cat > inter/inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out inter/inter.key
  chmod 600 inter/inter.key
  openssl req -new -key inter/inter.key \
    -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' -out inter/inter.csr
  openssl x509 -req -in inter/inter.csr \
    -CA root/root.crt -CAkey root/root.key -CAcreateserial -sha384 \
    -days 1825 -extfile inter/inter.ext -out inter/inter.crt

  cd "$LAB/inter"
  : > index.txt
  echo 01   > crlnumber
  echo 1000 > serial
  cd "$LAB"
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
default_md       = sha384
default_days     = 365
default_crl_days = 30
unique_subject   = no
copy_extensions  = none
policy           = policy_any
[ policy_any ]
commonName       = supplied
EOF
}

# выпуск листа: issue NAME DIR EXT CN
issue() {
  local name=$1 dir=$2 ext=$3 cn=$4
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/$name.key" 2>/dev/null
  chmod 600 "$dir/$name.key"
  openssl req -new -key "$dir/$name.key" -subj "/C=BY/O=Lab PKI/CN=$cn" -out "$dir/$name.csr"
  openssl ca -config inter/ca.cnf -batch -in "$dir/$name.csr" \
    -extfile "$ext" -notext -out "$dir/$name.crt"
}

# ---------- certs ----------
do_certs() {
  log "certs: server (RSA-2048, serverAuth), clientonly (RSA-2048, только clientAuth), revoked"
  cd "$LAB"

  cat > server/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
  issue server server server/server.ext localhost

  # задача варианта 10: тот же лист, но EKU только clientAuth
  cat > server/clientonly.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
  issue clientonly server server/clientonly.ext localhost

  # тестовый отзываемый лист
  cat > server/revoked.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:revoked.local
EOF
  issue revoked server server/revoked.ext revoked.local

  cat server/server.crt     inter/inter.crt > server/fullchain.pem
  cat server/clientonly.crt inter/inter.crt > server/clientonly-fullchain.pem

  log "verify: с промежуточным (OK) и без (негатив)"
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
  neg openssl verify -CAfile root/root.crt server/server.crt
  openssl x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints
}

# ---------- eku: задача варианта ----------
do_eku() {
  cd "$LAB"
  log "EKU: clientonly.crt — только clientAuth"
  openssl x509 -in server/clientonly.crt -noout -ext extendedKeyUsage

  log "EKU: матрица purpose x сертификат"
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslserver server/clientonly.crt
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslclient server/clientonly.crt
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslserver server/server.crt
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslclient server/server.crt

  log "EKU: живое соединение с сервером, у которого лист только clientAuth (порт $PORT_EKU)"
  neg curl -sS --cacert root/root.crt "https://localhost:$PORT_EKU/"
  neg sh -c "( sleep 1 ) | openssl s_client -connect localhost:$PORT_EKU -servername localhost -CAfile root/root.crt -tls1_3 -brief 2>&1 | head -12"

  log "EKU: захват и разбор в tshark"
  cd "$LAB/client"
  : > eku_keys.log
  $SUDO tcpdump -i lo -w "$LAB/client/eku.pcap" "tcp port $PORT_EKU" >/dev/null 2>&1 &
  local TPID=$!
  sleep 2
  ( sleep 1 ) | openssl s_client -connect localhost:$PORT_EKU -servername localhost \
    -CAfile ../root/root.crt -tls1_3 -keylogfile eku_keys.log >/dev/null 2>&1 || true
  sleep 1
  $SUDO kill -INT "$TPID" 2>/dev/null || true
  wait "$TPID" 2>/dev/null || true
  $SUDO chown "$ME" "$LAB/client/eku.pcap" 2>/dev/null || true
  tshark -r eku.pcap -o tls.keylog_file:eku_keys.log -Y tls.handshake -T fields \
    -e frame.number -e tls.handshake.type 2>/dev/null
  echo "--- EKU в Certificate:"
  tshark -r eku.pcap -o tls.keylog_file:eku_keys.log -Y 'tls.handshake.type == 11' -V 2>/dev/null \
    | grep -E 'KeyPurposeId' || true
  cd "$LAB"
}

# ---------- nginx ----------
do_nginx() {
  log "nginx: конфиг, nginx -t, restart"
  cat <<EOF | $SUDO tee /etc/nginx/conf.d/lab4.conf >/dev/null
server {
    listen $PORT ssl;
    server_name localhost;
    ssl_certificate     $LAB/server/fullchain.pem;
    ssl_certificate_key $LAB/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}

# сервер с clientAuth-листом (задача варианта 10)
server {
    listen $PORT_EKU ssl;
    server_name localhost;
    ssl_certificate     $LAB/server/clientonly-fullchain.pem;
    ssl_certificate_key $LAB/server/clientonly.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve X25519;
    location / { return 200 'clientonly cert'; }
}
EOF
  $SUDO nginx -t
  restart_nginx
  sleep 1
  ss -ltn 2>/dev/null | grep -E ":($PORT|$PORT_EKU)" || true
}

# ---------- tests ----------
do_tests() {
  cd "$LAB"
  log "позитив: curl с --cacert (ожидаем HTTP 200, TLSv1.3)"
  curl -sSv --cacert root/root.crt "https://localhost:$PORT/" 2>&1 | grep -E \
    'SSL connection|subjectAltName|SSL certificate verify|HTTP/1.1 200|tls13 ok' || true

  log "Н1: без --cacert (exit 60)"
  neg curl -sS "https://localhost:$PORT/"

  log "Н2: 127.0.0.2 вне SAN (exit 60)"
  neg curl -sS --cacert root/root.crt "https://127.0.0.2:$PORT/"

  log "Н3: чужой корень (exit 60)"
  [ -f /tmp/other.key ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/other.key
  [ -f /tmp/other.crt ] || openssl req -new -x509 -key /tmp/other.key -subj '/CN=Other Root' -days 1 -out /tmp/other.crt
  neg curl -sS --cacert /tmp/other.crt "https://localhost:$PORT/"

  log "Н4: TLS 1.2 (alert protocol version 70)"
  neg sh -c "( sleep 1 ) | openssl s_client -connect localhost:$PORT -tls1_2 -CAfile root/root.crt 2>&1 | grep -E 'alert|Protocol'"

  log "Н5: -attime через 400 дней (certificate has expired)"
  local FUTURE=$(( $(date +%s) + 400*24*3600 ))
  neg openssl verify -attime "$FUTURE" -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
}

# ---------- crl ----------
do_crl() {
  cd "$LAB"
  log "crl: отзыв revoked.crt + генерация CRL"
  if ! grep -q $'^R\t' inter/index.txt 2>/dev/null; then
    openssl ca -config inter/ca.cnf -revoke server/revoked.crt
  else
    echo "revoked.crt уже отозван — пропускаем"
  fi
  openssl ca -config inter/ca.cnf -gencrl -out inter/crl.pem
  openssl crl -in inter/crl.pem -noout -text | grep -E 'Issuer|Last Update|Next Update|Serial Number|Revocation Date'

  log "контроль: неотозванный server.crt с CRL проходит (OK)"
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -crl_check -CRLfile inter/crl.pem server/server.crt

  log "Н6: отозванный revoked.crt (certificate revoked)"
  neg openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -crl_check -CRLfile inter/crl.pem server/revoked.crt
}

# ---------- capture ----------
do_capture() {
  cd "$LAB"
  log "capture: tcpdump + curl с SSLKEYLOGFILE"
  : > client/keys.log
  $SUDO tcpdump -i lo -w "$LAB/client/handshake.pcap" "tcp port $PORT" >/dev/null 2>&1 &
  local TPID=$!
  sleep 2
  SSLKEYLOGFILE="$LAB/client/keys.log" curl -sS --cacert root/root.crt "https://localhost:$PORT/"
  echo
  sleep 1
  $SUDO kill -INT "$TPID" 2>/dev/null || true
  wait "$TPID" 2>/dev/null || true
  $SUDO chown "$ME" "$LAB/client/handshake.pcap" 2>/dev/null || true
  wc -l client/keys.log
  cut -d' ' -f1 client/keys.log | sort -u
}

# ---------- analyze ----------
do_analyze() {
  cd "$LAB"
  local P=client/handshake.pcap K=client/keys.log
  log "tshark БЕЗ ключей"
  tshark -r $P -Y tls -T fields -e frame.number -e tls.record.content_type -e tls.handshake.type 2>/dev/null
  log "SNI виден и без ключей (ClientHello)"
  tshark -r $P -Y 'tls.handshake.type == 1' -T fields -e frame.number -e tls.handshake.extensions_server_name 2>/dev/null
  log "tshark С ключами"
  tshark -r $P -o tls.keylog_file:$K -Y tls.handshake -T fields -e frame.number -e ip.src -e tls.handshake.type 2>/dev/null
  log "шифр и группа (ServerHello)"
  tshark -r $P -o tls.keylog_file:$K -Y 'tls.handshake.type == 2' -T fields \
    -e frame.number -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group 2>/dev/null
  log "SAN (Certificate)"
  tshark -r $P -o tls.keylog_file:$K -Y 'tls.handshake.type == 11' -V 2>/dev/null | grep -E 'dNSName|iPAddress' || true
  log "размеры сертификатов в Certificate (лист + промежуточный)"
  tshark -r $P -o tls.keylog_file:$K -Y 'tls.handshake.type == 11' -V 2>/dev/null | grep -E 'Certificates? Length' || true
  log "CertificateVerify: алгоритм подписи"
  tshark -r $P -o tls.keylog_file:$K -Y 'tls.handshake.type == 15' -T fields -e frame.number -e tls.handshake.sig_hash_alg 2>/dev/null
}

# ---------- collect ----------
do_collect() {
  cd "$LAB"
  mkdir -p structure
  log "collect: полный -text по всем сертификатам"
  for f in root/root.crt inter/inter.crt server/server.crt server/clientonly.crt server/revoked.crt; do
    openssl x509 -in "$f" -noout -text > "structure/$(basename "${f%.crt}").txt"
  done
  cp inter/index.txt structure/index.txt
  cp inter/serial    structure/serial.txt
  cp inter/crlnumber structure/crlnumber.txt
  awk -F'\t' '{print $4"\t"$1"\t"$6}' inter/index.txt > structure/serials.txt
  echo "готово: $LAB/structure/"; ls -1 structure/
}

check_deps
case "${1:-all}" in
  clean)   do_clean ;;
  ca)      do_ca ;;
  certs)   do_certs ;;
  nginx)   do_nginx ;;
  tests)   do_tests ;;
  eku)     do_eku ;;
  crl)     do_crl ;;
  capture) do_capture ;;
  analyze) do_analyze ;;
  collect) do_collect ;;
  all)     do_ca; do_certs; do_nginx; do_tests; do_eku; do_crl; do_capture; do_analyze; do_collect ;;
  *) echo "usage: $0 {clean|ca|certs|nginx|tests|eku|crl|capture|analyze|collect|all}"; exit 1 ;;
esac

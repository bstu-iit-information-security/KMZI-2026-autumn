#!/usr/bin/env bash
# Лабораторная работа №4, вариант 11: PKI, HTTPS/TLS 1.3, OCSP.
#
#   Ключ корня и промежуточного CA : ECDSA P-256
#   Ключ сервера                   : ECDSA P-384
#   Группа ECDHE                   : P-384
#   Набор шифров TLS 1.3           : TLS_AES_128_GCM_SHA256
#   Задача варианта                : OCSP responder; запрос даёт good,
#                                    после отзыва сертификата — revoked
#
# Запуск: ./run.sh           — собрать PKI, поднять nginx, выполнить проверки и задачу варианта
#         ./run.sh clean     — удалить out/
#         PORT=9443 ./run.sh — другой порт nginx (по умолчанию 8443)

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/out"
PORT="${PORT:-8443}"
OCSP_PORT="${OCSP_PORT:-2560}"

if [ "${1:-}" = "clean" ]; then rm -rf "$OUT"; echo "удалено: $OUT"; exit 0; fi

pick() { for c in "$@"; do if command -v "$c" >/dev/null 2>&1; then echo "$c"; return; fi; done; }
OPENSSL="$(pick /opt/homebrew/bin/openssl openssl)"
NGINX="$(pick /opt/homebrew/bin/nginx nginx)"
[ -n "$OPENSSL" ] || { echo "нет openssl" >&2; exit 2; }
[ -n "$NGINX" ] || { echo "нет nginx" >&2; exit 2; }

rm -rf "$OUT"
mkdir -p "$OUT/root" "$OUT/inter" "$OUT/server" "$OUT/tst"
cd "$OUT" || exit 1
LOG="$OUT/results.txt"
exec > >(tee -a "$LOG") 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$1"; }
check() { if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi; }
section() { printf '\n==== %s ====\n' "$1"; }

NGX="$OUT/nginx"
stop_all() {
    [ -f "$NGX/nginx.pid" ] && "$NGINX" -p "$NGX" -c "$NGX/nginx.conf" -s stop 2>/dev/null
    [ -f "$OUT/ocsp.pid" ] && kill "$(cat "$OUT/ocsp.pid")" 2>/dev/null
    return 0
}
trap stop_all EXIT

echo "openssl: $("$OPENSSL" version)"
echo "nginx:   $("$NGINX" -v 2>&1)"
echo "порт:    $PORT, OCSP: $OCSP_PORT"

section "1. Корневой CA (ECDSA P-256)"
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root/root.key && chmod 600 root/root.key
"$OPENSSL" req -new -x509 -key root/root.key -sha256 -days 3650 \
    -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' -out root/root.crt
check "корневой сертификат создан" $?

section "2. Промежуточный CA (ECDSA P-256, pathlen:0)"
cat > inter/inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out inter/inter.key && chmod 600 inter/inter.key
"$OPENSSL" req -new -key inter/inter.key -subj '/C=BY/O=Lab PKI/CN=Lab Intermediate CA' -out inter/inter.csr
"$OPENSSL" x509 -req -in inter/inter.csr -CA root/root.crt -CAkey root/root.key -CAcreateserial \
    -sha256 -days 1825 -extfile inter/inter.ext -out inter/inter.crt 2>/dev/null
check "промежуточный CA выпущен" $?

section "3. База промежуточного CA"
touch inter/index.txt
echo 01 > inter/crlnumber
echo 1000 > inter/serial
cat > inter/ca.cnf <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir              = $OUT/inter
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
check "конфигурация УЦ записана" $?

section "4. Серверный сертификат (ECDSA P-384, SAN localhost/127.0.0.1)"
cat > server/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out server/server.key && chmod 600 server/server.key
"$OPENSSL" req -new -key server/server.key -subj '/C=BY/O=Lab PKI/CN=localhost' -out server/server.csr
"$OPENSSL" ca -config inter/ca.cnf -batch -in server/server.csr -extfile server/server.ext -notext -out server/server.crt 2>/dev/null
check "серверный сертификат выпущен через openssl ca" $?

section "5. Проверка цепочки"
"$OPENSSL" verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
check "цепочка проверяется с промежуточным CA" $?
"$OPENSSL" verify -CAfile root/root.crt server/server.crt >/dev/null 2>&1
[ $? -ne 0 ] && ok "без промежуточного CA цепочка не строится (ожидаемо)" || bad "цепочка собралась без промежуточного CA"
"$OPENSSL" x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints
"$OPENSSL" x509 -in inter/inter.crt -noout -ext basicConstraints | grep -q 'CA:TRUE, pathlen:0'
check "у промежуточного CA pathlen:0" $?

section "6. nginx: только TLS 1.3, P-384, TLS_AES_128_GCM_SHA256"
cat server/server.crt inter/inter.crt > server/fullchain.pem
mkdir -p "$NGX/logs" "$NGX/tmp_body" "$NGX/tmp_proxy" "$NGX/tmp_fcgi" "$NGX/tmp_uwsgi" "$NGX/tmp_scgi"
cat > "$NGX/nginx.conf" <<EOF
worker_processes 1;
pid $NGX/nginx.pid;
error_log $NGX/logs/error.log info;
events { worker_connections 64; }
http {
    access_log $NGX/logs/access.log;
    client_body_temp_path $NGX/tmp_body;
    proxy_temp_path       $NGX/tmp_proxy;
    fastcgi_temp_path     $NGX/tmp_fcgi;
    uwsgi_temp_path       $NGX/tmp_uwsgi;
    scgi_temp_path        $NGX/tmp_scgi;
    server {
        listen 127.0.0.1:$PORT ssl;
        server_name localhost;
        ssl_certificate     $OUT/server/fullchain.pem;
        ssl_certificate_key $OUT/server/server.key;
        ssl_protocols TLSv1.3;
        ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
        ssl_ecdh_curve P-384;
        location / { return 200 'tls13 ok\n'; }
    }
}
EOF
"$NGINX" -p "$NGX" -c "$NGX/nginx.conf" -t 2>&1 | tail -2
"$NGINX" -p "$NGX" -c "$NGX/nginx.conf"
sleep 1

section "7. Проверка клиентом (openssl s_client)"
OUT_TXT="$( (sleep 1) | "$OPENSSL" s_client -connect localhost:$PORT -servername localhost \
    -CAfile root/root.crt -tls1_3 -groups P-384 2>&1)"
echo "$OUT_TXT" | grep -E 'Protocol|Cipher is|Server Temp Key|Verification' | sed 's/^ */  /'
echo "$OUT_TXT" | grep -q 'TLSv1.3' && ok "согласован TLSv1.3" || bad "TLSv1.3 не согласован"
echo "$OUT_TXT" | grep -q 'TLS_AES_128_GCM_SHA256' && ok "шифр TLS_AES_128_GCM_SHA256" || bad "другой шифр"
echo "$OUT_TXT" | grep -q 'secp384r1' && ok "группа ECDHE P-384" || bad "другая группа"
echo "$OUT_TXT" | grep -q 'Verification: OK' && ok "сертификат сервера проверен" || bad "сертификат не проверен"

section "8. Негативные тесты"
printf '\n--- [негативный] без доверенного корня\n'
"$OPENSSL" s_client -connect localhost:$PORT -servername localhost -tls1_3 </dev/null 2>&1 \
    | grep -E 'verify error|Verification' | head -2
printf '\n--- [негативный] чужой корень\n'
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/dima_other.key 2>/dev/null
"$OPENSSL" req -new -x509 -key /tmp/dima_other.key -subj '/CN=Other Root' -days 1 -out /tmp/dima_other.crt 2>/dev/null
"$OPENSSL" verify -CAfile /tmp/dima_other.crt -untrusted inter/inter.crt server/server.crt 2>&1 | head -2
printf '\n--- [негативный] имя вне SAN (127.0.0.2)\n'
(sleep 1) | "$OPENSSL" s_client -connect 127.0.0.1:$PORT -verify_ip 127.0.0.2 -CAfile root/root.crt -tls1_3 2>&1 \
    | grep -E 'no alternative|IP address mismatch|Verify return code' | head -3
printf '\n--- [негативный] TLS 1.2 отвергается\n'
(sleep 1) | "$OPENSSL" s_client -connect localhost:$PORT -tls1_2 -CAfile root/root.crt 2>&1 \
    | grep -E 'alert|Protocol' | head -2

section "9. Задача варианта: OCSP (good -> revoked)"
"$OPENSSL" ocsp -index inter/index.txt -port $OCSP_PORT -rsigner inter/inter.crt \
    -rkey inter/inter.key -CA inter/inter.crt -text > "$OUT/ocsp_resp.txt" 2>&1 &
echo $! > "$OUT/ocsp.pid"
sleep 2
printf '\n--- статус серверного сертификата\n'
STATUS="$( "$OPENSSL" ocsp -issuer inter/inter.crt -cert server/server.crt \
    -url http://127.0.0.1:$OCSP_PORT -CAfile root/root.crt -no_nonce 2>&1)"
echo "$STATUS" | grep -E 'server.crt|good|revoked|unknown' | sed 's/^/  /'
echo "$STATUS" | grep -q ': good' && ok "OCSP отвечает good" || bad "OCSP не даёт good"

printf '\n--- выпуск тестового сертификата и его отзыв\n'
cat > tst/tst.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out tst/tst.key
"$OPENSSL" req -new -key tst/tst.key -subj '/C=BY/O=Lab PKI/CN=test.local' -out tst/tst.csr
"$OPENSSL" ca -config inter/ca.cnf -batch -in tst/tst.csr -extfile tst/tst.ext -notext -out tst/tst.crt 2>/dev/null
"$OPENSSL" ca -config inter/ca.cnf -revoke tst/tst.crt 2>&1 | grep -E 'Revoking|revoked' | sed 's/^/  /'
kill "$(cat "$OUT/ocsp.pid")" 2>/dev/null; wait "$(cat "$OUT/ocsp.pid")" 2>/dev/null; sleep 1
"$OPENSSL" ocsp -index inter/index.txt -port $OCSP_PORT -rsigner inter/inter.crt \
    -rkey inter/inter.key -CA inter/inter.crt > /dev/null 2>&1 &
echo $! > "$OUT/ocsp.pid"
sleep 2
REV="$( "$OPENSSL" ocsp -issuer inter/inter.crt -cert tst/tst.crt \
    -url http://127.0.0.1:$OCSP_PORT -CAfile root/root.crt -no_nonce 2>&1)"
echo "$REV" | grep -E 'tst.crt|good|revoked|unknown' | sed 's/^/  /'
echo "$REV" | grep -q ': revoked' && ok "OCSP отвечает revoked после отзыва" || bad "OCSP не даёт revoked"

printf '\n--- сравнение с CRL\n'
"$OPENSSL" ca -config inter/ca.cnf -gencrl -out inter/inter.crl 2>/dev/null
"$OPENSSL" verify -CAfile root/root.crt -untrusted inter/inter.crt -crl_check -CRLfile inter/inter.crl tst/tst.crt 2>&1 | head -2
"$OPENSSL" crl -in inter/inter.crl -noout -text | grep -E 'Serial Number|Revocation Date' | head -4 | sed 's/^ */  /'

section "Итог"
echo "  PASS: $PASS   FAIL: $FAIL"
echo "  результаты: $LOG"
exit $FAIL

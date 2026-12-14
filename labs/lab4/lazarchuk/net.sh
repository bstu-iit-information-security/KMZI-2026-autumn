#!/usr/bin/env bash
# Сервер, клиенты, захват и разбор.
#   ./net.sh            nginx + tcpdump + tshark (нужен sudo)
#   SERVER=s_server ./net.sh   без nginx, тестовый сервер OpenSSL
LAB=${LAB:-$HOME/lab4}; SRC=$(cd "$(dirname "$0")" && pwd); SERVER=${SERVER:-nginx}
cd "$LAB" || exit 1
run() { echo; echo "\$ $*"; "$@" 2>&1; echo "[exit $?]"; }
PIDS=(); trap 'kill "${PIDS[@]}" 2>/dev/null' EXIT
s_server() { # порт имя_сертификата
  openssl s_server -accept $1 -cert server/$2.crt -key server/$2.key -cert_chain inter/inter.crt \
    -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups X25519 -www -quiet >/dev/null 2>&1 & PIDS+=($!); }

if [ "$SERVER" = nginx ]; then
  sudo tee /etc/nginx/conf.d/lab4.conf >/dev/null <<X
server {
    listen 8443 ssl;
    server_name localhost;
    ssl_certificate     $LAB/server/fullchain.pem;
    ssl_certificate_key $LAB/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}
X
  run sudo nginx -t
  sudo systemctl restart nginx || exit 1
else
  s_server 8443 server
fi
s_server 8453 cnonly
sleep 1

run curl -v --cacert root/root.crt https://localhost:8443/
run "$SRC/tls_client" localhost 8443 root/root.crt
run "$SRC/tls_client" 127.0.0.1 8443 root/root.crt

echo; echo '##### НЕГАТИВНЫЕ ТЕСТЫ #####'
run curl -sS https://localhost:8443/
run curl -sS --cacert root/root.crt https://127.0.0.2:8443/
run "$SRC/tls_client" 127.0.0.2 8443 root/root.crt
run curl -sS --cacert root/root.crt https://localhost:8453/
run "$SRC/tls_client" localhost 8453 root/root.crt
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out client/other.key 2>/dev/null
openssl req -new -x509 -key client/other.key -subj '/CN=Other Root' -days 1 -out client/other.crt
run curl -sS --cacert client/other.crt https://localhost:8443/
echo; echo '$ openssl s_client -tls1_2'
( sleep 1 ) | openssl s_client -connect localhost:8443 -tls1_2 -CAfile root/root.crt 2>&1 | grep -E 'alert|Protocol'

# Захват и журнал ключей
rm -f client/keys.log client/handshake.pcap
if command -v tcpdump >/dev/null; then
  sudo tcpdump -i lo -U -w "$LAB/client/handshake.pcap" -Z "$(id -un)" 'tcp port 8443' 2>/dev/null &
  sleep 2
fi
SSLKEYLOGFILE="$LAB/client/keys.log" run curl -sS --cacert root/root.crt https://localhost:8443/
sleep 2
sudo pkill -INT -f "tcpdump -i lo -U -w $LAB" 2>/dev/null; sleep 1
run wc -l client/keys.log
echo; echo '$ метки keys.log'; cut -d' ' -f1 client/keys.log | sort -u

if command -v tshark >/dev/null && [ -s client/handshake.pcap ]; then
  sudo chown "$USER" client/handshake.pcap; cd client
  T=(tshark -r handshake.pcap); K=(-o tls.keylog_file:keys.log)
  echo; echo '### Без ключей'
  run "${T[@]}" -Y tls -T fields -e frame.number -e tls.record.content_type -e tls.handshake.type
  echo; echo '### С ключами'
  run "${T[@]}" "${K[@]}" -Y tls.handshake -T fields -e frame.number -e tls.handshake.type
  run "${T[@]}" "${K[@]}" -Y 'tls.handshake.type == 2' -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group
  run "${T[@]}" "${K[@]}" -Y 'tls.handshake.type == 1' -T fields -e tls.handshake.extensions_server_name
  echo; echo '$ dNSName / iPAddress'
  "${T[@]}" "${K[@]}" -Y 'tls.handshake.type == 11' -V | grep -E 'dNSName|iPAddress'
  run "${T[@]}" "${K[@]}" -Y 'tls.handshake.type == 15' -T fields -e tls.handshake.sig_hash_alg
fi

#!/usr/bin/env bash
set -euo pipefail

WORKDIR="$HOME/lab4"
SRV_PORT=8443
TEST_PORT=9443
VALID_HOST="app.lab.local"
INVALID_HOST="localhost"
ALLOWED_SUBTREE=".lab.local"
OWNER_USER="$(id -un)"

for bin in openssl nginx curl tcpdump tshark; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing binary: $bin"; exit 1; }
done

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"/{root,inter,server,client,test}
cd "$WORKDIR"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out root/root.key
chmod 600 root/root.key
openssl req -new -x509 -key root/root.key -sha256 -days 3650 \
  -subj "/C=BY/O=Lab PKI/CN=Lab Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out root/root.crt

cat > inter/inter.ext <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
nameConstraints=critical,permitted;DNS:$ALLOWED_SUBTREE
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out inter/inter.key
chmod 600 inter/inter.key
openssl req -new -key inter/inter.key -subj "/C=BY/O=Lab PKI/CN=Lab Intermediate CA" -out inter/inter.csr
openssl x509 -req -in inter/inter.csr \
  -CA root/root.crt -CAkey root/root.key -CAcreateserial \
  -sha256 -days 1825 -extfile inter/inter.ext \
  -out inter/inter.crt

openssl x509 -in inter/inter.crt -noout -ext basicConstraints,keyUsage,nameConstraints

: > inter/index.txt
printf "01\n" > inter/crlnumber
printf "1000\n" > inter/serial

cat > inter/ca.cnf <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $WORKDIR/inter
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

cat > server/server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:$VALID_HOST
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key -subj "/C=BY/O=Lab PKI/CN=$VALID_HOST" -out server/server.csr
openssl ca -config inter/ca.cnf -batch -in server/server.csr -extfile server/server.ext -notext -out server/server.crt

cat server/server.crt inter/inter.crt > server/fullchain.pem

openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
openssl verify -CAfile root/root.crt server/server.crt || true
openssl x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints

sudo tee /etc/nginx/conf.d/lab4.conf >/dev/null <<EOF
server {
    listen $SRV_PORT ssl;
    server_name $VALID_HOST;
    ssl_certificate     $WORKDIR/server/fullchain.pem;
    ssl_certificate_key $WORKDIR/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}
EOF

sudo nginx -t
sudo systemctl restart nginx

curl -sS --cacert root/root.crt --resolve "$VALID_HOST:$SRV_PORT:127.0.0.1" "https://$VALID_HOST:$SRV_PORT/"
echo

curl --resolve "$VALID_HOST:$SRV_PORT:127.0.0.1" "https://$VALID_HOST:$SRV_PORT/" || true
curl --cacert root/root.crt --resolve "other.lab.local:$SRV_PORT:127.0.0.1" "https://other.lab.local:$SRV_PORT/" || true

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out /tmp/other.key
openssl req -new -x509 -key /tmp/other.key -subj "/CN=Other Root" -days 1 -out /tmp/other.crt
curl --cacert /tmp/other.crt --resolve "$VALID_HOST:$SRV_PORT:127.0.0.1" "https://$VALID_HOST:$SRV_PORT/" || true

( sleep 1 ) | openssl s_client -connect "127.0.0.1:$SRV_PORT" -servername "$VALID_HOST" \
  -tls1_2 -CAfile root/root.crt 2>&1 | grep -E "alert|Protocol" || true

cd "$WORKDIR/client"
sudo tcpdump -i lo -w handshake.pcap "tcp port $SRV_PORT" >/dev/null 2>&1 &
CAP_PID=$!
sleep 1

SSLKEYLOGFILE="$WORKDIR/client/keys.log" curl -sS --cacert ../root/root.crt \
  --resolve "$VALID_HOST:$SRV_PORT:127.0.0.1" "https://$VALID_HOST:$SRV_PORT/" >/dev/null

sleep 1
sudo kill "$CAP_PID" 2>/dev/null || true
wait "$CAP_PID" 2>/dev/null || true
sudo chown "$OWNER_USER" handshake.pcap

cut -d" " -f1 keys.log | sort -u

tshark -r handshake.pcap -Y tls -T fields -e frame.number -e tls.record.content_type -e tls.handshake.type
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y tls.handshake -T fields -e frame.number -e tls.handshake.type
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y "tls.handshake.type == 2" -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y "tls.handshake.type == 11" -V | grep -E "dNSName|iPAddress" || true
tshark -r handshake.pcap -o tls.keylog_file:keys.log -Y "tls.handshake.type == 15" -T fields -e tls.handshake.sig_hash_alg

cd "$WORKDIR"

for item in "good:$VALID_HOST" "bad:$INVALID_HOST"; do
  tag="${item%%:*}"
  dns_name="${item##*:}"
  printf "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nsubjectAltName=DNS:%s\n" "$dns_name" > "test/${tag}.ext"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "test/${tag}.key"
  chmod 600 "test/${tag}.key"
  openssl req -new -key "test/${tag}.key" -subj "/CN=$dns_name" -out "test/${tag}.csr"
  openssl ca -config inter/ca.cnf -batch -in "test/${tag}.csr" -extfile "test/${tag}.ext" -notext -out "test/${tag}.crt"
done

openssl verify -CAfile root/root.crt -untrusted inter/inter.crt test/good.crt
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt test/bad.crt || true

( sleep 4 ) | openssl s_server -accept "$TEST_PORT" -cert test/bad.crt -key test/bad.key \
  -cert_chain inter/inter.crt -tls1_3 \
  -ciphersuites TLS_AES_128_GCM_SHA256 \
  -groups X25519 \
  -www >/dev/null 2>&1 &
SRV_PID=$!
sleep 1
( sleep 1 ) | openssl s_client -connect "127.0.0.1:$TEST_PORT" -servername "$INVALID_HOST" \
  -CAfile root/root.crt -tls1_3 -brief || true
kill "$SRV_PID" 2>/dev/null || true

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out test/revoked.key
chmod 600 test/revoked.key
openssl req -new -key test/revoked.key -subj "/CN=revoked.$VALID_HOST" -out test/revoked.csr
openssl ca -config inter/ca.cnf -batch -in test/revoked.csr -extfile test/good.ext -notext -out test/revoked.crt
openssl ca -config inter/ca.cnf -revoke test/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/inter.crl
cat inter/inter.crl root/root.crt > test/chain_crl.pem
openssl verify -crl_check -CAfile test/chain_crl.pem -untrusted inter/inter.crt test/revoked.crt || true

openssl x509 -in "$WORKDIR/server/server.crt" -noout -text
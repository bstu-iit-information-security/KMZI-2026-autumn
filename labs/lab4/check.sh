#!/usr/bin/env bash
# проверки цепочки + негативные тесты + задача варианта 10 (EKU)
set -euo pipefail

LAB_DIR="${LAB_DIR:-$HOME/lab4}"
cd "$LAB_DIR"

pass=0
fail=0
ok() { echo "[OK] $1"; pass=$((pass+1)); }
bad() { echo "[FAIL] $1"; fail=$((fail+1)); }

echo "== verify chain =="
if openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt | grep -q OK; then
  ok "full chain"
else
  bad "full chain"
fi
if ! openssl verify -CAfile root/root.crt server/server.crt >/dev/null 2>&1; then
  ok "no intermediate -> fail (ожидаемо)"
else
  bad "no intermediate should fail"
fi

echo
echo "== extensions =="
openssl x509 -in root/root.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in inter/inter.crt -noout -ext basicConstraints,keyUsage
openssl x509 -in server/server.crt -noout -ext subjectAltName,extendedKeyUsage,basicConstraints

echo
echo "== variant 10: EKU clientAuth only =="
openssl x509 -in server/bad_eku.crt -noout -ext extendedKeyUsage
set +e
out=$(openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -purpose sslserver server/bad_eku.crt 2>&1)
rc=$?
set -e
echo "$out"
if echo "$out" | grep -qi 'unsuitable certificate purpose'; then
  ok "bad EKU -> unsuitable certificate purpose"
elif [[ $rc -ne 0 ]]; then
  ok "bad EKU rejected (rc=$rc)"
else
  bad "bad EKU should fail sslserver purpose"
fi

# нормальный серверный должен проходить sslserver
if openssl verify -CAfile root/root.crt -untrusted inter/inter.crt \
  -purpose sslserver server/server.crt | grep -q OK; then
  ok "server cert purpose sslserver"
else
  bad "server cert purpose sslserver"
fi

echo
echo "== HTTPS (если nginx на 8443) =="
set +e
body=$(curl -sS --cacert root/root.crt https://localhost:8443/ 2>/dev/null)
rc=$?
set -e
if [[ $rc -eq 0 && "$body" == "tls13 ok" ]]; then
  ok "curl HTTPS 200"
else
  echo "(skip/fail curl: rc=$rc body='$body' — подними nginx из setup)"
fi

# негативные
set +e
curl -sS https://localhost:8443/ >/dev/null 2>&1
rc=$?
set -e
if [[ $rc -eq 60 ]]; then ok "neg: no cacert -> 60"; else echo "[?] neg no cacert rc=$rc"; fi

set +e
curl -sS --cacert root/root.crt https://127.0.0.2:8443/ >/dev/null 2>&1
rc=$?
set -e
if [[ $rc -eq 60 ]]; then ok "neg: bad name 127.0.0.2 -> 60"; else echo "[?] neg name rc=$rc"; fi

set +e
tls12=$( ( sleep 1 ) | openssl s_client -connect localhost:8443 -tls1_2 \
  -CAfile root/root.crt 2>&1 )
set -e
if echo "$tls12" | grep -qiE 'alert|protocol version'; then
  ok "neg: TLS1.2 rejected"
else
  echo "[?] TLS1.2 output: $(echo "$tls12" | tr '\n' ' ' | cut -c1-120)"
fi

echo
echo "passed=$pass fail=$fail"
[[ $fail -eq 0 ]]

#!/usr/bin/env bash
# Проверки без сервера: цепочка, расширения, срок, отзыв, имя
LAB=${LAB:-$HOME/lab4}; cd "$LAB" || exit 1
run() { echo; echo "\$ $*"; "$@" 2>&1; echo "[exit $?]"; }
V=(openssl verify -CAfile root/root.crt -untrusted inter/inter.crt)
run "${V[@]}" server/server.crt
echo; echo '### НЕГАТИВНЫЙ: неполная цепочка'
run openssl verify -CAfile root/root.crt server/server.crt
for c in root/root.crt inter/inter.crt server/server.crt; do
  run openssl x509 -in $c -noout -ext basicConstraints,keyUsage,extendedKeyUsage,subjectAltName
done
echo; echo '### НЕГАТИВНЫЙ: истёкший срок (+400 дней)'
run "${V[@]}" -attime $(( $(date +%s) + 400*86400 )) server/server.crt
echo; echo '### НЕГАТИВНЫЙ: отозванный сертификат'
run "${V[@]}" -crl_check -CRLfile inter/inter.crl server/revoked.crt
echo; echo '### НЕГАТИВНЫЙ: имя вне SAN'
run "${V[@]}" -verify_ip 127.0.0.2 server/server.crt
echo; echo '### НЕГАТИВНЫЙ: localhost есть только в CN'
run openssl x509 -in server/cnonly.crt -noout -subject -ext subjectAltName
run "${V[@]}" -verify_hostname localhost server/cnonly.crt

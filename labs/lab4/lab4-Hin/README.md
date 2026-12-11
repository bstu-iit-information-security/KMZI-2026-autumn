# ЛР №4. Вариант 1

PKI, nginx только на TLS 1.3 и `nameConstraints`.

Корневой и промежуточный CA на ECDSA P-256, лист для `app.lab.local`, группа
X25519, шифр `TLS_AES_128_GCM_SHA256`. Промежуточный CA имеет право подписывать
только имена из `.lab.local`.

## Запуск

Нужны `openssl`, `nginx`, `curl`, `tcpdump`, `tshark`.

```bash
chmod +x lab4.sh
./lab4.sh
```

Скрипт разворачивает всё в `$HOME/lab4`, поднимает nginx на 8443, прогоняет
проверки, снимает рукопожатие и пишет вывод в `result.txt`.

## nameConstraints

У промежуточного CA:

```
nameConstraints=critical,permitted;DNS:.lab.local
```

Проверка цепочки:

```bash
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt test/good.crt
# test/good.crt: OK

openssl verify -CAfile root/root.crt -untrusted inter/inter.crt test/bad.crt
# error 47 at 0 depth lookup: permitted subtree violation
```

`bad.crt` выпущен на `localhost`, он вне разрешённого поддерева, поэтому цепочка
не проходит. Рабочий лист — на `app.lab.local`.

## Что ещё проверяется

```bash
# без доверенного корня
curl https://localhost:8443/
# curl: (60) unable to get local issuer certificate

# имя не из SAN
curl --cacert root/root.crt https://127.0.0.2:8443/
# curl: (60) no alternative certificate subject name matches target host name

# TLS 1.2
( sleep 1 ) | openssl s_client -connect 127.0.0.1:8443 -tls1_2 -CAfile root/root.crt
# alert protocol version (70)
```

## Захват TLS

```bash
sudo tcpdump -i lo -w client/handshake.pcap 'tcp port 8443'
SSLKEYLOGFILE=$PWD/client/keys.log curl -sS --cacert root/root.crt \
  --resolve app.lab.local:8443:127.0.0.1 https://app.lab.local:8443/
```

Без ключей tshark видит только ClientHello/ServerHello, с `SSLKEYLOGFILE` —
уже расшифрованные записи. Из `result.txt`:

```
0x1301	29
app.lab.local
0x0403
```

Это `TLS_AES_128_GCM_SHA256`, X25519 и ECDSA P-256 соответственно.

## По цепочке

`pathlen:0` не даёт промежуточному CA выпускать CA, `nameConstraints` ограничивает
имена листов, `extendedKeyUsage` — только `serverAuth`. TLS 1.3 с X25519 даёт
прямую секретность, `TLS_AES_128_GCM_SHA256` — AEAD.

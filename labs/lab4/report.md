# Лабораторная работа №4

## PKI, HTTPS и TLS 1.3

**Вариант 3.** Собственный удостоверяющий центр, выпуск сертификатов X.509, HTTPS-сервер только на TLS 1.3 и отзыв сертификата через CRL.

**Выполнил:** ______________________________  
**Группа:** ______________________________  
**Дата:** 8 декабря 2026 г.

---

## 1. Задание и параметры варианта

| Параметр | Значение варианта 3 |
|---|---|
| Ключ корневого CA | ECDSA P-384 |
| Ключ промежуточного CA | ECDSA P-384 |
| Ключ серверного сертификата | Ed25519 |
| Группа ECDHE | X25519 |
| Набор шифров TLS 1.3 | `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) |
| Индивидуальная задача | Отзыв через CRL: выпустить тестовый лист, отозвать его, выпустить CRL, проверить `openssl verify -crl_check` и `curl --crlfile`; ожидается `certificate revoked` |

Цель работы: на собственном тестовом CA выпустить цепочку X.509, настроить HTTPS-сервер, принимающий только TLS 1.3, проверить цепочку доверия и отзыв сертификата, захватить рукопожатие TLS 1.3, расшифровать его через журнал ключей и разобрать в Wireshark/tshark.

---

## 2. Стенд

Работа выполнена в WSL2:

| Компонент | Версия |
|---|---|
| ОС | Ubuntu 26.04.1 LTS (WSL2, kernel 6.18.58.1) |
| OpenSSL | 3.5.5 |
| nginx | 1.28.3 (Ubuntu) |
| curl | 8.18.0 (OpenSSL 3.5.5) |
| tshark | 4.6.4 |
| tcpdump | 4.99.6 |

Теория проверена на Ubuntu 24.04 / OpenSSL 3.0.13 / nginx 1.24 / curl 8.5 / tshark 4.2.2. Отличия версий на результат не влияют.

Особенности выполнения:

1. Системный nginx уже был запущен, а интерактивный `sudo` в неинтерактивной сессии недоступен. Поэтому для проверки использовался отдельный экземпляр nginx от пользователя с тем же самым `server`-блоком:
   ```bash
   nginx -t -p "$HOME/lab4/nginx" -c "$HOME/lab4/nginx/nginx.conf"
   nginx    -p "$HOME/lab4/nginx" -c "$HOME/lab4/nginx/nginx.conf"
   ```
   В обычном стенде этот блок кладётся в `/etc/nginx/conf.d/lab4.conf`, после чего выполняются `sudo nginx -t && sudo systemctl restart nginx`.
2. Для захвата без `sudo` использован изолированный network namespace:
   ```bash
   unshare -Urn bash -c 'ip link set lo up; tcpdump -i lo -Z root -w - ...'
   ```
   Это настоящий захват loopback-трафика nginx. На обычном стенде достаточно `sudo tcpdump -i lo -w ...`.
3. Каталог работы: `~/lab4` (`/home/user/lab4`). Ключи имеют права `600`, сертификаты — `644`.

Структура каталога:

```text
~/lab4/
├── root/          root.key, root.crt, ca.cnf, crl.pem
├── inter/         inter.key, inter.crt, ca.cnf, index.txt, crl.pem,
│                  crl-bundle.pem
├── server/        server.key, server.crt, fullchain.pem,
│                  revoked.key, revoked.crt
├── client/        handshake.pcap, keys.log
├── nginx/         nginx.conf, lab4.conf, логи и временные каталоги
├── nginx-ns/      конфиг nginx для capture в network namespace
└── logs/          логи выполнения
```

Структура проекта в репозитории (исходные файлы, без секретов):

```text
labs/lab4/
├── README.md                 инструкция по воспроизведению
├── report.md                 этот отчёт
├── .gitignore                исключения для ключей, pcap и keys.log
├── configs/
│   ├── nginx-lab4.conf       server-блок nginx варианта 3
│   ├── inter.ext             расширения промежуточного CA
│   └── server.ext            расширения серверного сертификата
├── scripts/
│   ├── 01-setup-ca.sh
│   ├── 02-check-chain.sh
│   ├── 03-nginx.sh
│   ├── 04-capture.sh
│   ├── 05-crl.sh
│   └── run-all.sh
└── artifacts/
    └── README.md             описание локальных артефактов
```

---

## 3. Теоретический минимум

### 3.1. Иерархия доверия PKI

Доверие в PKI строится от корневого сертификата, который заранее находится в хранилище клиента. Корневой CA подписывает промежуточный CA, промежуточный выпускает конечный (leaf) сертификат сервера. Клиент строит путь от листа до корня и проверяет подпись каждого сертификата открытым ключом его издателя:

\[
Signature = Sign(K_{issuer}, H(TBSCertificate))
\]

Корневой ключ — самый ценный: получивший его может выпустить сертификат для любого имени. Поэтому в реальных системах корень хранят оффлайн, а повседневную выдачу выполняет промежуточный CA.

### 3.2. Расширения X.509 v3

| Расширение | Назначение в работе |
|---|---|
| `basicConstraints` | `CA:TRUE` разрешает выпускать сертификаты, `CA:FALSE` запрещает. `pathlen` ограничивает число промежуточных CA ниже. У промежуточного CA в работе `pathlen:0`: он не может выпускать другие CA |
| `keyUsage` | `keyCertSign` — подпись сертификатов, `cRLSign` — подпись CRL, `digitalSignature` — подпись данных TLS |
| `extendedKeyUsage` | `serverAuth` — сертификат сервера, `clientAuth` — клиента. Несовпадение назначения приводит к отказу |
| `subjectAltName` | DNS-имена и IP-адреса, для которых действителен сертификат. Современные клиенты сверяют имя хоста именно с SAN, а не с CN |
| `nameConstraints` | Ограничивает пространство имён, которые вправе выпускать CA. В варианте 3 не используется |
| `subjectKeyIdentifier` / `authorityKeyIdentifier` | Идентификаторы ключей; помогают найти сертификат издателя при сборке цепочки |

### 3.3. Проверка пути сертификации по RFC 5280

Клиент проверяет:

1. подпись каждого сертификата открытым ключом издателя;
2. попадание текущего времени в интервал `Not Before`–`Not After`;
3. что у каждого CA в цепочке `basicConstraints` разрешает роль CA, `pathlen` не нарушен, а `keyUsage` содержит `keyCertSign`;
4. что EKU подходит для назначения (`serverAuth` для сервера);
5. что сертификат не отозван;
6. что имя хоста, к которому подключился клиент, есть в SAN листа.

Если не проходит хотя бы один шаг, соединение прерывается.

### 3.4. Отзыв: CRL и OCSP

- **CRL** — подписанный CA список серийных номеров отозванных сертификатов. Клиент скачивает список целиком; у списка есть номер версии и `Next Update`. Со временем CRL растёт.
- **OCSP** — клиент спрашивает статус одного сертификата у responder-а. Ответы: `good`, `revoked`, `unknown`; ответ подписан. В работе responder-ом мог бы быть промежуточный CA.

В варианте 3 используется CRL. Отзыв необратим, поэтому отзывается отдельный тестовый лист `revoked.crt`, а не рабочий `server.crt`.

### 3.5. Рукопожатие TLS 1.3

Полное рукопожатие TLS 1.3 занимает 1-RTT:

1. **ClientHello**: версии, шифры, группы ECDHE, `key_share`, `signature_algorithms`, SNI.
2. **ServerHello**: выбранный шифр и `key_share` сервера.
3. Из общего секрета ECDHE и транскрипта по HKDF выводятся ключи рукопожатия. Дальше всё шифруется.
4. **{EncryptedExtensions}**, **{Certificate}**, **{CertificateVerify}**, **{Finished}** — зашифрованная часть.
5. Клиент проверяет цепочку, SAN, подпись `CertificateVerify` и `Finished`, отправляет свой `Finished`, после чего идёт `Application Data`.

ECDHE обязателен, поэтому обеспечивается прямая секретность: утечка ключа сертификата не раскрывает прошлые сеансы. В работе используется группа X25519 (`29`), шифр `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), AEAD-шифрование с проверкой целостности.

### 3.6. Наблюдаемость и журнал ключей

Без ключей видны только `ClientHello` и `ServerHello`: в TLS 1.3 они не шифруются. Сообщения `EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished` передаются внутри записей `application_data` и без ключей не разбираются.

Журнал ключей формата NSS Key Log содержит строки с метками `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`. `Wireshark`/`tshark` читают его через `tls.keylog_file` и расшифровывают захват. Журнал пишет клиент: `curl` и Chromium используют переменную `SSLKEYLOGFILE`, `openssl s_client` — опцию `-keylogfile`. nginx журнал не пишет.

---

## 4. Построение удостоверяющего центра

### 4.1. Корневой CA

```bash
cd ~/lab4

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out root/root.key
chmod 600 root/root.key

openssl req -new -x509 -key root/root.key -sha384 -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt
```

Фактический результат:

```text
subject=C=BY, O=Lab PKI, CN=Lab Root CA
issuer=C=BY, O=Lab PKI, CN=Lab Root CA
serial=40FC97279A80295AD80289BBC1CB85AF5E4B6CE5
notBefore=Dec  8 00:19:35 2026 GMT
notAfter=Dec  5 00:19:35 2036 GMT
```

Фрагмент `openssl x509 -noout -text`:

```text
Signature Algorithm: ecdsa-with-SHA384
Public Key Algorithm: id-ecPublicKey
    Public-Key: (384 bit)
X509v3 Basic Constraints: critical
    CA:TRUE, pathlen:1
X509v3 Key Usage: critical
    Certificate Sign, CRL Sign
X509v3 Subject Key Identifier:
    76:FB:0D:3D:1E:B0:80:37:38:F0:3C:AB:B4:21:B5:21:18:A4:19:D9
```

### 4.2. Промежуточный CA

```bash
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
  -sha384 -days 1825 -extfile inter/inter.ext -out inter/inter.crt
```

Вывод:

```text
Certificate request self-signature ok
subject=C=BY, O=Lab PKI, CN=Lab Intermediate CA
```

Фрагмент сертификата:

```text
Signature Algorithm: ecdsa-with-SHA384
Issuer: C=BY, O=Lab PKI, CN=Lab Root CA
Public Key Algorithm: id-ecPublicKey
    Public-Key: (384 bit)
X509v3 Basic Constraints: critical
    CA:TRUE, pathlen:0
X509v3 Key Usage: critical
    Certificate Sign, CRL Sign
X509v3 Subject Key Identifier:
    8C:89:0E:6D:CB:A4:B9:A0:90:AA:7B:02:01:FE:EC:34:54:1C:0A:13
X509v3 Authority Key Identifier:
    76:FB:0D:3D:1E:B0:80:37:38:F0:3C:AB:B4:21:B5:21:18:A4:19:D9
```

`pathlen:0` означает, что промежуточный CA может выпускать только конечные сертификаты, но не другие CA.

### 4.3. База промежуточного CA

Для выпуска и отзыва нужна база `openssl ca`, потому что `openssl x509 -req` не записывает сертификаты в `index.txt` и отозвать их потом нельзя.

```bash
cd inter
touch index.txt
echo 01 > crlnumber
echo 1000 > serial
cd ..

cat > inter/ca.cnf <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $HOME/lab4/inter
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
```

`default_md = sha384` соответствует ключу промежуточного CA P-384. `unique_subject = no` разрешает повторный выпуск сертификата с тем же Subject — это нужно для тестового `revoked.crt` с тем же `CN=localhost`.

### 4.4. Серверный сертификат с Ed25519 и SAN

```bash
cat > server/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl genpkey -algorithm ED25519 -out server/server.key
chmod 600 server/server.key
openssl req -new -key server/server.key \
  -subj '/C=BY/O=Lab PKI/CN=localhost' \
  -out server/server.csr
openssl ca -config inter/ca.cnf -batch \
  -in server/server.csr -extfile server/server.ext -notext \
  -out server/server.crt

cat server/server.crt inter/inter.crt > server/fullchain.pem
```

Фактический вывод `openssl ca`:

```text
Using configuration from inter/ca.cnf
Check that the request matches the signature
Signature ok
The Subject's Distinguished Name is as follows
countryName           :PRINTABLE:'BY'
organizationName      :ASN.1 12:'Lab PKI'
commonName            :ASN.1 12:'localhost'
Certificate is to be certified until Dec  8 00:19:35 2027 GMT (365 days)

Write out database with 1 new entries
Database updated
```

Фрагмент сертификата:

```text
subject=CN=localhost
issuer=C=BY, O=Lab PKI, CN=Lab Intermediate CA
serial=1000
notBefore=Dec  8 00:19:35 2026 GMT
notAfter=Dec  8 00:19:35 2027 GMT

Signature Algorithm: ecdsa-with-SHA384
Public Key Algorithm: ED25519
    ED25519 Public-Key:
X509v3 Basic Constraints: critical
    CA:FALSE
X509v3 Key Usage: critical
    Digital Signature
X509v3 Extended Key Usage:
    TLS Web Server Authentication
X509v3 Subject Alternative Name:
    DNS:localhost, IP Address:127.0.0.1
X509v3 Subject Key Identifier:
    14:2A:8B:C6:4E:BA:AC:B3:15:3C:09:44:1A:45:06:D9:8A:CD:BD:F3
X509v3 Authority Key Identifier:
    8C:89:0E:6D:CB:A4:B9:A0:90:AA:7B:02:01:FE:EC:34:54:1C:0A:13
```

Важно: ключ субъекта — Ed25519, но подпись сертификата сделана промежуточным CA с ключом P-384, поэтому в поле `Signature Algorithm` стоит `ecdsa-with-SHA384`. Это не ошибка: подписывает издатель, а не владелец сертификата.

---

## 5. Проверка цепочки доверия

### 5.1. Полная цепочка

```bash
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
```

Результат:

```text
server/server.crt: OK
```

### 5.2. Неполная цепочка (негативный тест)

```bash
openssl verify -CAfile root/root.crt server/server.crt
```

Результат:

```text
CN=localhost
error 20 at 0 depth lookup: unable to get local issuer certificate
error server/server.crt: verification failed
```

Без промежуточного сертификата путь не строится. Именно поэтому nginx отдаёт `fullchain.pem`, а не один `server.crt`.

### 5.3. Просроченный сертификат (негативный тест)

```bash
T=$(date -d '+400 days' +%s)
openssl verify -attime "$T" \
  -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
```

Результат:

```text
CN=localhost
error 10 at 0 depth lookup: certificate has expired
error server/server.crt: verification failed
```

Серверный сертификат выпущен на 365 дней. Через 400 дней он просрочен. Для публичных TLS-сертификатов CA/Browser Forum ограничивает срок 398 днями, поэтому 365 дней — допустимый срок.

---

## 6. HTTPS-сервер nginx только на TLS 1.3

Конфигурация варианта 3:

```nginx
server {
    listen 8443 ssl;
    server_name localhost;

    ssl_certificate     /home/user/lab4/server/fullchain.pem;
    ssl_certificate_key /home/user/lab4/server/server.key;

    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;

    location / { return 200 'tls13 ok'; }
}
```

Файл конфигурации в репозитории: `labs/lab4/configs/nginx-lab4.conf` (там путь заменён на `/home/ВАШ_ЛОГИН/...`). Скрипт `scripts/03-nginx.sh` подставляет реальный каталог и порт автоматически.

Проверка:

```bash
nginx -t -p "$HOME/lab4/nginx" -c "$HOME/lab4/nginx/nginx.conf"
```

Результат:

```text
nginx: the configuration file /home/user/lab4/nginx/nginx.conf syntax is ok
nginx: configuration file /home/user/lab4/nginx/nginx.conf test is successful
```

Пояснения:

- `ssl_protocols TLSv1.3` — TLS 1.2 и ниже отключены;
- `ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256` — единственный разрешённый шифр варианта 3;
- `ssl_ecdh_curve X25519` — единственная группа ECDHE;
- `ssl_certificate` указывает на `fullchain.pem` (лист + промежуточный CA), иначе клиент не построит цепочку.

В обычном стенде файл кладётся в `/etc/nginx/conf.d/lab4.conf`, затем:

```bash
sudo nginx -t && sudo systemctl restart nginx
```

---

## 7. Проверка клиентом и негативные тесты

### 7.1. Положительный запрос

```bash
curl -v --noproxy '*' --cacert root/root.crt https://localhost:8443/
```

Ключевые строки фактического вывода:

```text
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
* TLSv1.3 (IN), TLS handshake, Server hello (2):
* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):
* TLSv1.3 (IN), TLS handshake, Certificate (11):
* TLSv1.3 (IN), TLS handshake, CERT verify (15):
* TLSv1.3 (IN), TLS handshake, Finished (20):
* SSL connection using TLSv1.3 / TLS_CHACHA20_POLY1305_SHA256 / x25519 / ED25519
* SSL certificate verified via OpenSSL.
*   subject: CN=localhost
*   issuer: C=BY; O=Lab PKI; CN=Lab Intermediate CA
*   Certificate level 0: Public key type ED25519 (256/128 Bits/secBits), signed using ecdsa-with-SHA384
*   Certificate level 1: Public key type EC/secp384r1 (384/192 Bits/secBits), signed using ecdsa-with-SHA384
*   Certificate level 2: Public key type EC/secp384r1 (384/192 Bits/secBits), signed using ecdsa-with-SHA384
*   subjectAltName: "localhost" matches cert's "localhost"
< HTTP/1.1 200 OK
tls13 ok
```

Итог: `HTTP 200`, тело `tls13 ok`, протокол TLS 1.3, шифр `TLS_CHACHA20_POLY1305_SHA256`, группа `x25519`, ключ сервера `ED25519`, цепочка из трёх сертификатов.

Во всех командах `curl` ниже использован `--noproxy '*'`: в окружении были заданы proxy-переменные. На стенде без прокси эта опция не нужна.

### 7.2. Негативные тесты

Все проверки ниже — **негативные**.

| № | Команда / условие | Фактический результат |
|---|---|---|
| 1 | `curl -sS https://localhost:8443/` без `--cacert` | `curl: (60) ... unable to get local issuer certificate (20)` |
| 2 | `curl -sS --cacert root/root.crt https://127.0.0.2:8443/` | `curl: (60) SSL: no alternative certificate subject name matches target ipv4 address '127.0.0.2'` |
| 3 | Чужой корень: `curl --cacert /tmp/other.crt https://localhost:8443/` | `curl: (60) ... unable to get local issuer certificate (20)` |
| 4 | `( sleep 1 ) \| openssl s_client -connect localhost:8443 -tls1_2 -CAfile root/root.crt` | `tlsv1 alert protocol version ... SSL alert number 70` |
| 5 | `openssl verify -attime $(date -d '+400 days' +%s) ...` | `error 10 at 0 depth lookup: certificate has expired` |
| 6 | Неполная цепочка: `s_server` без `-cert_chain` + `curl` | `curl: (60) ... unable to get local issuer certificate (20)` |
| 7 | Отозванный сертификат (раздел 9) | `error 23 ... certificate revoked`, `curl: (60) ... certificate revoked (23)` |

Точный вывод TLS 1.2:

```text
40D7BF4CC8750000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:
../ssl/record/rec_layer_s3.c:918:SSL alert number 70
```

Это подтверждает, что сервер принимает только TLS 1.3.

---

## 8. Захват рукопожатия и журнал ключей

### 8.1. Захват

Команды на обычном стенде:

```bash
# терминал 1
sudo tcpdump -i lo -w ~/lab4/client/handshake.pcap 'tcp port 8443'

# терминал 2
cd ~/lab4/client
SSLKEYLOGFILE=$HOME/lab4/client/keys.log \
  curl -sS --cacert ../root/root.crt https://localhost:8443/
```

В выполненном варианте без `sudo` захват был сделан в user+network namespace:

```bash
unshare -Urn bash -c '
  ip link set lo up
  nginx -p /home/user/lab4/nginx-ns -c /home/user/lab4/nginx-ns/nginx.conf
  tcpdump -i lo -Z root -U -w - "tcp port 8443" \
    > /home/user/lab4/client/handshake.pcap &
  TCPID=$!
  sleep 0.7
  SSLKEYLOGFILE=/home/user/lab4/client/keys.log \
    curl -sS --noproxy "*" --cacert /home/user/lab4/root/root.crt \
      https://localhost:8443/
  sleep 0.5
  kill -INT $TCPID
'
```

Получено 19 пакетов. Журнал ключей:

```bash
wc -l client/keys.log
cut -d' ' -f1 client/keys.log | sort -u
```

Фактический результат:

```text
5 client/keys.log

CLIENT_HANDSHAKE_TRAFFIC_SECRET
CLIENT_TRAFFIC_SECRET_0
EXPORTER_SECRET
SERVER_HANDSHAKE_TRAFFIC_SECRET
SERVER_TRAFFIC_SECRET_0
```

### 8.2. Без журнала ключей

```bash
tshark -r handshake.pcap -Y tls -T fields \
  -e frame.number -e tls.record.content_type -e tls.handshake.type
```

Фактический результат:

```text
6       22      1
8       22,20   2
10      20
11
12
13
15
16
```

Видны только `ClientHello` (тип 1) и `ServerHello` (тип 2). Далее идут записи `application_data`/`change_cipher_spec`, внутренние сообщения рукопожатия не разбираются. В `_ws.col.Info` это выглядит так:

```text
6    Client Hello (SNI=localhost)
8    Server Hello, Change Cipher Spec, Application Data, Application Data, ...
10   Change Cipher Spec, Application Data
11   Application Data
12   Application Data
13   Application Data
15   Application Data
16   Application Data
```

### 8.3. С журналом ключей

```bash
tshark -r handshake.pcap -o tls.keylog_file:keys.log \
  -Y tls.handshake -T fields -e frame.number -e tls.handshake.type
```

Фактический результат:

```text
6       1
8       2,8,11,15,20
10      20
12      4
13      4
```

Полная картина рукопожатия:

| Кадр | Направление | Сообщения |
|---|---|---|
| 6 | клиент → сервер | `ClientHello` (тип 1) |
| 8 | сервер → клиент | `ServerHello` (2), `EncryptedExtensions` (8), `Certificate` (11), `CertificateVerify` (15), `Finished` (20) |
| 10 | клиент → сервер | `ChangeCipherSpec`, `Finished` (20) |
| 12, 13 | сервер → клиент | `NewSessionTicket` (4) |
| 15 | сервер → клиент | `HTTP/1.1 200 OK` внутри `Application Data` |
| 16 | клиент → сервер | `close_notify` |

Журнал ключей добавил расшифровку `EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished` и `NewSessionTicket`. Без него видны только hello-сообщения.

### 8.4. Параметры варианта 3 в захвате

```bash
tshark -r handshake.pcap -o tls.keylog_file:keys.log \
  -Y 'tls.handshake.type == 2' -T fields \
  -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group
```

```text
0x1303  29
```

- `0x1303` — `TLS_CHACHA20_POLY1305_SHA256`;
- `29` — группа X25519.

SNI и группы:

```bash
tshark -r handshake.pcap -o tls.keylog_file:keys.log \
  -Y 'tls.handshake.type == 1' -T fields \
  -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions_supported_group \
  -e tls.handshake.extensions_key_share_group
```

```text
localhost  0x11ec,0x001d,0x0017,0x001e,0x0018,0x0019,0x0100,0x0101  4588,29
```

Клиент OpenSSL 3.5 предлагал первым гибридную группу `X25519MLKEM768` (`4588`), но также предлагал X25519 (`29`). Сервер по конфигурации `ssl_ecdh_curve X25519` выбрал `29`. Поскольку X25519 был в `key_share` клиента, `HelloRetryRequest` не потребовался.

Сертификат в сообщении `Certificate`:

```text
Certificate Length: 456
    GeneralName: dNSName (2)
        dNSName: localhost
    GeneralName: iPAddress (7)
        iPAddress: 127.0.0.1
Certificate Length: 539
```

Два сертификата: лист и промежуточный CA. Корень клиент берёт из `--cacert`, поэтому в сообщении его нет.

Подпись `CertificateVerify`:

```bash
tshark -r handshake.pcap -o tls.keylog_file:keys.log \
  -Y 'tls.handshake.type == 15' -T fields -e tls.handshake.sig_hash_alg
```

```text
0x0807
```

`0x0807` — `ed25519`. Это соответствует ключу сервера Ed25519. В теории для ECDSA P-256 указан `0x0403`, но в варианте 3 серверный ключ другой, поэтому ожидается именно `0x0807`.

---

## 9. Индивидуальное задание варианта 3: отзыв через CRL

### 9.1. Выпуск тестового листа

Рабочий `server.crt` не отзывается. Выпускается отдельный `revoked.crt` с тем же Subject и SAN:

```bash
openssl genpkey -algorithm ED25519 -out server/revoked.key
chmod 600 server/revoked.key
openssl req -new -key server/revoked.key \
  -subj '/C=BY/O=Lab PKI/CN=localhost' -out server/revoked.csr
openssl ca -config inter/ca.cnf -batch \
  -in server/revoked.csr -extfile server/server.ext -notext \
  -out server/revoked.crt
```

До отзыва:

```bash
openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt
# server/revoked.crt: OK
```

Параметры тестового листа:

```text
subject=CN=localhost
issuer=C=BY, O=Lab PKI, CN=Lab Intermediate CA
serial=1001
notBefore=Dec  8 00:21:47 2026 GMT
notAfter=Dec  8 00:21:47 2027 GMT
```

### 9.2. Отзыв и выпуск CRL

```bash
openssl ca -config inter/ca.cnf -revoke server/revoked.crt
openssl ca -config inter/ca.cnf -gencrl -out inter/crl.pem
```

Фактический вывод:

```text
Using configuration from inter/ca.cnf
Revoking Certificate 1001.
Database updated
Using configuration from inter/ca.cnf
```

Строки базы `inter/index.txt`:

```text
V	271208001935Z		1000	unknown	/CN=localhost
R	271208002147Z	261208002147Z	1001	unknown	/CN=localhost
```

`V` — valid, `R` — revoked. У отозванного листа появилась дата отзыва.

CRL:

```text
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C=BY, O=Lab PKI, CN=Lab Intermediate CA
        Last Update: Dec  8 00:21:47 2026 GMT
        Next Update: Jan  7 00:21:47 2027 GMT
        CRL extensions:
            X509v3 CRL Number:
                1
Revoked Certificates:
    Serial Number: 1001
        Revocation Date: Dec  8 00:21:47 2026 GMT
```

CRL подписан промежуточным CA (ECDSA P-384, SHA-384) и действует 30 дней.

### 9.3. Проверка `openssl verify -crl_check`

Отозванный лист:

```bash
openssl verify -crl_check -CRLfile inter/crl.pem \
  -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt
```

```text
CN=localhost
error 23 at 0 depth lookup: certificate revoked
error server/revoked.crt: verification failed
```

Рабочий лист:

```bash
openssl verify -crl_check -CRLfile inter/crl.pem \
  -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
```

```text
server/server.crt: OK
```

### 9.4. Важный нюанс: `curl --crlfile` проверяет всю цепочку

`curl` с OpenSSL-бэкендом включает флаги `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL`, то есть требует CRL не только для листа, но и для промежуточного сертификата. Если передать только CRL промежуточного CA, даже валидный серверный сертификат не пройдёт:

```bash
curl -sS --cacert root/root.crt --crlfile inter/crl.pem \
  https://localhost:8443/
```

```text
curl: (60) SSL certificate OpenSSL verify result:
unable to get certificate CRL (3)
```

Поэтому был выпущен CRL корневого CA (у корня пустая база `index.txt`, но CRL нужен для проверки промежуточного сертификата):

```bash
touch root/index.txt
echo 1000 > root/serial
echo 01 > root/crlnumber

cat > root/ca.cnf <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = $HOME/lab4/root
database         = \$dir/index.txt
new_certs_dir    = \$dir
serial           = \$dir/serial
crlnumber        = \$dir/crlnumber
certificate      = \$dir/root.crt
private_key      = \$dir/root.key
default_md       = sha384
default_crl_days = 30
policy           = policy_any

[ policy_any ]
commonName       = supplied
EOF

openssl ca -config root/ca.cnf -gencrl -out root/crl.pem
cat inter/crl.pem root/crl.pem > inter/crl-bundle.pem
```

CRL корня:

```text
Signature Algorithm: ecdsa-with-SHA384
Issuer: C=BY, O=Lab PKI, CN=Lab Root CA
Last Update: Dec  8 00:21:47 2026 GMT
Next Update: Jan  7 00:21:47 2027 GMT
X509v3 CRL Number: 1
No Revoked Certificates.
```

Проверка всей цепочки:

```bash
openssl verify -crl_check_all -CRLfile inter/crl-bundle.pem \
  -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
# server/server.crt: OK

openssl verify -crl_check_all -CRLfile inter/crl-bundle.pem \
  -CAfile root/root.crt -untrusted inter/inter.crt server/revoked.crt
# error 23 at 0 depth lookup: certificate revoked
```

### 9.5. Проверка через curl

Положительный контроль — рабочий сервер nginx на 8443:

```bash
curl -sS --cacert root/root.crt --crlfile inter/crl-bundle.pem \
  https://localhost:8443/
```

```text
tls13 ok
```

Отрицательный тест — отозванный лист, поднятый через `openssl s_server` на 8453:

```bash
openssl s_server -accept 8453 \
  -cert server/revoked.crt -key server/revoked.key \
  -cert_chain inter/inter.crt \
  -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups X25519 -www &
sleep 1

curl -sS --cacert root/root.crt --crlfile inter/crl-bundle.pem \
  https://localhost:8453/
```

Фактический результат:

```text
curl: (60) SSL certificate OpenSSL verify result: certificate revoked (23)
```

`-cert_chain inter/inter.crt` обязателен: без него `s_server` отдаёт только лист, и клиент не построит цепочку.

### 9.6. Наблюдение в Wireshark

Статус отзыва не передаётся в TLS-рукопожатии. Клиент получает `Certificate` с цепочкой, после чего сам проверяет CRL (в работе — из файла `--crlfile`). Поэтому в pcap видно только цепочку сертификатов; факт отзыва доказывается выводом `openssl verify` и `curl`:

- `openssl verify -crl_check` → `error 23 ... certificate revoked`;
- `curl --crlfile inter/crl-bundle.pem` → `certificate revoked (23)`;
- с рабочим сертификатом и тем же CRL-bundle → `HTTP 200`.

Это ожидаемое поведение: CRL — локальная проверка клиента, а не сообщение рукопожатия.

---

## 10. Выводы

1. Построен трёхуровневый PKI: корневой CA (ECDSA P-384), промежуточный CA с `pathlen:0` (ECDSA P-384) и серверный лист с ключом Ed25519, SAN `localhost`/`127.0.0.1` и EKU `serverAuth`.
2. Цепочка проверяется при наличии промежуточного сертификата; без него клиент получает `unable to get local issuer certificate`, что подтверждает необходимость `fullchain.pem` на сервере.
3. nginx настроен только на TLS 1.3 с `TLS_CHACHA20_POLY1305_SHA256` и X25519; `curl` подтверждает TLS 1.3, ChaCha20, X25519, ключ сервера Ed25519 и успешную проверку цепочки.
4. Негативные тесты подтверждают: без корня, с чужим корнем, при имени вне SAN, при TLS 1.2 и при истёкшем сертификате соединение отвергается.
5. Захват tshark без ключей показывает только `ClientHello`/`ServerHello`; журнал ключей открывает `EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished` и `NewSessionTicket`. В захвате подтверждены `0x1303`, группа `29`, SNI `localhost`, SAN и подпись Ed25519 (`0x0807`).
6. Задание варианта 3 выполнено: тестовый лист отозван, CRL выпущен, `openssl verify -crl_check` и `curl --crlfile` дают `certificate revoked`. Дополнительно установлено, что `curl --crlfile` требует CRL для всей цепочки (лист + промежуточный CA), поэтому используется объединённый `crl-bundle.pem`.

---

## Приложение. Основные артефакты и файлы проекта

Рабочие артефакты создаются в `$LAB_DIR` (по умолчанию `~/lab4`):

| Файл | Назначение |
|---|---|
| `root/root.key`, `root/root.crt` | корневой CA |
| `inter/inter.key`, `inter/inter.crt`, `inter/ca.cnf` | промежуточный CA и его база |
| `server/server.key`, `server/server.crt`, `server/fullchain.pem` | рабочий серверный сертификат |
| `server/revoked.key`, `server/revoked.crt` | тестовый отозванный сертификат |
| `inter/index.txt` | база выпущенных/отозванных сертификатов |
| `inter/crl.pem` | CRL промежуточного CA |
| `root/crl.pem` | CRL корневого CA |
| `inter/crl-bundle.pem` | CRL intermediate + root для `curl --crlfile` |
| `client/handshake.pcap` | захват рукопожатия TLS 1.3 |
| `client/keys.log` | журнал ключей NSS |

Исходные файлы в репозитории:

| Файл | Назначение |
|---|---|
| `labs/lab4/README.md` | инструкция по воспроизведению |
| `labs/lab4/report.md` | итоговый отчёт |
| `labs/lab4/.gitignore` | исключения для секретов и артефактов |
| `labs/lab4/configs/nginx-lab4.conf` | конфигурация nginx варианта 3 |
| `labs/lab4/configs/inter.ext` | расширения промежуточного CA |
| `labs/lab4/configs/server.ext` | расширения серверного сертификата |
| `labs/lab4/scripts/01-setup-ca.sh` | генерация CA и сертификатов |
| `labs/lab4/scripts/02-check-chain.sh` | проверка цепочки и X.509 |
| `labs/lab4/scripts/03-nginx.sh` | запуск nginx |
| `labs/lab4/scripts/04-capture.sh` | захват и журнал ключей |
| `labs/lab4/scripts/05-crl.sh` | CRL и проверка отзыва |
| `labs/lab4/scripts/run-all.sh` | полный прогон |

Приватные ключи, `keys.log` и pcap в репозиторий не добавляются.

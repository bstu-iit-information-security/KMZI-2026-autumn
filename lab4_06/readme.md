# Лабораторная работа №4. PKI, HTTPS и TLS 1.3

**Вариант 6: HelloRetryRequest (HRR) при несовпадении групп ECDHE**

В ходе выполнения работы использовались три окна терминала (WSL Ubuntu), чтобы разделить процессы настройки сервера, захвата трафика и генерации клиентских запросов.

---

# 🖥️ Терминал 1 (Левый): Создание PKI, настройка сервера и анализ

В этом терминале выполнялась основная работа: создание сертификатов, настройка Nginx и анализ перехваченного трафика.

## 1. Создание удостоверяющего центра (CA)

Первая задача состояла в создании инфраструктуры открытых ключей (PKI), включающей:

- Корневой CA;
- Промежуточный CA;
- Серверный сертификат.

### Создание корневого CA (ECDSA P-384)

Генерация закрытого ключа:

```bash
openssl genpkey -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-384 \
  -out root/root.key
```

Создание самоподписанного сертификата:

```bash
openssl req -new -x509 \
  -key root/root.key \
  -sha384 \
  -days 3650 \
  -subj '/C=BY/O=Lab PKI/CN=Lab Root CA P384' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash' \
  -out root/root.crt
```

### Создание промежуточного CA (ECDSA P-384)

Файл расширений:

```bash
cat > inter/inter.ext <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
```

Затем был сгенерирован ключ, создан CSR и выпущен сертификат, подписанный корневым центром сертификации.

### Создание серверного сертификата (ECDSA P-256)

Файл расширений:

```bash
cat > server/server.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
```

Генерация серверного ключа:

```bash
openssl genpkey -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-256 \
  -out server/server.key
```

Выпуск сертификата через промежуточный CA:

```bash
openssl ca -config inter/ca.cnf \
  -batch \
  -in server/server.csr \
  -extfile server/server.ext \
  -notext \
  -out server/server.crt
```

Проверка цепочки сертификатов:

```bash
openssl verify \
  -CAfile root/root.crt \
  -untrusted inter/inter.crt \
  server/server.crt
```

Проверка используемых эллиптических кривых:

```bash
openssl x509 -in root/root.crt -noout -text | grep "ASN1 OID"

openssl x509 -in server/server.crt -noout -text | grep "ASN1 OID"
```

**Скриншоты:** `1_1`, `1_2`, `1_3`

---

## 2. Настройка Nginx (HTTPS только TLS 1.3)

### Формирование полной цепочки сертификатов

```bash
cat server/server.crt inter/inter.crt > server/fullchain.pem
```

### Конфигурация Nginx

Файл `/etc/nginx/conf.d/lab4.conf`:

```nginx
server {
    listen 8443 ssl;
    server_name localhost;

    ssl_certificate     /home/solovchuk/lab4_var6/server/fullchain.pem;
    ssl_certificate_key /home/solovchuk/lab4_var6/server/server.key;

    ssl_protocols TLSv1.3;

    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve P-384;

    location / {
        return 200 'tls13 ok';
    }
}
```

### Проверка конфигурации

```bash
sudo nginx -t && sudo systemctl restart nginx
```

После успешной проверки конфигурации сервер начал принимать TLS 1.3 подключения.

**Скриншоты:** `3_1` – `3_5`

---

## 3. Проверка работы и негативные тесты

### Успешное подключение

```bash
curl -v --cacert root/root.crt \
  https://localhost:8443/
```

Результат:

```text
tls13 ok
HTTP/1.1 200 OK
```

### Негативный тест №1: отсутствует доверенный корневой сертификат

```bash
curl -v https://localhost:8443/
```

Результат:

```text
unable to get local issuer certificate
```

### Негативный тест №2: неверное имя хоста

```bash
curl -v --cacert root/root.crt \
  https://127.0.0.2:8443/
```

Результат:

```text
no alternative certificate subject name matches target host name
```

### Негативный тест №3: доверие к ложному корневому сертификату

Использование стороннего корневого сертификата привело к ошибке:

```text
curl: (60)
```

### Негативный тест №4: попытка TLS 1.2

```bash
curl --tls-max 1.2 \
  --cacert root/root.crt \
  https://localhost:8443/
```

Результат:

```text
alert protocol version (70)
```

**Скриншоты:** `3_1` – `3_5`

---

## 4. Анализ трафика в Wireshark (tshark)

После захвата трафика он был расшифрован с использованием файла `keys.log`.

### Обнаруженные сообщения TLS 1.3

- ServerHello
- EncryptedExtensions
- Certificate
- CertificateVerify
- Finished
- NewSessionTicket

### Извлечённые параметры

| Параметр | Значение |
|-----------|-----------|
| Cipher Suite | 0x1302 (TLS_AES_256_GCM_SHA384) |
| ECDHE Group | 24 (P-384) |
| SNI | localhost |
| Signature Algorithm | 0x0403 |

**Скриншоты:** `3_5`, `4_1`

---

## 5. Выполнение задания варианта 6: HelloRetryRequest (HRR)

Для генерации HRR использовались:

- `openssl s_server`
- `openssl s_client`

Сервер принимал только группу **P-384**, тогда как клиент сначала предлагал **X25519**.

### Запуск сервера

```bash
openssl s_server \
  -accept 8453 \
  -cert server/server.crt \
  -key server/server.key \
  -cert_chain inter/inter.crt \
  -tls1_3 \
  -groups P-384 \
  -ciphersuites TLS_AES_256_GCM_SHA384 \
  -www
```

**Скриншот:** `2_1`

### Запуск клиента

```bash
( sleep 1 ) | openssl s_client \
  -connect localhost:8453 \
  -servername localhost \
  -CAfile root/root.crt \
  -tls1_3 \
  -groups X25519:P-384 \
  -brief \
  -msg
```

Из вывода видно:

1. Клиент отправляет первый `ClientHello`.
2. Сервер отвечает `HelloRetryRequest`.
3. Клиент повторно отправляет `ClientHello` уже с группой `P-384`.
4. Рукопожатие завершается успешно.

В конце присутствуют строки:

```text
Verification: OK
Peer Temp Key: ECDH, secp384r1
```

**Скриншоты:** `3_1` – `3_5`

### Анализ трафика HRR

С использованием `tcpdump` и `tshark` было подтверждено наличие пакета **HelloRetryRequest**.

---

# 📡 Терминал 2 (Средний): Захват трафика

Задача данного терминала заключалась в записи TLS-трафика.

### Начало захвата

```bash
sudo tcpdump -i lo \
  -w ~/lab4_var6/client/handshake.pcap \
  'tcp port 8443'
```

Команда начала прослушивать интерфейс `lo` и сохранять пакеты в файл.

### Остановка захвата

После завершения клиентского подключения захват был остановлен комбинацией:

```text
Ctrl + C
```

В результате было зафиксировано:

```text
21 packets captured
```

---

# 🚀 Терминал 3 (Правый): Генерация клиентского трафика

### Выполнение запроса с журналированием ключей

```bash
SSLKEYLOGFILE=keys.log \
curl -sS \
  --cacert ../root/root.crt \
  https://localhost:8443/
```

Ответ сервера:

```text
tls13 ok
```

### Проверка файла ключей

```bash
wc -l keys.log
```

В файле было записано **5 строк**.

Эти ключи впоследствии использовались для расшифровки TLS-трафика.

**Скриншот:** `7_1`

---

# 🦈 Графический Wireshark

Файл `handshake.pcap` был открыт в Wireshark.

Для расшифровки трафика был подключён файл `keys.log`:

```text
Edit → Preferences → Protocols → TLS
```

В поле:

```text
(Pre)-Master-Secret log filename
```

был указан путь к `keys.log`.

После применения фильтра:

```text
tls.handshake
```

были просмотрены все сообщения рукопожатия TLS.

На скриншотах видно:

- пакет №8 содержит **HelloRetryRequest (HRR)**;
- пакет №11 содержит расшифрованное сообщение **Certificate** с `dNSName: localhost`.

**Скриншоты:** `8_1`, `8_2`

---

# 🏁 Вывод

В ходе лабораторной работы была успешно развернута тестовая инфраструктура PKI, включающая корневой и промежуточный удостоверяющие центры, а также серверный сертификат. Был настроен сервер Nginx, принимающий соединения исключительно по протоколу TLS 1.3, проведены позитивные и негативные тесты безопасности, а также выполнена расшифровка TLS-трафика с использованием файла журналирования ключей.

Дополнительно был исследован механизм **HelloRetryRequest (HRR)**. Было подтверждено, что HRR возникает в ситуации, когда клиент отправляет `key_share` для группы, не поддерживаемой сервером. В рассматриваемом варианте клиент первоначально предлагал группу **X25519**, тогда как сервер принимал только **P-384**. Сервер отправлял сообщение **HelloRetryRequest** с указанием требуемой группы, после чего клиент повторно отправлял `ClientHello`, и TLS 1.3 рукопожатие успешно завершалось.

Таким образом, все требования варианта №6 выполнены в полном объёме.
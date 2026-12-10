# Лабораторная работа №4. PKI, HTTPS и TLS 1.3 — вариант 10 (EKU)

Стенд: Ubuntu 24.04, OpenSSL 3.0.13, nginx 1.24.0, curl 8.5.0, tshark 4.2.2.

## Параметры варианта 10

| Параметр | Значение |
|---|---|
| Ключ корня и промежуточного CA | ECDSA P-384 (secp384r1), подпись SHA-384 |
| Ключ сервера | RSA-2048 |
| Группа ECDHE | X25519 |
| Набор шифров | TLS_AES_256_GCM_SHA384 (0x1302) |
| Протокол | только TLSv1.3 |
| Задача | EKU: лист только с `clientAuth`, `openssl verify -purpose sslserver` даёт `unsuitable certificate purpose` |
| Порты | 8443 (обычный сервер), 9443 (сервер с `clientAuth`-листом) |

## Запуск

```bash
sudo apt install openssl curl nginx-light tshark tcpdump
bash lab4-variant10.sh all        # всё сразу
bash lab4-variant10.sh ca         # или по шагам: clean | ca | certs | nginx | tests | eku | crl | capture | analyze | collect
```

Скрипт создаёт каталог `~/lab4` и конфиг `/etc/nginx/conf.d/lab4.conf`. Для `nginx`, `tcpdump` нужен `sudo` (переменная `SUDO`). Закрытые ключи остаются только в `~/lab4`.

Отличия от методички: под вариант взят P-384 вместо P-256 (`-sha384`, `default_md = sha384`), ключ сервера RSA-2048, в `curl` добавлен `-sS`. Выполнялось в контейнере под root, nginx перезапускался без systemd (`nginx -s stop; nginx`), в обычной системе скрипт использует `systemctl restart nginx`.

## Конфигурация nginx (`/etc/nginx/conf.d/lab4.conf`)

```nginx
server {
    listen 8443 ssl;
    server_name localhost;
    ssl_certificate     /root/lab4/server/fullchain.pem;
    ssl_certificate_key /root/lab4/server/server.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve X25519;
    ssl_session_tickets on;
    location / { return 200 'tls13 ok'; }
}

# сервер с clientAuth-листом (задача варианта 10)
server {
    listen 9443 ssl;
    server_name localhost;
    ssl_certificate     /root/lab4/server/clientonly-fullchain.pem;
    ssl_certificate_key /root/lab4/server/clientonly.key;
    ssl_protocols TLSv1.3;
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
    ssl_ecdh_curve X25519;
    location / { return 200 'clientonly cert'; }
}
```

`nginx -t`:

```
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
```

---

## Сертификаты (`openssl x509 -noout -text`)

### 1. Корневой сертификат root/root.crt

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            12:f1:d9:37:25:ee:72:7a:e2:5c:76:cd:4f:17:fe:fe:91:d6:4e:d5
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = BY, O = Lab PKI, CN = Lab Root CA
        Validity
            Not Before: Dec 10 00:18:35 2026 GMT
            Not After : Dec  7 00:18:35 2036 GMT
        Subject: C = BY, O = Lab PKI, CN = Lab Root CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:fb:05:4c:c8:50:4a:c4:e6:1e:b2:84:4f:eb:34:
                    32:7b:1a:c6:bc:b6:43:81:8f:86:01:ff:cb:30:b0:
                    5f:0c:bb:e6:93:65:82:3e:0e:3e:96:4f:c8:1c:00:
                    d5:6d:02:c8:38:14:19:91:cc:8a:5b:ea:52:cc:ec:
                    81:86:28:02:8d:1b:ee:df:83:81:29:62:d3:0f:2d:
                    52:dd:c7:ec:54:72:c3:86:cb:11:d7:a0:fc:c9:87:
                    63:de:db:46:c9:94:d0
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Authority Key Identifier: 
                B2:E3:E7:75:8D:5C:35:F2:88:0A:9F:64:88:A8:B0:E0:84:6D:52:BB
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:1
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                B2:E3:E7:75:8D:5C:35:F2:88:0A:9F:64:88:A8:B0:E0:84:6D:52:BB
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:65:02:30:1a:ef:33:df:38:3a:f3:39:48:e3:de:6c:69:d1:
        81:b9:a7:db:41:64:b4:c9:74:cb:f4:7b:c3:a7:90:92:98:6f:
        63:c7:60:c5:50:b2:3f:fa:d6:9d:c1:81:28:0e:f8:0b:02:31:
        00:c7:d5:ec:90:7f:7e:48:77:d9:fb:ef:6e:43:90:64:bc:c5:
        22:73:a8:f7:26:e6:04:70:8f:1c:a4:e5:89:5f:76:9a:46:8d:
        7e:36:cd:4f:36:bd:f6:1c:8c:14:7d:bb:c2
```

Комментарий к root.crt. Самоподписанный (Issuer = Subject = Lab Root CA). Ключ ECDSA P-384, подпись ecdsa-with-SHA384. `basicConstraints: CA:TRUE, pathlen:1` разрешает одному промежуточному CA стоять ниже. `keyUsage: keyCertSign, cRLSign`: только подпись сертификатов и CRL. SKI = AKI = B2:E3:E7:75:8D:5C:35:F2:88:0A:9F:64:88:A8:B0:E0:84:6D:52:BB: для самоподписанного сертификата OpenSSL 3.x сам добавляет AKI.

### 2. Промежуточный сертификат inter/inter.crt

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            1b:f4:48:a1:97:09:0c:7b:89:df:95:3d:3d:d8:3d:f2:2e:5d:1b:a5
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = BY, O = Lab PKI, CN = Lab Root CA
        Validity
            Not Before: Dec 10 00:18:35 2026 GMT
            Not After : Dec  9 00:18:35 2031 GMT
        Subject: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:90:84:fd:4e:35:a4:e8:6e:13:13:00:64:c3:e3:
                    dc:40:4d:34:b5:87:49:75:ba:62:41:88:94:93:ee:
                    80:63:49:0a:ea:9a:8e:ba:af:57:ab:4b:de:7f:34:
                    0d:74:b9:93:e3:42:c3:a6:7c:43:ea:35:86:46:4d:
                    46:ea:49:e1:8d:82:e4:26:2c:16:f7:c2:e6:fc:d0:
                    75:87:2a:7b:89:97:84:eb:f7:64:35:23:be:0a:4b:
                    98:17:4c:93:8f:80:53
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 Key Usage: critical
                Certificate Sign, CRL Sign
            X509v3 Subject Key Identifier: 
                A0:FA:C7:FD:3D:C9:B5:1A:36:27:6C:85:BA:ED:31:FF:AA:8C:76:4E
            X509v3 Authority Key Identifier: 
                B2:E3:E7:75:8D:5C:35:F2:88:0A:9F:64:88:A8:B0:E0:84:6D:52:BB
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:65:02:31:00:d8:0a:b9:48:01:09:a6:be:7e:f3:fd:9d:47:
        bf:99:fb:fa:da:4b:ee:c6:c4:b6:09:83:d3:23:fd:05:23:92:
        63:d2:44:80:86:76:eb:69:a3:dc:4d:25:77:a3:33:56:c2:02:
        30:12:92:9f:c3:54:5d:c1:a6:a9:f6:ca:87:94:29:e1:69:a6:
        cc:f0:3f:fe:51:e3:26:98:9b:01:67:1f:c7:20:8a:2b:54:75:
        03:3f:2b:75:b4:83:23:63:8d:13:b9:7d:00
```

Комментарий к inter.crt. Issuer = Lab Root CA, Subject = Lab Intermediate CA, подписан корнем. `pathlen:0` запрещает выпускать под ним другие CA (листовые можно). AKI = B2:E3:E7:75:8D:5C:35:F2:88:0A:9F:64:88:A8:B0:E0:84:6D:52:BB = SKI корня, цепочка сходится. Этим сертификатом подписаны server.crt, clientonly.crt и revoked.crt.

### 3. Серверный сертификат server/server.crt

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4096 (0x1000)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Validity
            Not Before: Dec 10 00:18:35 2026 GMT
            Not After : Dec 10 00:18:35 2027 GMT
        Subject: CN = localhost
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Modulus:
                    00:bc:56:db:f4:1b:e5:6e:26:ea:f3:49:1d:f9:44:
                    64:3d:dc:dd:45:86:34:5a:e6:2b:65:7c:ad:0d:2d:
                    71:9c:1f:45:90:26:63:40:69:6c:d9:bc:90:1f:26:
                    7e:ae:6f:c5:80:e9:69:b2:6a:b0:2c:da:6f:c7:7f:
                    1a:27:f3:a0:cb:6c:9e:6f:fd:9b:75:59:f3:6f:70:
                    1e:b9:0a:c2:38:d1:8b:5e:64:f5:90:3f:f9:53:91:
                    ba:0d:cf:6c:61:1b:1f:cd:87:e1:fd:53:f2:92:c7:
                    84:0d:fa:6d:3f:1e:ac:1f:4e:4d:1f:4b:d8:9a:d4:
                    2d:cc:e4:e8:2e:9b:75:38:ce:9f:1f:71:6b:58:1e:
                    38:93:3b:61:75:c3:a4:a3:b1:3d:f3:56:93:fd:13:
                    44:ba:1f:6d:b7:8f:61:bb:3c:c7:b6:3a:03:7b:66:
                    2c:ab:19:fa:8e:f0:78:f5:92:1d:aa:bf:27:30:a5:
                    e5:32:b4:2a:5b:09:67:f0:a4:d7:5f:09:ab:fa:63:
                    53:d2:43:fa:db:0d:67:55:f2:3a:04:8f:bd:fd:3e:
                    90:2c:6e:4f:02:e9:f2:97:b0:f6:b8:36:43:f9:13:
                    12:94:e5:c0:2f:5d:9f:f0:2c:ae:3b:d7:94:6a:08:
                    be:08:38:83:db:d5:a4:8c:63:61:37:07:0e:72:b7:
                    a8:99
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Key Identifier: 
                94:DC:A4:4D:AC:94:D1:29:DD:DE:4F:78:80:37:2E:37:D4:A1:29:93
            X509v3 Authority Key Identifier: 
                A0:FA:C7:FD:3D:C9:B5:1A:36:27:6C:85:BA:ED:31:FF:AA:8C:76:4E
            X509v3 Subject Alternative Name: 
                DNS:localhost, IP Address:127.0.0.1
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:65:02:30:4d:f3:7d:94:ee:1b:79:a0:ec:bd:03:f8:7f:e4:
        e3:32:b5:76:3e:f5:eb:58:5c:19:b5:9c:b0:dc:8a:44:cf:92:
        01:cc:39:17:28:fc:76:28:1f:2e:c6:1d:15:f0:e8:af:02:31:
        00:a9:cc:2b:18:d8:00:23:df:e0:af:dd:b2:b7:bb:cf:6d:7a:
        fb:cf:bd:a6:18:ee:da:7d:ba:6a:90:c4:8c:c1:3c:80:14:c2:
        a8:11:d6:73:99:f6:a2:3c:d8:1f:65:09:9d
```

Комментарий к server.crt. Ключ RSA-2048, подпись ecdsa-with-SHA384 (издатель, промежуточный CA, имеет ключ ECDSA): алгоритм ключа владельца и алгоритм подписи издателя независимы. `CA:FALSE`, EKU `serverAuth`, SAN = `DNS:localhost, IP:127.0.0.1`: по нему curl сверяет имя хоста (CN для этого не используется). AKI = A0:FA:C7:FD:3D:C9:B5:1A:36:27:6C:85:BA:ED:31:FF:AA:8C:76:4E = SKI промежуточного. В Subject только `CN = localhost`, без C и O: политика `policy_any` в `inter/ca.cnf` содержит только `commonName = supplied`; на проверку TLS это не влияет.

### 4. Сертификат для задачи варианта server/clientonly.crt

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4097 (0x1001)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Validity
            Not Before: Dec 10 00:18:36 2026 GMT
            Not After : Dec 10 00:18:36 2027 GMT
        Subject: CN = localhost
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Modulus:
                    00:91:f9:14:83:94:81:49:0c:4a:01:48:45:a9:4b:
                    43:26:ea:c9:90:72:a0:c2:8e:7a:1a:9d:9d:88:46:
                    51:f0:c1:ee:7d:2b:e3:89:1f:f0:f8:e0:91:09:1d:
                    5b:b8:66:c3:0d:a9:c7:c8:4a:54:53:51:6a:f0:85:
                    bc:cd:95:85:99:8f:51:2b:26:53:f5:87:81:fa:ba:
                    50:26:cb:70:eb:29:cf:f6:9b:8f:ab:09:c6:71:34:
                    0d:76:a6:67:f9:ac:07:df:ba:f1:f4:20:ec:b4:26:
                    34:7e:98:5e:ed:17:45:fd:63:f9:22:23:34:0b:4b:
                    aa:87:d0:bb:5a:65:20:94:52:e4:95:04:25:26:b6:
                    98:2a:b3:b6:ce:60:9e:41:8f:94:7a:ae:6a:ed:63:
                    04:bb:fa:5f:93:45:11:72:b1:58:37:14:6d:a1:cd:
                    0e:70:9f:2f:52:f1:5a:7c:7d:eb:c2:18:77:2a:d4:
                    9f:68:42:6a:5f:e2:9f:58:3b:6a:32:c3:61:4d:50:
                    a2:3c:9c:e0:9a:95:b3:70:50:d8:92:d2:cc:b6:76:
                    94:aa:a2:4f:a8:e9:76:7d:ee:9f:d0:6b:62:86:6b:
                    13:4a:7e:00:5a:99:56:d2:63:e5:be:e7:65:04:49:
                    6f:99:0b:dc:4e:2f:9e:73:ec:f9:ea:9a:94:1b:52:
                    e7:71
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Client Authentication
            X509v3 Subject Key Identifier: 
                77:A4:AB:9E:C8:B4:06:69:37:0C:6D:77:4B:1F:C5:7E:EA:85:0C:22
            X509v3 Authority Key Identifier: 
                A0:FA:C7:FD:3D:C9:B5:1A:36:27:6C:85:BA:ED:31:FF:AA:8C:76:4E
            X509v3 Subject Alternative Name: 
                DNS:localhost, IP Address:127.0.0.1
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:65:02:31:00:b7:71:5c:25:88:be:ea:4f:9a:bd:2d:ed:37:
        01:7f:e8:a8:f1:65:65:0c:85:80:8e:6e:ba:1c:b9:60:14:32:
        64:9a:6b:ac:65:ee:5b:99:da:77:61:f3:80:89:f2:03:a9:02:
        30:60:e4:94:1a:6b:d1:51:89:65:28:35:6e:b3:4a:ac:57:93:
        55:11:d5:e0:7c:ec:63:e7:61:07:e6:49:82:e1:95:b7:ea:af:
        25:c8:6d:53:73:1d:bd:17:a6:82:5e:0d:1c
```

Комментарий к clientonly.crt. Выпущен так же, как server.crt (тот же SAN, `keyUsage: digitalSignature`, RSA-2048), но EKU только `clientAuth` (1.3.6.1.5.5.7.3.2). Именно это расширение делает его непригодным как серверный.

### 5. Тестовый отозванный сертификат server/revoked.crt

```
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 4098 (0x1002)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Validity
            Not Before: Dec 10 00:18:36 2026 GMT
            Not After : Dec 10 00:18:36 2027 GMT
        Subject: CN = revoked.local
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Modulus:
                    00:b7:f1:a7:ed:73:04:55:b6:43:dd:87:30:b0:8b:
                    92:b8:ae:74:f7:5e:f4:61:0b:4e:48:f7:7e:ac:00:
                    75:a8:d1:18:a0:67:a6:4b:00:d9:97:d9:e2:d2:b4:
                    db:03:22:a4:2a:00:e2:47:00:75:da:4c:76:f8:4f:
                    e2:66:6b:7b:f9:56:45:dd:78:76:c5:c2:7a:90:78:
                    d7:6c:b4:63:2c:18:a1:5b:66:85:e5:46:3b:9b:6e:
                    ba:1c:d5:e9:47:8d:0a:9c:26:2d:3d:fa:c5:ba:76:
                    8d:f4:26:31:3c:bf:b9:d7:02:cc:b0:a4:9a:52:1b:
                    e4:5c:1c:cf:04:b7:70:25:20:5f:b1:eb:39:ad:7a:
                    80:44:2b:b0:19:db:3e:0f:4d:78:72:4d:2d:54:15:
                    60:09:af:e8:d2:1c:aa:f1:76:3e:7b:4e:64:2c:a2:
                    62:dc:66:b1:c7:bc:b6:27:a2:fd:7e:f6:7e:93:e3:
                    6b:3c:2c:86:f3:c3:57:01:e4:56:50:f3:14:98:59:
                    f4:95:13:85:8d:1b:4f:2f:68:e2:98:98:ab:fd:75:
                    5e:2f:17:21:c3:82:b7:34:d8:ed:07:2e:75:de:db:
                    d0:d8:d8:68:c9:01:d0:5d:34:a4:bb:96:66:a4:35:
                    c9:4a:00:a4:98:0d:03:16:91:8d:11:ff:26:ca:aa:
                    91:c7
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:FALSE
            X509v3 Key Usage: critical
                Digital Signature
            X509v3 Extended Key Usage: 
                TLS Web Server Authentication
            X509v3 Subject Key Identifier: 
                54:3F:6B:B1:2A:EB:39:3B:71:10:BC:3E:0F:9A:4D:48:3F:5A:C1:0F
            X509v3 Authority Key Identifier: 
                A0:FA:C7:FD:3D:C9:B5:1A:36:27:6C:85:BA:ED:31:FF:AA:8C:76:4E
            X509v3 Subject Alternative Name: 
                DNS:revoked.local
    Signature Algorithm: ecdsa-with-SHA384
    Signature Value:
        30:64:02:30:60:d1:0c:7e:df:d8:b9:da:1f:48:16:0f:bc:7f:
        52:71:cd:25:63:c2:fd:f3:2a:01:0f:b3:16:eb:a3:85:4b:e8:
        af:8b:b2:f5:78:62:36:7d:79:e8:14:89:eb:80:ad:bc:02:30:
        43:f4:33:75:88:d6:1c:f5:a8:6a:a9:7d:fb:dd:70:fd:75:5b:
        06:2f:9e:ba:1c:ea:8e:32:81:49:a1:f4:b3:48:be:9d:73:e4:
        0d:80:15:6b:78:48:b5:65:7b:e6:8c:4e
```

Комментарий к revoked.crt. Отдельный тестовый лист, а не server.crt, чтобы отзыв не сломал рабочий nginx. Серийник 0x1002 попал в `index.txt` со статусом R и в `crl.pem`.

### 6. База удостоверяющего центра (после CRL-теста)

`inter/index.txt`:

```
V	271210001835Z		1000	unknown	/CN=localhost
V	271210001836Z		1001	unknown	/CN=localhost
R	271210001836Z	261210001847Z	1002	unknown	/CN=revoked.local
```

Колонки: статус (V валиден, R отозван), дата истечения, дата отзыва (пусто для V), серийник, `unknown`, subject. `inter/serial` (следующий серийник): `1003`. `inter/crlnumber` (номер следующего CRL): `02`.

`structure/serials.txt` (серийник, статус, subject):

```
1000	V	/CN=localhost
1001	V	/CN=localhost
1002	R	/CN=revoked.local
```

---

## Проверка цепочки

```
$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
server/server.crt: OK
[exit=0]

$ openssl verify -CAfile root/root.crt server/server.crt
CN = localhost
error 20 at 0 depth lookup: unable to get local issuer certificate
error server/server.crt: verification failed
[exit=2]
X509v3 Basic Constraints: critical
    CA:FALSE
X509v3 Extended Key Usage: 
    TLS Web Server Authentication
X509v3 Subject Alternative Name: 
    DNS:localhost, IP Address:127.0.0.1
```

С промежуточным сертификатом путь строится (`OK`). Без него клиент не находит издателя листа, это негативный тест.

## Проверка клиентом и негативные тесты

**Позитив: curl с --cacert**

```
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519 / RSASSA-PSS
*  subjectAltName: host "localhost" matched cert's "localhost"
*  SSL certificate verify ok.
< HTTP/1.1 200 OK
tls13 ok
```

Результат: HTTP 200, тело `tls13 ok`, TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519.

Все следующие тесты негативные (`-k` / `--insecure` нигде не используется).

**Н1: без --cacert (exit 60)**

```
$ curl -sS https://localhost:8443/
curl: (60) SSL certificate problem: unable to get local issuer certificate
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
[exit=60]
```

**Н2: 127.0.0.2 вне SAN (exit 60)**

```
$ curl -sS --cacert root/root.crt https://127.0.0.2:8443/
curl: (60) SSL: no alternative certificate subject name matches target host name '127.0.0.2'
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
[exit=60]
```

**Н3: чужой корень (exit 60)**

```
$ curl -sS --cacert /tmp/other.crt https://localhost:8443/
curl: (60) SSL certificate problem: unable to get local issuer certificate
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
[exit=60]
```

**Н4: TLS 1.2 (alert protocol version 70)**

```
$ sh -c ( sleep 1 ) | openssl s_client -connect localhost:8443 -tls1_2 -CAfile root/root.crt 2>&1 | grep -E 'alert|Protocol'
40A75FC5207F0000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70
    Protocol  : TLSv1.2
[exit=0]
```

**Н5: -attime через 400 дней (certificate has expired)**

```
$ openssl verify -attime 1831421919 -CAfile root/root.crt -untrusted inter/inter.crt server/server.crt
CN = localhost
error 10 at 0 depth lookup: certificate has expired
error server/server.crt: verification failed
[exit=2]
```

**Отзыв и CRL**

```
Using configuration from inter/ca.cnf
Revoking Certificate 1002.
Database updated
Using configuration from inter/ca.cnf
        Issuer: C = BY, O = Lab PKI, CN = Lab Intermediate CA
        Last Update: Dec 10 00:18:47 2026 GMT
        Next Update: Jan  9 00:18:47 2027 GMT
    Serial Number: 1002
        Revocation Date: Dec 10 00:18:47 2026 GMT
```

**Н6: отозванный revoked.crt (certificate revoked)**

```
$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -crl_check -CRLfile inter/crl.pem server/revoked.crt
CN = revoked.local
error 23 at 0 depth lookup: certificate revoked
error server/revoked.crt: verification failed
[exit=2]
```


---

## Задача варианта 10: EKU

**Расширение EKU у clientonly.crt**

```
X509v3 Extended Key Usage: 
    TLS Web Client Authentication
```

**Проверка назначения (purpose)**

```
$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslserver server/clientonly.crt
CN = localhost
error 26 at 0 depth lookup: unsuitable certificate purpose
error server/clientonly.crt: verification failed
[exit=2]

$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslclient server/clientonly.crt
server/clientonly.crt: OK
[exit=0]

$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslserver server/server.crt
server/server.crt: OK
[exit=0]

$ openssl verify -CAfile root/root.crt -untrusted inter/inter.crt -purpose sslclient server/server.crt
CN = localhost
error 26 at 0 depth lookup: unsuitable certificate purpose
error server/server.crt: verification failed
[exit=2]
```

| Сертификат | `-purpose sslserver` | `-purpose sslclient` |
|---|---|---|
| clientonly.crt (EKU clientAuth) | **error 26 unsuitable certificate purpose** | OK |
| server.crt (EKU serverAuth) | OK | error 26 unsuitable certificate purpose |

**Живое соединение с сервером на порту 9443**

```
$ curl -sS --cacert root/root.crt https://localhost:9443/
curl: (60) SSL certificate problem: unsuitable certificate purpose
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
[exit=60]

$ sh -c ( sleep 1 ) | openssl s_client -connect localhost:9443 -servername localhost -CAfile root/root.crt -tls1_3 -brief 2>&1 | head -12
depth=0 CN = localhost
verify error:num=26:unsuitable certificate purpose
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN = localhost
Hash used: SHA256
Signature type: RSA-PSS
Verification error: unsuitable certificate purpose
Server Temp Key: X25519, 253 bits
DONE
[exit=0]
```

**Захват и разбор в tshark**

```
4	1
6	2,8,11,15,20
8	20
9	4
10	4
--- EKU в Certificate:
                                    KeyPurposeId: 1.3.6.1.5.5.7.3.2 (id-kp-clientAuth)
```

Рукопожатие TLS проходит полностью (`s_client` пишет `CONNECTION ESTABLISHED`), но клиент при проверке цепочки отвергает сертификат: `curl` без `-k` завершается с `exit 60`. В Certificate видно `id-kp-clientAuth`, а `serverAuth` отсутствует.

**Разница между keyUsage и EKU.** `keyUsage` ограничивает криптографические операции ключа (`digitalSignature`, `keyCertSign`, `cRLSign`), у обоих листов он одинаковый. EKU ограничивает роль сертификата: `serverAuth` (1.3.6.1.5.5.7.3.1) для TLS-сервера, `clientAuth` (1.3.6.1.5.5.7.3.2) для TLS-клиента. Клиент при проверке сервера требует `serverAuth`, если EKU в сертификате есть. Сертификат клиентской аутентификации (например, для mTLS) нельзя использовать, чтобы выдавать себя за сервер. Подписи CertificateVerify и Finished при этом корректны: EKU проверяет не протокол TLS, а клиент при валидации пути.

---

## Захват и анализ в tshark

**capture: tcpdump + curl с SSLKEYLOGFILE**

```
tls13 ok
5 client/keys.log
CLIENT_HANDSHAKE_TRAFFIC_SECRET
CLIENT_TRAFFIC_SECRET_0
EXPORTER_SECRET
SERVER_HANDSHAKE_TRAFFIC_SECRET
SERVER_TRAFFIC_SECRET_0
```

**Без ключей**

```
4	22	1
6	22,20	2
8	20	
9		
10		
11		
12		
13		
```

**SNI**

```
4	localhost
```

**С ключами**

```
4	127.0.0.1	1
6	127.0.0.1	2,8,11,15,20
8	127.0.0.1	20
9	127.0.0.1	4
10	127.0.0.1	4
```

| Кадр | Направление | Сообщения |
|---|---|---|
| 4 | клиент → сервер | ClientHello (1) |
| 6 | сервер → клиент | ServerHello (2), EncryptedExtensions (8), Certificate (11), CertificateVerify (15), Finished (20) |
| 8 | клиент → сервер | Finished (20) |
| 9, 10 | сервер → клиент | два NewSessionTicket (4) |

Журнал ключей добавил расшифрованные сообщения 8, 11, 15, 20 в кадре 6, клиентский Finished и два NewSessionTicket; без ключей они видны только как зашифрованные записи `application_data`. SNI виден и без ключей, он передаётся в открытом ClientHello.

**Шифр и группа**

```
6	0x1302	29
```

**dNSName / iPAddress в Certificate**

```
                                    GeneralName: dNSName (2)
                                        dNSName: localhost
                                    GeneralName: iPAddress (7)
                                        iPAddress: 127.0.0.1
```

**Число сертификатов в Certificate**

```
            Certificates Length: 1256
                Certificate Length: 707
                Certificate Length: 539
```

В сообщении Certificate два сертификата: лист и промежуточный CA. Корень не передаётся, он есть у клиента.

**CertificateVerify**

```
6	0x0804
```

В методичке для ECDSA P-256 ожидается `0x0403`. В варианте 10 ключ листа RSA-2048, поэтому подпись `rsa_pss_rsae_sha256 (0x0804)`: для RSA в TLS 1.3 используется только RSA-PSS.

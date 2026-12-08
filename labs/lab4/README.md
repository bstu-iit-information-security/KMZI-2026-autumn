# Лабораторная работа №4 — PKI, HTTPS и TLS 1.3

Вариант 3: собственный CA, сертификаты X.509, nginx только на TLS 1.3,
захват рукопожатия и отзыв сертификата через CRL.

## Структура

```text
labs/lab4/
├── README.md                 этот файл
├── report.md                 итоговый отчёт с фактическими выводами
├── .gitignore                исключения для ключей, pcap и keys.log
├── configs/
│   ├── nginx-lab4.conf       server-блок nginx для варианта 3
│   ├── inter.ext             расширения промежуточного CA
│   └── server.ext            расширения серверного сертификата
├── scripts/
│   ├── 01-setup-ca.sh        root + intermediate + серверный сертификат
│   ├── 02-check-chain.sh     проверка цепочки и полей X.509
│   ├── 03-nginx.sh           запуск nginx (local или system)
│   ├── 04-capture.sh         tcpdump + curl + SSLKEYLOGFILE
│   ├── 05-crl.sh             revoked.crt, CRL, verify и curl --crlfile
│   └── run-all.sh            последовательный прогон всех шагов
└── artifacts/
    └── README.md             описание генерируемых артефактов
```

Скрипты создают рабочий каталог `$LAB_DIR` (по умолчанию `~/lab4`).
Приватные ключи, сертификаты, pcap и `keys.log` в репозиторий не добавляются:
они генерируются заново и являются локальными артефактами.

## Требования

Linux или WSL2 с:

```bash
sudo apt install openssl curl nginx-light tshark tcpdump
```

Проверено на Ubuntu 26.04 / OpenSSL 3.5.5 / nginx 1.28.3 / curl 8.18.0 /
tshark 4.6.4. Команды из теории рассчитаны на Ubuntu 24.04 с OpenSSL 3.0.13,
nginx 1.24, curl 8.5 и tshark 4.2.2; отличия версий на результат не влияют.

## Быстрый старт

Все команды выполняются в Linux/WSL, из каталога `labs/lab4`:

```bash
export LAB_DIR=$HOME/lab4

bash scripts/01-setup-ca.sh
bash scripts/02-check-chain.sh
bash scripts/03-nginx.sh
bash scripts/04-capture.sh
bash scripts/05-crl.sh
```

Или всё сразу:

```bash
bash scripts/run-all.sh
```

`run-all.sh` выполняет шаги последовательно и рассчитан на чистый `LAB_DIR`.
Если CA уже существует, шаг 1 остановится; для перегенерации:

```bash
FORCE=1 bash scripts/run-all.sh
```

`FORCE=1` удаляет `root/`, `inter/`, `server/` внутри `LAB_DIR` и создаёт их
заново. Если нужно сохранить текущий стенд, запускайте шаги по отдельности.

## Режимы nginx

По умолчанию `03-nginx.sh` поднимает отдельный user-level nginx на порту
`8443` (без sudo):

```bash
bash scripts/03-nginx.sh
```

Для системного nginx:

```bash
NGINX_MODE=system bash scripts/03-nginx.sh
```

В системном режиме скрипт копирует `configs/nginx-lab4.conf` в
`/etc/nginx/conf.d/lab4.conf`, выполняет `nginx -t` и
`systemctl restart nginx`.

Если порт занят, задайте другой:

```bash
PORT=9443 bash scripts/03-nginx.sh
```

## Режимы захвата

`04-capture.sh` работает в трёх режимах:

| Режим | Когда использовать |
|---|---|
| `CAPTURE_MODE=auto` | по умолчанию: passwordless `sudo`, иначе `unshare` |
| `CAPTURE_MODE=sudo` | обычный стенд с `sudo tcpdump` |
| `CAPTURE_MODE=unshare` | нет sudo, но есть unprivileged user namespaces (WSL2) |

Пример для WSL2 без интерактивного sudo:

```bash
CAPTURE_MODE=unshare bash scripts/04-capture.sh
```

Результат: `$LAB_DIR/client/handshake.pcap` и `$LAB_DIR/client/keys.log`.

## Что проверяется

- цепочка `root -> intermediate -> server` и SAN `localhost`/`127.0.0.1`;
- TLS 1.3 only, `TLS_CHACHA20_POLY1305_SHA256`, X25519;
- негативные тесты: без корня, чужой корень, имя вне SAN, TLS 1.2,
  истёкший сертификат, неполная цепочка;
- tshark без ключей и с `keys.log`;
- отзыв тестового листа через CRL: `openssl verify -crl_check`,
  `openssl verify -crl_check_all`, `curl --crlfile`.

Подробные команды и фактический вывод — в [report.md](report.md).

## Важный нюанс CRL и curl

`curl` с OpenSSL-бэкендом использует `CRL_CHECK | CRL_CHECK_ALL`, поэтому
`--crlfile` должен содержать CRL не только для листа, но и для
промежуточного сертификата. В скрипте `05-crl.sh` создаются:

- `inter/crl.pem` — CRL промежуточного CA (отзыв листа);
- `root/crl.pem` — CRL корневого CA (проверка промежуточного сертификата);
- `inter/crl-bundle.pem` — объединённый файл для `curl --crlfile`.

Без CRL корня даже валидный сертификат даёт
`unable to get certificate CRL (3)`.

## Безопасность

- `root/root.key`, `inter/inter.key`, `server/server.key` — права `600`.
- `keys.log` позволяет расшифровать захваченный трафик. Не коммитить и не
  использовать на рабочих машинах.
- `handshake.pcap` и `keys.log` не входят в git; см. `.gitignore`.
- Для реальных систем корневой ключ хранится оффлайн, а не на той же машине,
  что и промежуточный CA.

## Отчёт

Итоговый отчёт: [report.md](report.md). В нём приведены команды, фактический
вывод, фрагменты `openssl x509 -text`, конфигурация nginx, разбор pcap и
результаты CRL-теста.

# ЛР №4. Вариант 13

PKI, nginx только на TLS 1.3 и **HelloRetryRequest** (обратная пара).

Корневой и промежуточный CA на **Ed25519**, серверный ключ — **ECDSA P-256**,
лист для `localhost` (SAN: `DNS:localhost, IP:127.0.0.1`), группа **X25519**,
шифр **TLS_AES_128_GCM_SHA256** (`0x1301`).

## Запуск

Нужны `openssl`, `nginx`, `curl`, `tcpdump`, `tshark`.

```bash
chmod +x lab4.sh
./lab4.sh
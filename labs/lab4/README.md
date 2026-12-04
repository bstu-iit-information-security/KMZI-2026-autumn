# Lab 4, variant 10

PKI + HTTPS TLS 1.3

- CA: ECDSA P-384
- server: RSA-2048
- ECDHE: X25519
- cipher: TLS_AES_256_GCM_SHA384
- задача: лист только с clientAuth -> `unsuitable certificate purpose`

```bash
./setup.sh
sudo cp ~/lab4/server/lab4.conf /etc/nginx/conf.d/lab4.conf
sudo nginx -t
sudo systemctl restart nginx   # если нет systemd: sudo nginx
./check.sh
```

захват: `./scripts/capture.sh`

нужны: openssl 3, curl, nginx, tshark, tcpdump

EKU: `serverAuth` — для HTTPS-сервера, `clientAuth` — для клиента (mTLS).
Лист только с clientAuth openssl не принимает как sslserver.

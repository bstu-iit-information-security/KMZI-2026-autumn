#!/usr/bin/env bash
# Шаг 3: nginx только на TLS 1.3 с TLS_CHACHA20_POLY1305_SHA256 и X25519.
#
# По умолчанию запускается отдельный user-level nginx (без sudo):
#   NGINX_MODE=local bash scripts/03-nginx.sh
# Для системного nginx (нужен sudo):
#   NGINX_MODE=system bash scripts/03-nginx.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="$(cd "$SCRIPT_DIR/../configs" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"
PORT="${PORT:-8443}"
NGINX_MODE="${NGINX_MODE:-local}"

command -v nginx >/dev/null 2>&1 || {
    echo "nginx не найден. Установите: sudo apt install nginx-light" >&2
    exit 1
}

mkdir -p "$LAB_DIR/nginx"/{client_body_temp,proxy_temp,fastcgi_temp,uwsgi_temp,scgi_temp}

# Подставляем реальный каталог стенда и порт в шаблон.
sed -e "s|/home/ВАШ_ЛОГИН/lab4|$LAB_DIR|g" \
    -e "s/listen 8443/listen $PORT/g" \
    "$CONFIG_DIR/nginx-lab4.conf" > "$LAB_DIR/nginx/lab4.conf"

if [[ "$NGINX_MODE" == "system" ]]; then
    sudo cp "$LAB_DIR/nginx/lab4.conf" /etc/nginx/conf.d/lab4.conf
    sudo nginx -t
    sudo systemctl restart nginx
    echo "Системный nginx перезапущен. Проверка: curl --cacert $LAB_DIR/root/root.crt https://localhost:$PORT/"
    exit 0
fi

if [[ "$NGINX_MODE" != "local" ]]; then
    echo "NGINX_MODE должен быть local или system" >&2
    exit 1
fi

# Останавливаем предыдущий локальный экземпляр, если он был запущен.
if [[ -f "$LAB_DIR/nginx/nginx.pid" ]] && kill -0 "$(cat "$LAB_DIR/nginx/nginx.pid")" 2>/dev/null; then
    nginx -p "$LAB_DIR/nginx" -c "$LAB_DIR/nginx/nginx.conf" -s stop 2>/dev/null || true
    sleep 0.5
fi

if ss -ltn "sport = :$PORT" | grep -q LISTEN; then
    echo "Порт $PORT уже занят. Задайте другой PORT=... или остановите процесс." >&2
    exit 1
fi

if [[ -f /etc/nginx/mime.types ]]; then
    MIME_INCLUDE="include /etc/nginx/mime.types;"
else
    MIME_INCLUDE=""
fi

cat > "$LAB_DIR/nginx/nginx.conf" <<EOF
worker_processes 1;
error_log $LAB_DIR/nginx/error.log info;
pid $LAB_DIR/nginx/nginx.pid;
events { worker_connections 1024; }
http {
    $MIME_INCLUDE
    default_type application/octet-stream;
    access_log $LAB_DIR/nginx/access.log;
    client_body_temp_path $LAB_DIR/nginx/client_body_temp;
    proxy_temp_path $LAB_DIR/nginx/proxy_temp;
    fastcgi_temp_path $LAB_DIR/nginx/fastcgi_temp;
    uwsgi_temp_path $LAB_DIR/nginx/uwsgi_temp;
    scgi_temp_path $LAB_DIR/nginx/scgi_temp;
    include $LAB_DIR/nginx/lab4.conf;
}
EOF

echo "== nginx -t =="
nginx -t -p "$LAB_DIR/nginx" -c "$LAB_DIR/nginx/nginx.conf"

nginx -p "$LAB_DIR/nginx" -c "$LAB_DIR/nginx/nginx.conf"
sleep 0.5

echo "== Прослушиваемый порт =="
ss -ltn "sport = :$PORT"

echo "== HTTPS-проверка =="
curl -sS --noproxy '*' --cacert "$LAB_DIR/root/root.crt" "https://localhost:$PORT/"
echo
echo "Готово: nginx слушает https://localhost:$PORT/"

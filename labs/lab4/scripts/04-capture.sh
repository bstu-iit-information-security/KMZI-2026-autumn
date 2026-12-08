#!/usr/bin/env bash
# Шаг 4: захват рукопожатия TLS 1.3 и журнал ключей.
#
# Режимы:
#   CAPTURE_MODE=auto    (по умолчанию) sudo -n, иначе unshare
#   CAPTURE_MODE=sudo    только sudo tcpdump
#   CAPTURE_MODE=unshare только user+network namespace
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="${LAB_DIR:-$HOME/lab4}"
PORT="${PORT:-8443}"
MODE="${CAPTURE_MODE:-auto}"
PCAP="$LAB_DIR/client/handshake.pcap"
KEYS="$LAB_DIR/client/keys.log"

[[ -f "$LAB_DIR/server/server.crt" ]] || {
    echo "Нет $LAB_DIR/server/server.crt. Сначала выполните scripts/01-setup-ca.sh" >&2
    exit 1
}
[[ -f "$LAB_DIR/nginx/lab4.conf" ]] || {
    echo "Нет $LAB_DIR/nginx/lab4.conf. Сначала выполните scripts/03-nginx.sh" >&2
    exit 1
}

mkdir -p "$LAB_DIR/client"
rm -f "$PCAP" "$KEYS"

capture_sudo() {
    echo "== Захват через sudo tcpdump =="
    sudo tcpdump -i lo -w "$PCAP" "tcp port $PORT" &
    local tcpdump_pid=$!
    sleep 1
    SSLKEYLOGFILE="$KEYS" curl -sS --noproxy '*' \
        --cacert "$LAB_DIR/root/root.crt" \
        "https://localhost:$PORT/" >/dev/null
    sleep 0.5
    sudo kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true
    sudo chown "$USER" "$PCAP" 2>/dev/null || true
}

capture_unshare() {
    echo "== Захват через unshare (user+network namespace) =="
    mkdir -p "$LAB_DIR/nginx-ns"/{client_body_temp,proxy_temp,fastcgi_temp,uwsgi_temp,scgi_temp}
    if [[ -f /etc/nginx/mime.types ]]; then
        MIME_INCLUDE="include /etc/nginx/mime.types;"
    else
        MIME_INCLUDE=""
    fi
    cat > "$LAB_DIR/nginx-ns/nginx.conf" <<EOF
user root;
worker_processes 1;
error_log $LAB_DIR/nginx-ns/error.log info;
pid $LAB_DIR/nginx-ns/nginx.pid;
events { worker_connections 1024; }
http {
    $MIME_INCLUDE
    default_type application/octet-stream;
    access_log $LAB_DIR/nginx-ns/access.log;
    client_body_temp_path $LAB_DIR/nginx-ns/client_body_temp;
    proxy_temp_path $LAB_DIR/nginx-ns/proxy_temp;
    fastcgi_temp_path $LAB_DIR/nginx-ns/fastcgi_temp;
    uwsgi_temp_path $LAB_DIR/nginx-ns/uwsgi_temp;
    scgi_temp_path $LAB_DIR/nginx-ns/scgi_temp;
    include $LAB_DIR/nginx/lab4.conf;
}
EOF

    LAB_DIR="$LAB_DIR" PORT="$PORT" PCAP="$PCAP" KEYS="$KEYS" \
    unshare -Urn bash -c '
        set -e
        ip link set lo up
        nginx -p "$LAB_DIR/nginx-ns" -c "$LAB_DIR/nginx-ns/nginx.conf"
        sleep 0.5
        tcpdump -i lo -Z root -U -w - "tcp port $PORT" > "$PCAP" &
        TCPID=$!
        sleep 0.7
        SSLKEYLOGFILE="$KEYS" curl -sS --noproxy "*" \
            --cacert "$LAB_DIR/root/root.crt" \
            "https://localhost:$PORT/" >/dev/null
        sleep 0.5
        kill -INT "$TCPID"
        wait "$TCPID" || true
        nginx -p "$LAB_DIR/nginx-ns" -c "$LAB_DIR/nginx-ns/nginx.conf" -s stop || true
    '
}

case "$MODE" in
    sudo)
        capture_sudo
        ;;
    unshare)
        capture_unshare
        ;;
    auto)
        if sudo -n true 2>/dev/null; then
            capture_sudo
        elif unshare -Urn true 2>/dev/null; then
            capture_unshare
        else
            echo "Нет ни passwordless sudo, ни unprivileged user namespaces." >&2
            echo "Выполните вручную:" >&2
            echo "  sudo tcpdump -i lo -w $PCAP 'tcp port $PORT'" >&2
            echo "  SSLKEYLOGFILE=$KEYS curl --cacert $LAB_DIR/root/root.crt https://localhost:$PORT/" >&2
            exit 1
        fi
        ;;
    *)
        echo "CAPTURE_MODE должен быть auto, sudo или unshare" >&2
        exit 1
        ;;
esac

[[ -s "$PCAP" ]] || {
    echo "pcap пуст: $PCAP" >&2
    exit 1
}

echo
echo "== Файлы =="
ls -l "$PCAP" "$KEYS"
echo "== Метки keys.log =="
wc -l "$KEYS"
cut -d' ' -f1 "$KEYS" | sort -u

if command -v tshark >/dev/null 2>&1; then
    echo
    echo "== Сообщения рукопожатия с ключами =="
    tshark -r "$PCAP" -o "tls.keylog_file:$KEYS" \
        -Y tls.handshake -T fields -e frame.number -e tls.handshake.type
fi

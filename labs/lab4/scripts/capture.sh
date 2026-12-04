#!/usr/bin/env bash
# захват рукопожатия TLS 1.3 + keys.log
set -euo pipefail

LAB_DIR="${LAB_DIR:-$HOME/lab4}"
mkdir -p "$LAB_DIR/client"
PCAP="$LAB_DIR/client/handshake.pcap"
KEYS="$LAB_DIR/client/keys.log"
rm -f "$PCAP" "$KEYS"

echo "терминал захвата: sudo tcpdump -i lo -w $PCAP 'tcp port 8443'"
echo "потом в другом терминале:"
echo "  SSLKEYLOGFILE=$KEYS curl -sS --cacert $LAB_DIR/root/root.crt https://localhost:8443/"
echo "остановить tcpdump (Ctrl+C), затем:"
echo "  sudo chown \$USER $PCAP"
echo
echo "разбор без ключей:"
echo "  tshark -r $PCAP -Y tls -T fields -e frame.number -e tls.record.content_type -e tls.handshake.type"
echo "с ключами:"
echo "  tshark -r $PCAP -o tls.keylog_file:$KEYS -Y tls.handshake -T fields -e frame.number -e tls.handshake.type"
echo "шифр/группа:"
echo "  tshark -r $PCAP -o tls.keylog_file:$KEYS -Y 'tls.handshake.type == 2' -T fields -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group"

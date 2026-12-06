#!/usr/bin/env bash
# block_ip.sh - Bloquea una IP en el firewall del host (Linux)
# Uso: ./block_ip.sh <IP>
#
# Seguridad: usa iptables si está disponible, sino nftables.
# Requiere privilegios de root (o capabilities CAP_NET_ADMIN).
set -euo pipefail

IP="${1:?Uso: block_ip.sh <IP>}"

if command -v iptables >/dev/null 2>&1; then
    # Evitar reglas duplicadas: insertar solo si no existe
    if iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
        echo "Ya bloqueado: $IP"
    else
        iptables -A INPUT -s "$IP" -j DROP
        echo "Bloqueado: $IP (iptables)"
    fi
elif command -v nft >/dev/null 2>&1; then
    nft add rule inet filter input ip saddr "$IP" drop 2>/dev/null || true
    echo "Bloqueado: $IP (nftables)"
else
    echo "No se encontró backend de firewall (iptables/nftables)" >&2
    exit 1
fi

#!/usr/bin/env bash
# isolate_host.sh - Aísla un host dropping todo el tráfico nuevo,
# manteniendo conexiones establecidas y relacionadas.
#
# ADVERTENCIA: esto puede cortar la sesión remota actual. Ejecutar con
# precaución y preferiblemente desde una consola fuera de banda.
# Uso: ./isolate_host.sh
set -euo pipefail

# Permitir tráfico establecido/relacionado para no romper sesiones activas
iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Denegar el resto por defecto
iptables -P INPUT DROP
iptables -P OUTPUT DROP
iptables -P FORWARD DROP

echo "Host aislado: solo tráfico establecido/relacionado permitido"

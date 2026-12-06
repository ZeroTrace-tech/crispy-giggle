#!/usr/bin/env bash
# kill_process.sh - Mata un proceso por PID de forma escalonada (SIGTERM -> SIGKILL)
# Uso: ./kill_process.sh <PID>
set -euo pipefail

PID="${1:?Uso: kill_process.sh <PID>}"

if ! kill -0 "$PID" 2>/dev/null; then
    echo "Proceso $PID no encontrado"
    exit 0
fi

# Intento suave primero
kill -TERM "$PID"
sleep 2

# Si aún vive, fuerzo
if kill -0 "$PID" 2>/dev/null; then
    kill -KILL "$PID"
    echo "Proceso $PID matado (SIGKILL)"
else
    echo "Proceso $PID terminado (SIGTERM)"
fi

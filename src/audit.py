"""Registro de auditoría de acciones del motor SOAR.

Almacena en memoria (y opcionalmente en un archivo JSON ligero) cada evento
relevante: ingestas de alerta, enriquecimientos, mapeos MITRE y acciones de
respuesta. Diseñado para cumplimiento y revisión post-incidente en SOC.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.logger import get_logger


class AuditLogger:
    """Registra eventos de auditoría de forma segura para hilos."""

    def __init__(self, log_file: str | None = None) -> None:
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._log_file = Path(log_file) if log_file else None
        if self._log_file and self._log_file.exists():
            try:
                self._events = json.loads(
                    self._log_file.read_text(encoding="utf-8")
                )
            except (OSError, json.JSONDecodeError):
                self._events = []

    def _persist(self) -> None:
        if not self._log_file:
            return
        try:
            self._log_file.write_text(
                json.dumps(self._events, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("audit_persist_error error=%s", str(exc))

    def log(
        self,
        event_type: str,
        alert_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Añade un evento de auditoría."""
        event: dict[str, Any] = {
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "event_type": event_type,
            "alert_id": alert_id,
            "details": details or {},
        }
        with self._lock:
            self._events.append(event)
            self._persist()

    def get_events(
        self, alert_id: str | None = None, event_type: str | None = None
    ) -> list[dict[str, Any]]:
        """Devuelve eventos filtrados opcionalmente por alerta o tipo."""
        with self._lock:
            events = list(self._events)
        if alert_id:
            events = [e for e in events if e.get("alert_id") == alert_id]
        if event_type:
            events = [e for e in events if e.get("event_type") == event_type]
        return events

    def clear(self) -> None:
        """Limpia el historial de auditoría."""
        with self._lock:
            self._events = []
            self._persist()


logger = get_logger("purpleflow.audit")

# Instancia compartida. El archivo de auditoría vive en mocks/ para mantener
# el repositorio ligero y sin binarios pesados.
audit_logger = AuditLogger(
    log_file=os.getenv("AUDIT_LOG_FILE", "mocks/audit.json")
)

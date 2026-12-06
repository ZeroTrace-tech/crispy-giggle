"""Pruebas unitarias del módulo de auditoría (src/audit.py)."""

from __future__ import annotations

import os
import tempfile

from src.audit import AuditLogger


def test_audit_log_and_get_events() -> None:
    """Debe registrar un evento y devolverlo al consultar."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        tmp_path = tmp.name
    try:
        logger = AuditLogger(log_file=tmp_path)
        logger.log(
            "alert_received",
            alert_id="alert-001",
            details={"source": "wazuh", "rule_id": "100002"},
        )
        events = logger.get_events()
        assert len(events) == 1
        assert events[0]["event_type"] == "alert_received"
        assert events[0]["alert_id"] == "alert-001"
        assert events[0]["details"]["source"] == "wazuh"
        assert "timestamp" in events[0]
    finally:
        os.unlink(tmp_path)


def test_audit_filter_by_alert_id() -> None:
    """Debe filtrar eventos por alert_id."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        tmp_path = tmp.name
    try:
        logger = AuditLogger(log_file=tmp_path)
        logger.log("alert_received", alert_id="alert-001", details={})
        logger.log("alert_mapped", alert_id="alert-002", details={})
        logger.log("alert_responded", alert_id="alert-001", details={})

        events = logger.get_events(alert_id="alert-001")
        assert len(events) == 2
        assert all(e["alert_id"] == "alert-001" for e in events)
    finally:
        os.unlink(tmp_path)


def test_audit_filter_by_event_type() -> None:
    """Debe filtrar eventos por event_type."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        tmp_path = tmp.name
    try:
        logger = AuditLogger(log_file=tmp_path)
        logger.log("alert_received", alert_id="alert-001", details={})
        logger.log("alert_mapped", alert_id="alert-001", details={})
        logger.log("alert_responded", alert_id="alert-001", details={})

        events = logger.get_events(event_type="alert_mapped")
        assert len(events) == 1
        assert events[0]["event_type"] == "alert_mapped"
    finally:
        os.unlink(tmp_path)


def test_audit_persists_to_disk() -> None:
    """Debe persistir eventos en disco y recuperarlos al reiniciar."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        tmp_path = tmp.name
    try:
        logger1 = AuditLogger(log_file=tmp_path)
        logger1.log("alert_received", alert_id="alert-001", details={})

        logger2 = AuditLogger(log_file=tmp_path)
        events = logger2.get_events()
        assert len(events) == 1
        assert events[0]["alert_id"] == "alert-001"
    finally:
        os.unlink(tmp_path)


def test_audit_clear() -> None:
    """Debe limpiar el historial de auditoría."""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as tmp:
        tmp_path = tmp.name
    try:
        logger = AuditLogger(log_file=tmp_path)
        logger.log("alert_received", alert_id="alert-001", details={})
        logger.clear()
        events = logger.get_events()
        assert events == []
    finally:
        os.unlink(tmp_path)

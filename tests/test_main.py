"""Pruebas unitarias del punto de entrada principal (main.py)."""

from __future__ import annotations

import os

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from src.main import app


@pytest.fixture
def client():
    os.environ["VT_API_KEY"] = "test-key"
    with TestClient(app) as c:
        yield c


VT_IP_RESPONSE = {
    "data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 60}}}
}


def test_health(client) -> None:
    """El endpoint /health debe devolver status ok."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@respx.mock
def test_ingest_alert_brute_force_rdp(client) -> None:
    """Una alerta Wazuh de fuerza bruta RDP se enriquece, mapea a MITRE y responde."""
    respx.get(
        "https://www.virustotal.com/api/v3/ip_addresses/185.220.101.42"
    ).mock(return_value=httpx.Response(200, json=VT_IP_RESPONSE))

    alert = {
        "alert_id": "wazuh-001",
        "source": "wazuh",
        "rule_id": "100002",
        "rule_description": "Multiple RDP authentication failures (brute force)",
        "src_ip": "185.220.101.42",
        "dst_ip": "10.0.0.55",
        "username": "Administrator",
    }

    response = client.post("/webhook/alert", json=alert)
    assert response.status_code == 200

    body = response.json()
    assert body["alert_id"] == "wazuh-001"
    assert body["status"] == "processed"
    assert len(body["enrichment"]) == 1
    assert body["enrichment"][0]["ip"] == "185.220.101.42"
    assert body["enrichment"][0]["vt"] is not None
    assert body["enrichment"][0]["error"] is None
    # MITRE debe mapear brute force a T1110 y RDP a T1021.001
    ids = {t["id"] for t in body["mitre"]["techniques"]}
    assert "T1110" in ids
    assert "T1021.001" in ids
    # Responder en dry-run: simula bloqueo sin ejecutar firewall real
    assert len(body["response"]) == 1
    assert body["response"][0]["action"] == "block_ip"
    assert body["response"][0]["target"] == "185.220.101.42"
    assert body["response"][0]["success"] is True
    assert "[dry-run]" in body["response"][0]["output"]


def test_audit_endpoint(client) -> None:
    """El endpoint /audit debe devolver eventos registrados durante la ingesta."""
    respx.get(
        "https://www.virustotal.com/api/v3/ip_addresses/185.220.101.42"
    ).mock(return_value=httpx.Response(200, json=VT_IP_RESPONSE))

    alert = {
        "alert_id": "wazuh-audit-001",
        "source": "wazuh",
        "rule_id": "100002",
        "rule_description": "Multiple RDP authentication failures (brute force)",
        "src_ip": "185.220.101.42",
        "username": "Administrator",
    }

    client.post("/webhook/alert", json=alert)

    response = client.get("/audit", params={"alert_id": "wazuh-audit-001"})
    assert response.status_code == 200

    events = response.json()
    assert isinstance(events, list)
    assert len(events) >= 2  # alert_received y alert_enriched como mínimo
    event_types = {e["event_type"] for e in events}
    assert "alert_received" in event_types
    assert "alert_enriched" in event_types
    assert all(e["alert_id"] == "wazuh-audit-001" for e in events)

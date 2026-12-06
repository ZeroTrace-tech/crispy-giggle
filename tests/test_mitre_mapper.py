"""Pruebas unitarias del módulo de mapeo MITRE (mitre_mapper.py)."""

from __future__ import annotations

from src.mitre_mapper import MitreMapper


def test_map_alert_brute_force_rdp() -> None:
    """Una alerta de fuerza bruta RDP debe mapear a T1110 y T1021.001."""
    mapper = MitreMapper()
    result = mapper.map_alert(
        "Multiple RDP authentication failures (brute force attack)", []
    )

    tactics = result["tactics"]
    assert "Credential Access" in tactics
    assert "Lateral Movement" in tactics

    ids = {t["id"] for t in result["techniques"]}
    assert "T1110" in ids
    assert "T1021.001" in ids


def test_map_alert_unknown_returns_empty() -> None:
    """Un texto sin TTPs conocidos debe devolver técnicas y tácticas vacías."""
    mapper = MitreMapper()
    result = mapper.map_alert("tráfico normal de sincronización horaria", [])

    assert result["techniques"] == []
    assert result["tactics"] == []


def test_map_alert_raw_technique_ids() -> None:
    """Debe aceptar IDs de técnica crudos y añadirlos al resultado."""
    mapper = MitreMapper()
    result = mapper.map_alert("", ["T1566", "T1059"])

    ids = {t["id"] for t in result["techniques"]}
    assert "T1566" in ids
    assert "T1059" in ids

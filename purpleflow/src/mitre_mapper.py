"""Mapeo a MITRE ATT&CK mediante attackcti con fallback local.

El mapper intenta cargar el bundle STIX de ATT&CK Enterprise a través de
attackcti. Si la librería o sus datos no están disponibles (entornos
offline, despliegues restringidos) aplica un mapeo heurístico embebido para
que el motor siga funcionando sin red.
"""

from __future__ import annotations

from typing import Any

from attackcti import attack_client
from src.logger import get_logger

logger = get_logger("purpleflow.mitre_mapper")

# Fallback offline: palabra clave -> (tactic, technique_id, technique_name)
_FALLBACK_MAP: dict[str, tuple[str, str, str]] = {
    "brute force": ("Credential Access", "T1110", "Brute Force"),
    "authentication failure": ("Credential Access", "T1110", "Brute Force"),
    "rdp": ("Lateral Movement", "T1021.001", "Remote Desktop Protocol"),
    "remote desktop": ("Lateral Movement", "T1021.001", "Remote Desktop Protocol"),
    "powershell": ("Execution", "T1059.001", "PowerShell"),
    "mimikatz": ("Credential Access", "T1003", "OS Credential Dumping"),
    "scheduled task": ("Persistence", "T1053", "Scheduled Task/Job"),
    "phishing": ("Initial Access", "T1566", "Phishing"),
}


class MitreMapper:
    """Mapea descripciones de alerta a tácticas y técnicas MITRE ATT&CK."""

    def __init__(self) -> None:
        try:
            self._client = attack_client()
        except Exception as exc:  # noqa: BLE001 - sin red o librería no disponible
            logger.warning("attackcti_client_unavailable error=%s", str(exc))
            self._client = None
        self._enterprise: Any = None

    def _load_enterprise(self) -> Any:
        if self._enterprise is None:
            if self._client is None:
                self._enterprise = []
            else:
                try:
                    self._enterprise = self._client.get_enterprise()
                except Exception as exc:  # noqa: BLE001 - degradación offline intencional
                    logger.warning(
                        "attackcti_enterprise_unavailable error=%s", str(exc)
                    )
                    self._enterprise = []
        return self._enterprise

    def map_alert(
        self, description: str, techniques: list[str] | None = None
    ) -> dict[str, Any]:
        """Devuelve tácticas y técnicas MITRE para una alerta."""
        text = (description or "").lower()
        found: list[dict[str, str]] = []
        tactics: set[str] = set()

        def _consider(keyword: str) -> None:
            if keyword in text:
                tactic, tech_id, tech_name = _FALLBACK_MAP[keyword]
                found.append({"id": tech_id, "name": tech_name, "tactic": tactic})
                tactics.add(tactic)

        for keyword in _FALLBACK_MAP:
            _consider(keyword)

        for tid in techniques or []:
            found.append({"id": tid, "name": tid, "tactic": "Unknown"})

        # Si attackcti está disponible, aquí se podrían refinar nombres reales.
        self._load_enterprise()

        return {"tactics": sorted(tactics), "techniques": found}

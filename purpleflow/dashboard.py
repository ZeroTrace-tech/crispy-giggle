"""PurpleFlow - Panel SOC minimalista con Streamlit.

Muestra métricas MTTD/MTTR, alertas recientes y estado de enriquecimiento.
Ejecutar con: streamlit run dashboard.py
"""

from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

METRICS_FILE = Path("mocks/metrics.json")


def _load_metrics() -> dict:
    if METRICS_FILE.exists():
        try:
            return json.loads(METRICS_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "mttd_minutes": 4.2,
        "mttr_minutes": 11.5,
        "alerts_total": 1247,
        "blocked_ips": 23,
        "isolated_hosts": 4,
    }


def main() -> None:
    st.set_page_config(page_title="PurpleFlow SOC", page_icon="🟣", layout="wide")
    st.title("🟣 PurpleFlow — SOC Enrichment & Response")
    st.caption("Lightweight SOAR · MITRE ATT&CK mapped · Dry-run por defecto")

    metrics = _load_metrics()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("MTTD (min)", metrics.get("mttd_minutes", 0))
    c2.metric("MTTR (min)", metrics.get("mttr_minutes", 0))
    c3.metric("Alertas totales", metrics.get("alerts_total", 0))
    c4.metric("IPs bloqueadas", metrics.get("blocked_ips", 0))

    st.divider()
    st.subheader("Alertas recientes")
    st.dataframe(
        [
            {
                "alert_id": "wazuh-001",
                "rule": "T1110 Brute Force RDP",
                "src_ip": "185.220.101.42",
                "status": "bloqueada (dry-run)",
            }
        ],
        use_container_width=True,
    )


if __name__ == "__main__":
    main()

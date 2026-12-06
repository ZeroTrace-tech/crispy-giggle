"""PurpleFlow - Punto de entrada principal.

API FastAPI que ingiere alertas de Wazuh/Splunk vía webhook, las enriquece
(IPs/hashes), las mapea a MITRE ATT&CK y ejecuta playbooks de respuesta
modulares. Diseñado para correr en <= 512 MB con docker-compose.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from src.audit import audit_logger
from src.enricher import Enricher
from src.logger import get_logger
from src.mitre_mapper import MitreMapper
from src.responder import Responder

logger = get_logger("purpleflow.main")

# Instancias compartidas del cableado de dependencias
enricher: Enricher | None = None
mitre: MitreMapper | None = None
responder: Responder | None = None


class AlertIn(BaseModel):
    """Payload de alerta entrante de Wazuh o Splunk."""

    alert_id: str | None = Field(default=None, json_schema_extra={"example": "1705329045.33891"})
    source: str = Field(default="wazuh", json_schema_extra={"example": "wazuh"})
    rule_id: str | None = Field(default=None, json_schema_extra={"example": "100002"})
    rule_description: str | None = Field(
        default=None,
        json_schema_extra={"example": "Multiple RDP authentication failures (brute force)"},
    )
    src_ip: str | None = Field(default=None, json_schema_extra={"example": "185.220.101.42"})
    dst_ip: str | None = Field(default=None, json_schema_extra={"example": "10.0.0.55"})
    username: str | None = Field(default=None, json_schema_extra={"example": "Administrator"})
    agent_name: str | None = Field(default=None, json_schema_extra={"example": "WIN-SRV-01"})
    timestamp: str | None = Field(
        default=None,
        json_schema_extra={"example": "2024-01-15T08:30:45Z"},
    )
    raw: dict[str, Any] | None = None


class EnrichmentOut(BaseModel):
    ip: str
    vt: dict[str, Any] | None = None
    abuseipdb: dict[str, Any] | None = None
    shodan: dict[str, Any] | None = None
    greynoise: dict[str, Any] | None = None
    error: str | None = None


class MitreOut(BaseModel):
    tactics: list[str] = []
    techniques: list[dict[str, Any]] = []


class ResponseOut(BaseModel):
    action: str
    target: str
    success: bool
    output: str
    error: str | None = None


class AlertOut(BaseModel):
    alert_id: str
    source: str
    enrichment: list[EnrichmentOut] = []
    mitre: MitreOut = Field(default_factory=MitreOut)
    response: list[ResponseOut] = []
    status: str = "processed"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ciclo de vida: inicializa enriquecedor, mapeador y respondedor."""
    global enricher, mitre, responder
    enricher = Enricher()
    mitre = MitreMapper()
    responder = Responder(dry_run=True)
    logger.info("engine_initialized responder_dry_run=%s", True)
    yield
    if enricher:
        await enricher.aclose()
    logger.info("engine_shutdown")


app = FastAPI(
    title="PurpleFlow",
    description="Automated SOC Enrichment & Response Engine (Lightweight SOAR)",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health", tags=["health"])
async def health() -> dict[str, str]:
    """Endpoint de salud para balanceadores y docker-compose healthcheck."""
    return {"status": "ok"}


@app.post("/webhook/alert", response_model=AlertOut, tags=["ingest"])
async def ingest_alert(alert: AlertIn) -> AlertOut:
    """Ingiere una alerta y ejecuta el pipeline: enrich -> MITRE -> responder."""
    alert_id = alert.alert_id or uuid.uuid4().hex
    logger.info(
        "alert_received alert_id=%s source=%s rule_id=%s",
        alert_id,
        alert.source,
        alert.rule_id,
    )
    audit_logger.log(
        "alert_received",
        alert_id=alert_id,
        details={"source": alert.source, "rule_id": alert.rule_id},
    )

    enrichment_results: list[EnrichmentOut] = []
    targets_to_block: list[str] = []

    if alert.src_ip:
        ip_enum = await enricher.enrich_ip(alert.src_ip)  # type: ignore[arg-type]
        enrichment_results.append(
            EnrichmentOut(
                ip=ip_enum.ip,
                vt=ip_enum.vt,
                abuseipdb=ip_enum.abuseipdb,
                shodan=ip_enum.shodan,
                greynoise=ip_enum.greynoise,
                error=ip_enum.error,
            )
        )
        # Si alguna fuente de enriquecimiento devolvió datos, candidata a bloqueo
        if ip_enum.vt or ip_enum.abuseipdb or ip_enum.shodan or ip_enum.greynoise:
            targets_to_block.append(alert.src_ip)
    audit_logger.log(
        "alert_enriched",
        alert_id=alert_id,
        details={
            "ips_enriched": [e.ip for e in enrichment_results],
            "errors": [e.error for e in enrichment_results if e.error],
        },
    )

    mitre_result = mitre.map_alert(alert.rule_description or "", [alert.rule_id or ""])
    audit_logger.log(
        "alert_mapped",
        alert_id=alert_id,
        details={
            "tactics": mitre_result["tactics"],
            "techniques": mitre_result["techniques"],
        },
    )

    response_results: list[ResponseOut] = []
    for ip in targets_to_block:
        result = await responder.block_ip(ip, os_type="linux")
        response_results.append(
            ResponseOut(
                action="block_ip",
                target=ip,
                success=result.success,
                output=result.output,
                error=result.error,
            )
        )

    logger.info("alert_processed alert_id=%s actions=%s", alert_id, len(response_results))
    audit_logger.log(
        "alert_responded",
        alert_id=alert_id,
        details={
            "actions": [
                {"action": r.action, "target": r.target, "success": r.success}
                for r in response_results
            ]
        },
    )
    return AlertOut(
        alert_id=alert_id,
        source=alert.source,
        enrichment=enrichment_results,
        mitre=MitreOut(**mitre_result),
        response=response_results,
        status="processed",
    )


@app.get("/audit", tags=["audit"])
async def get_audit(
    alert_id: str | None = None, event_type: str | None = None
) -> list[dict[str, Any]]:
    """Devuelve el historial de auditoría filtrado opcionalmente."""
    return audit_logger.get_events(alert_id=alert_id, event_type=event_type)

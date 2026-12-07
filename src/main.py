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

# --- Extensiones opcionales ---
from src.extensions import (
    send_email_notification,
    ThreatIntelClient,
    generate_alert_report,
    RuleEngine,
    AuditDatabase,
    TicketingClient,
    AlertCorrelator,
    InMemoryQueue,
    RealTimeDashboard,
)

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
    global enricher, mitre, responder, wazuh_client, audit_db, rule_engine, alert_correlator, processing_queue, realtime_dashboard, threat_intel, ticketing, email_config
    
    # Inicializar enriquecedor, mapeador y respondedor
    enricher = Enricher()
    mitre = MitreMapper()
    responder = Responder(dry_run=True)
    
    # --- Inicializar las 9 features opcionales ---
    
    # 5. Historial persistente en base de datos SQLite (feature #5)
    audit_db_path = os.getenv("AUDIT_DB_PATH", "metrics/audit.db")
    os.makedirs(os.path.dirname(audit_db_path) or ".", exist_ok=True)
    audit_db = AuditDatabase(db_path=audit_db_path)
    
    # 4. Motor de reglas de negocio (feature #4)
    rules_config = os.getenv("RULES_CONFIG", "[]")
    rule_engine = RuleEngine(rules=json.loads(rules_config) if rules_config else [])
    
    # 7. Motor de correlación de alertas (feature #7)
    alert_correlator = AlertCorrelator()
    
    # 8. Cola de procesamiento en memoria (feature #8)
    processing_queue = InMemoryQueue()
    
    # 9. Panel de mando en tiempo real SSE (feature #9)
    realtime_dashboard = RealTimeDashboard()
    
    # 2. Integración con threat intelligence (feature #2)
    ti_api_key = os.getenv("THREAT_INTEL_KEY", "")
    threat_intel = ThreatIntelClient(api_key=ti_api_key)
    
    # 6. Integración con sistemas de ticketing (feature #6)
    ticket_config = {
        "base_url": os.getenv("TICKETING_BASE_URL", ""),
        "api_key": os.getenv("TICKETING_API_KEY", ""),
        "jira_project": os.getenv("TICKETING_JIRA_PROJECT", ""),
    }
    ticketing = TicketingClient(config=ticket_config)
    
    # 1. Notificaciones por correo email (feature #1)
    email_config = {
        "smtp_host": os.getenv("SMTP_HOST", ""),
        "smtp_port": int(os.getenv("SMTP_PORT", "587")),
        "smtp_user": os.getenv("SMTP_USER", ""),
        "smtp_password": os.getenv("SMTP_PASSWORD", ""),
    }
    
    logger.info("engine_initialized all_features_loaded=%s", True)
    yield
    
    # Limpiar recursos
    if enricher:
        await enricher.aclose()
    if audit_db:
        audit_db.close()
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


# --- Endpoints para las 9 features opcionales ---

# 1. Notificaciones por correo electrónica
@app.post("/email/notify", tags=["extensions"])
async def email_notify(
    subject: str = Body(..., description="Asunto del correo"),
    body: str = Body(..., description="Cuerpo del correo"),
    recipient: str = Body(..., description="Destinatario"),
    api_key: str = Depends(check_auth),
) -> dict[str, str]:
    """Enviar notificaci\u00f3n por correo electrónica."""
    success = await send_email_notification(
        subject=subject,
        body=body,
        recipient=recipient,
        smtp_host=email_config["smtp_host"],
        smtp_port=email_config["smtp_port"],
        smtp_user=email_config["smtp_user"],
        smtp_password=email_config["smtp_password"],
    )
    return {
        "status": "sent" if success else "failed",
        "feature": "email_notification",
    }


# 2. Threat intelligence lookup
@app.post("/threat/intel", tags=["extensions"])
async def threat_intel_lookup(
    indicator: str = Body(..., description="IP, hash o URL a consultar"),
    api_type: str = Body("otx", description="Tipo de threat intel: otx o urlhaus"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Consultar threat intelligence sobre un indicador."""
    result = None
    if api_type == "otx":
        result = await threat_intel.check_otx(indicator)
    elif api_type == "urlhaus":
        result = await threat_intel.check_urlhaus(indicator)
    
    return {
        "indicator": indicator,
        "type": api_type,
        "result": result or {"status": "no_data"},
        "feature": "threat_intelligence",
    }


# 3. Generar reporte de alerta
@app.post("/report/generate", tags=["extensions"])
async def generate_report(
    alert_id: str = Body(..., description="ID de la alerta"),
    format_type: str = Body("summary", description="Formato: summary o html"),
    api_key: str = Depends(check_auth),
) -> dict[str, str]:
    """Generar reporte de alerta."""
    alert_data = await audit_db.get_events(alert_id=alert_id)
    if not alert_data:
        raise HTTPException(status_code=404, detail="Alert not found")
    report = generate_alert_report(alert_data[0] if alert_data else {}, format_type=format_type)
    filename = f"alert_report_{alert_id}_{format_type}.{'txt' if format_type == 'text' else 'html'}"
    return {
        "report": report,
        "filename": filename,
        "format": format_type,
        "feature": "alert_report",
    }


# 4. Evaluar reglas de negocio
@app.post("/rules/evaluate", tags=["extensions"])
async def evaluate_rules(
    alert_data: Dict[str, Any] = Body(..., description="Datos de la alerta"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Evaluar reglas de negocio sobre una alerta."""
    result = rule_engine.evaluate(alert_data)
    return {
        "alert_correlate_id": str(uuid.uuid4().hex[:8]),
        "matched": result["matched"],
        "rules_evaluated": len(rule_engine.rules),
        "results": result["results"],
        "feature": "rule_engine",
    }


# 5. Historial persistente - consultas avanzadas
@app.get("/db/events", tags=["extensions"])
async def db_events(
    alert_id: Optional[str] = None,
    event_type: Optional[str] = None,
    api_key: str = Depends(check_auth),
) -> list[dict[str, Any]]:
    """Obtener eventos de la base de datos SQLite filtrados."""
    return audit_db.get_events(alert_id=alert_id, event_type=event_type)


# 6. Crear ticket en sistema de ticketing
@app.post("/ticket/create", tags=["extensions"])
async def create_ticket(
    title: str = Body(..., description="T\u00edtulo del ticket"),
    description: str = Body(..., description="Des\u00e1llada"),
    severity: str = Body("medium", description="Severidad: low/medium/high"),
    source: str = Body("purpleflow", description="Fuente del ticket"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Crear un ticket en el sistema de ticketing."""
    ticket = await ticketing.create_ticket(
        title=title,
        description=description,
        severity=severity,
        source=source,
    )
    return {
        "ticket": ticket,
        "feature": "ticketing",
    }


# 7. Obtener patrones correlacionados
@app.get("/correlation/patterns", tags=["extensions"])
async def get_correlated_patterns(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Obtener patrones de correlaci\u00f3n de alertas detectados."""
    patterns = alert_correlator.get_correlated_alerts()
    return {
        "correlated_patterns": patterns,
        "total_patterns": len(patterns),
        "feature": "alert_correlation",
    }


# 8. Estado de la cola de procesamiento
@app.get("/queue/status", tags=["extensions"])
async def queue_status(api_key: str = Depends(check_auth)) -> dict[str, int]:
    """Obtener el estado actual de la cola de procesamiento."""
    return {
        "queue_size": processing_queue.size(),
        "max_capacity": processing_queue._max_size,
        "feature": "in_memory_queue",
    }


# 9. Eventos SSE para panel de mando en tiempo real
@app.post("/realtime/subscribe", tags=["extensions"])
async def realtime_subscribe(api_key: str = Depends(check_auth)) -> dict[str, str]:
    """Suscribirse a actualizaciones en tiempo real SSE."""
    queue = realtime_dashboard.subscribe()
    return {
        "status": "subscribed",
        "feature": "realtime_dashboard",
        "note": "Mantener la conexi\u00f3n abierta para recibir eventos SSE",
    }


async def realtime_broadcast_event(event_type: str, data: dict) -> None:
    """Función helper para broadcast de eventos SSE."""
    await realtime_dashboard.broadcast_event(event_type, data)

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



# --- Extensiones para features solicitas ---

# 11. Reportes semanales programados
from src.extensions import WeeklyReportScheduler

# 12. Panel de control HTML simple
from src.extensions import SimpleDashboard

# 13. Modo mantenimiento
from src.extensions import MaintenanceMode

# 14. Exportador de logs en JSON
from src.extensions import JSONLogsExporter

# 15. Validador de formato IP/Hash
from src.extensions import InputValidator
# --- Extensiones v2 adicionales ---
from src.extensions_v2 import (
    WebSocketBroadcaster,
    PanicMode,
    DailyReportGenerator,
    ActiveDirectoryClient,
    AdaptiveThresholds,
    GeoIPLookup,
    CentralizedLists,
    PlaybookSelector,
    SafeRemediation,
    ComplianceReportGenerator,
)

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




# --- Wazuh API Client ---

class WazuhClient:
    """Cliente ligero para integrar con Wazuh API."""
    
    def __init__(self, base_url: str = "", api_key: str = "") -> None:
        self.base_url = base_url.rstrip("/") if base_url else ""
        self.api_key = api_key
        self._client = None
    
    async def _get_client(self) -> "httpx.AsyncClient":
        import httpx
        if self._client is None:
            timeout = 10
            self._client = httpx.AsyncClient(timeout=timeout)
        return self._client
    
    async def get_alerts(self, limit: int = 50) -> dict[str, Any]:
        """Obtener alertas recientes de Wazuh API."""
        if not self.base_url:
            return {"error": "Wazuh API URL no configurada", "alerts": []}
        try:
            client = await self._get_client()
            headers = {}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            resp = await client.get(f"{self.base_url}/alerts", params={"limit": limit}, headers=headers)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            import logging
            logger = logging.getLogger("wazuh.client")
            logger.warning("wazuh_alerts_error error=%s", str(exc))
            return {"error": str(exc), "alerts": []}
    
    async def get_alert(self, alert_id: str) -> dict[str, Any]:
        """Obtener una alerta específica de Wazuh API."""
        if not self.base_url:
            return {"error": "Wazuh API URL no configurada", "alert": {}}
        try:
            client = await self._get_client()
            headers = {}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            resp = await client.get(f"{self.base_url}/alerts/{alert_id}", headers=headers)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            import logging
            logger = logging.getLogger("wazuh.client")
            logger.warning("wazuh_alert_error error=%s", str(exc))
            return {"error": str(exc), "alert": {}}
    
    async def close(self) -> None:
        if self._client:
            import asyncio
            await self._client.aclose()
            self._client = None


# Instantiate global WazuhClient (optional - can be configured via env)
wazuh_client: WazuhClient | None = None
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
    
    # --- Inicializar las 9 features opcionales previas ---
    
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
    
    # 11. Reportes semanales programados
    weekly_scheduler = WeeklyReportScheduler(
        report_generator=daily_report_generator,
        smtp_config=email_config,
        recipient=os.getenv("RECIPIENT_EMAIL", ""),
        enabled=os.getenv("WEEKLY_REPORTS_ENABLED", "false").lower() == "true",
    )

    # 12. Panel de control HTML simple
    simple_dashboard = SimpleDashboard(
        total_alerts=ALERTS_TOTAL,
        critical_alerts=BLOCKED_IPS_TOTAL,
    )

    # 13. Modo mantenimiento
    maintenance_mode = MaintenanceMode()

    # 14. Exportador de logs en JSON
    json_exporter = JSONLogsExporter(audit_db=audit_db)

    # 15. Validador de formato IP/Hash
    input_validator = InputValidator()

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
    
    # --- Inicializar 10 features v2 adicionales ---
    
    # 1. Alertas WebSocket para dashboard en tiempo real
    websocket_broadcaster = WebSocketBroadcaster()
    
    # 2. Panic Mode / Modo Emergencia
    panic_mode = PanicMode(responder=responder, wazuh_client=wazuh_client)
    
    # 3. Informe Diario Automático
    daily_report_generator = DailyReportGenerator(audit_db=audit_db, alert_correlator=alert_correlator)
    
    # 4. Integración con Active Directory
    ad_config = {
        "server_url": os.getenv("AD_SERVER_URL", ""),
        "bind_dn": os.getenv("AD_BIND_DN", ""),
        "bind_password": os.getenv("AD_BIND_PASSWORD", ""),
        "base_dn": os.getenv("AD_BASE_DN", ""),
    }
    ad_client = ActiveDirectoryClient(config=ad_config)
    
    # 5. Thresholds Adaptativos
    adaptive_thresholds = AdaptiveThresholds(half_life_hours=int(os.getenv("THRESHOLD_HALF_LIFE_HOURS", "24")))
    
    # 6. Geolocalización IP
    geo_ip_lookup = GeoIPLookup()
    
    # 7. Blacklist/Whitelist centralizada
    centralized_lists = CentralizedLists(db_path=os.getenv("LISTS_DB_PATH", "metrics/lists.db"))
    
    # 8. Escenario Playbook Selector
    playbook_selector = PlaybookSelector()
    
    # 9. Auto-remediation Safe
    safe_remediation = SafeRemediation(responder=responder, wazuh_client=wazuh_client, audit_db=audit_db)
    
    # 10. Informe de Cumplimiento
    compliance_generator = ComplianceReportGenerator(audit_db=audit_db)
    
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


# --- Endpoints v2 adicionales (features 1-10) ---

# 1. Broadcast WebSocket para dashboard en tiempo real
@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket, api_key: str = Depends(check_auth)):
    """WebSocket endpoint para recibir alertas en tiempo real."""
    await websocket.accept()
    queue = websocket_broadcaster.subscribe()
    try:
        while True:
            message = await queue.get()
            await websocket.send_text(message)
    except Exception:
        websocket_broadcaster.unsubscribe(queue)
        await websocket.close()

# 2. Panic Mode / Modo Emergencia
@app.post("/panic/activate", tags=["v2"])
async def panic_activate(
    target_ip: str = Body(..., description="IP objetivo para bloqueo"),
    duration_minutes: int = Body(30, description="Duración en minutos"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Activar modo pánico con bloqueo y aislamiento."""
    result = await panic_mode.activate(target_ip=target_ip, duration_minutes=duration_minutes)
    return {
        "status": result.get("status"),
        "activation_time": result.get("activation_time"),
        "duration_minutes": result.get("duration_minutes"),
        "results": result.get("results", []),
        "feature": "panic_mode",
    }

# 3. Informe Diario Automático
@app.post("/report/daily", tags=["v2"])
async def daily_report(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Generar y opcionalmente enviar reporte diario."""
    report = await daily_report_generator.generate_daily_report()
    return {
        "report": report,
        "feature": "daily_report",
        "note": "Use /report/daily/email para enviar por correo"
    }

# 4. Informe Diario por Email
@app.post("/report/daily/email", tags=["v2"])
async def daily_report_email(
    recipient: str = Body(..., description="Dirección de correo destinatario"),
    api_key: str = Depends(check_auth),
) -> dict[str, str]:
    """Enviar reporte diario por correo electrónico."""
    sent = await daily_report_generator.send_daily_report_email(email_config, recipient)
    return {
        "status": "sent" if sent else "failed",
        "feature": "daily_report_email",
    }

# 5. Autenticación Active Directory
@app.post("/ad/authenticate", tags=["v2"])
async def ad_authenticate(
    username: str = Body(..., description="Nombre de usuario"),
    password: str = Body(..., description="Contraseña"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Autenticar usuario contra Active Directory."""
    result = await ad_client.authenticate_user(username=username, password=password)
    groups = ad_client.get_user_groups(username)
    return {
        "authenticated": result,
        "groups": groups,
        "feature": "active_directory",
    }

# 6. Verificar umbral adaptativo
@app.get("/thresholds/check/{metric_name}", tags=["v2"])
async def check_threshold(
    metric_name: str,
    current_value: float,
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Verificar si un valor actual excede el umbral adaptativo."""
    is_anomaly = adaptive_thresholds.is_anomaly(metric_name, current_value)
    threshold = adaptive_thresholds.get_threshold(metric_name)
    return {
        "metric_name": metric_name,
        "current_value": current_value,
        "threshold": threshold,
        "is_anomaly": is_anomaly,
        "feature": "adaptive_thresholds",
    }

# 7. Geolocalización IP
@app.post("/geoip/lookup", tags=["v2"])
async def geoip_lookup(
    ip_str: Body(..., description="Dirección IP a geolocalizar"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Obtener geolocalización de una IP."""
    result = await geo_ip_lookup.lookup(ip_str=ip_str)
    return {
        "ip": result.get("ip"),
        "country": result.get("country"),
        "city": result.get("city"),
        "region": result.get("region"),
        "is_private": result.get("is_private"),
        "feature": "geoip",
    }

# 8. Consultar listas negras/blancas
@app.get("/lists/stats", tags=["v2"])
async def lists_stats(api_key: str = Depends(check_auth)) -> dict[str, int]:
    """Obtener estadísticas de blacklist/whitelist."""
    stats = centralized_lists.get_statistics()
    return {
        "blacklisted_count": stats.get("blacklisted_count", 0),
        "whitelisted_count": stats.get("whitelisted_count", 0),
        "feature": "centralized_lists",
    }

# 9. Añadir a blacklist
@app.post("/lists/blacklist/add", tags=["v2"])
async def add_to_blacklist(
    ip: Body(..., description="IP a añadir a blacklist"),
    reason: Body(..., description="Motivo del bloqueo"),
    added_by: Body("system", description="Quién añade el registro"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Añadir IP a la blacklist centralizada."""
    centralized_lists.add_to_blacklist(ip=ip, reason=reason, added_by=added_by)
    return {
        "ip": ip,
        "reason": reason,
        "added_by": added_by,
        "feature": "centralized_lists",
    }

# 10. Selector de playbook
@app.post("/playbook/select", tags=["v2"])
async def select_playbook(
    threat_type: Body(..., description="Tipo de amenaza"),
    alert_data: Body(..., description="Datos de la alerta"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Seleccionar playbook basado en tipo de amenaza."""
    playbook_name = playbook_selector.select_playbook(threat_type=threat_type, alert_data=alert_data)
    playbook_info = playbook_selector.get_playbook_info(playbook_name)
    return {
        "threat_type": threat_type,
        "selected_playbook": playbook_name,
        "playbook_info": playbook_info,
        "feature": "playbook_selector",
    }

# 11. Verificar remediación segura activa
@app.get("/remediation/active", tags=["v2"])
async def active_remediation(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Obtener remediaciones activas actuales."""
    active = safe_remediation.get_active_remediations()
    return {
        "active_remediations": active,
        "feature": "safe_remediation",
    }

# 12. Generar reporte de cumplimiento PCI-DSS
@app.post("/compliance/pci-dss", tags=["v2"])
async def compliance_pci_dss(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Generar reporte de cumplimiento PCI-DSS."""
    report = compliance_generator.generate_pci_dss_report()
    return {
        "report": report,
        "standard": "PCI-DSS",
        "feature": "compliance_report",
    }

# 13. Generar reporte ISO27001
@app.post("/compliance/iso27001", tags=["v2"])
async def compliance_iso27001(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Generar reporte de cumplimiento ISO27001."""
    report = compliance_generator.generate_iso27001_report()
    return {
        "report": report,
        "standard": "ISO27001",
        "feature": "compliance_report",
    }

# 14. Generar reporte HIPAA
@app.post("/compliance/hipaa", tags=["v2"])
async def compliance_hipaa(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Generar reporte de cumplimiento HIPAA."""
    report = compliance_generator.generate_hipaa_report()
    return {
        "report": report,
        "standard": "HIPAA",
        "feature": "compliance_report",
    }

# --- Features solicitudes adicionales ---

# 11. Scheduler de reportes semanales
@app.post("/report/weekly", tags=["extensions"])
async def weekly_report(api_key: str = Depends(check_auth)) -> dict[str, Any]:
    """Generar y enviar reporte semanal automático."""
    if not weekly_scheduler.enabled:
        return {"status": "disabled", "feature": "weekly_report"}
    report = await weekly_scheduler.generate_weekly_report()
    sent = await weekly_scheduler.send_weekly_email()
    return {
        "report": report,
        "weekly_sent": sent,
        "feature": "weekly_report",
    }

# 12. Panel de control HTML simple
@app.get("/dashboard/simple", tags=["extensions"])
async def simple_dashboard(api_key: str = Depends(check_auth)) -> dict[str, str]:
    """Obtener panel de control en HTML simple."""
    html = simple_dashboard.generate_html()
    return {"html": html, "feature": "simple_dashboard"}

# 13. Modo mantenimiento
@app.post("/maintenance/toggle", tags=["v2"])
async def maintenance_toggle(
    action: str = Body("toggle", description="Action: activate or deactivate"),
    duration_hours: int = Body(24, description="Duración en horas"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Activar o desactivar modo mantenimiento."""
    if action == "activate":
        result = maintenance_mode.activate(duration_hours=duration_hours)
    else:
        result = maintenance_mode.deactivate()
    return {
        "maintenance": result,
        "feature": "maintenance_mode",
    }

# 14. Exportar logs en JSON
@app.get("/logs/export/json", tags=["extensions"])
async def export_logs(
    hours: int = 24,
    event_type: Optional[str] = None,
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Exportar logs en formato JSON."""
    logs = json_exporter.export_recent_logs(hours=hours, event_type=event_type)
    return {
        "logs": json.loads(logs),
        "count": json.loads(logs).__len__() if logs else 0,
        "hours": hours,
        "feature": "json_logs_export",
    }

# 15. Validador de formato IP/Hash
@app.post("/validate/ip", tags=["v2"])
async def validate_ip(
    ip_str: Body(..., description="Dirección IP a validar"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Validar formato de dirección IP."""
    result = input_validator.validate_ip(ip_str=ip_str)
    return {
        "ip": ip_str,
        "valid": result.get("valid", False),
        "ip_version": result.get("ip_version"),
        "is_private": result.get("is_private"),
        "error": result.get("error"),
        "feature": "input_validator",
    }

@app.post("/validate/hash", tags=["v2"])
async def validate_hash(
    hash_str: Body(..., description="Hash a validar"),
    hash_type: Body("auto", description="Tipo: md5, sha1, sha256 o auto"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Validar formato de hash."""
    result = input_validator.validate_hash(hash_str=hash_str, hash_type=hash_type)
    return {
        "hash": hash_str,
        "valid": result.get("valid", False),
        "hash_type": result.get("hash_type"),
        "feature": "input_validator",
    }


# --- Wazuh API y Splunk HEC endpoints ---

@app.get("/wazuh/alerts", tags=["integrations"])
async def wazuh_alerts(
    limit: int = 50,
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Obtener alertas recientes de Wazuh API."""
    if not wazuh_client:
        return {"error": "Wazuh Client no inicializado", "alerts": []}
    result = await wazuh_client.get_alerts(limit=limit)
    return {"alerts": result.get("alerts", []), "feature": "wazuh_api"}

@app.get("/wazuh/alert/{alert_id}", tags=["integrations"])
async def wazuh_alert_detail(
    alert_id: str,
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Obtener una alerta específica de Wazuh API."""
    result = await wazuh_client.get_alert(alert_id=alert_id)
    return {"alert": result.get("alert", {}), "feature": "wazuh_api"}

@app.post("/splunk/hec", tags=["integrations"])
async def splunk_hec(
    event: dict = Body(..., description="Evento Splunk HEC"),
    api_key: str = Depends(check_auth),
) -> dict[str, Any]:
    """Enviar evento a Splunk via HEC."""
    import httpx
    hec_url = os.getenv("SPLUNK_HEC_URL", "")
    hec_token = os.getenv("SPLUNK_HEC_TOKEN", "")
    if not hec_url or not hec_token:
        return {"error": "Splunk HEC no configurado", "feature": "splunk_hec"}
    try:
        client = httpx.AsyncClient(timeout=10)
        headers = {"Authorization": f"Splunk {hec_token}"}
        resp = await client.post(hec_url, json=event, headers=headers)
        await client.aclose()
        return {"status": "sent" if resp.status_code == 200 else "failed", "feature": "splunk_hec"}
    except Exception as exc:
        return {"error": str(exc), "feature": "splunk_hec"}

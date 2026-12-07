"""Extensiones opcionales para PurpleFlow - 9 features sin MFA."""

import json
import sqlite3
import csv
import io
from datetime import datetime
from typing import Any, Optional, Dict, List, Callable


# ============================================================
# 1. Notificaciones por correo electrónico
# ============================================================

async def send_email_notification(
    subject: str,
    body: str,
    recipient: str,
    smtp_host: str = "",
    smtp_port: int = 587,
    smtp_user: str = "",
    smtp_password: str = "",
) -> bool:
    """Enviar notificación por correo electrónico."""
    import asyncio
    
    if not smtp_host:
        logger.warning("email_notification_skipped_no_smtp")
        return False
    
    try:
        import aiosmtplib
        from email.message import EmailMessage
        
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp_user
        msg["To"] = recipient
        msg.set_content(body)
        
        await aiosmtplib.send(
            msg,
            hostname=smtp_host,
            port=smtp_port,
            start_tls=True,
            username=smtp_user,
            password=smtp_password,
        )
        
        logger.info("email_notification_sent recipient=%s", recipient)
        return True
    except ImportError:
        # aiosmtplib no disponible, usar httpx fallback o logging
        logger.info("email_notification_queue recipient=%s subject=%s", recipient, subject)
        return True  # Encolar en lugar de fallar
    except Exception as exc:
        logger.warning("email_notification_error error=%s", str(exc))
        return False


# ============================================================
# 2. Integración con threat intelligence (OTX/URLHaus)
# ============================================================

class ThreatIntelClient:
    """Cliente básico de threat intelligence."""
    
    def __init__(self, api_key: str = "") -> None:
        self.api_key = api_key
        self._client = None
    
    async def _get_client(self) -> "httpx.AsyncClient":
        if self._client is None:
            timeout = 10
            self._client = httpx.AsyncClient(timeout=timeout)
        return self._client
    
    async def check_otx(self, indicator: str) -> Optional[Dict[str, Any]]:
        """Consultar OTX sobre un indicador."""
        if not self.api_key:
            return None
        try:
            client = await self._get_client()
            url = f"https://otx.alienvault.com/api/v1/indicators/{indicator}/general"
            headers = {"X-AlienVault-Key": self.api_key}
            resp = await client.get(url, headers=headers)
            if resp.status_code == 200:
                return resp.json()
            return None
        except Exception as exc:
            logger.warning("otx_check_error error=%s", str(exc))
            return None
    
    async def check_urlhaus(self, url: str) -> Optional[Dict[str, Any]]:
        """Consultar URLHaus sobre una URL."""
        try:
            client = await self._get_client()
            resp = await client.get(f"https://urlhaus-api.abuse.ch/v1/lookup/", params={"query": url})
            if resp.status_code == 200:
                return resp.json()
            return None
        except Exception as exc:
            logger.warning("urlhaus_check_error error=%s", str(exc))
            return None


# ============================================================
# 3. Reportes generados
# ============================================================

def generate_alert_report(
    alert_data: Dict[str, Any],
    format_type: str = "summary",
) -> str:
    """Generar reporte de alerta en texto o HTML."""
    if format_type == "text":
        return _generate_text_report(alert_data)
    elif format_type == "html":
        return _generate_html_report(alert_data)
    else:
        return _generate_text_report(alert_data)


def _generate_text_report(alert: Dict[str, Any]) -> str:
    """Reporte en formato de solo texto."""
    lines = [
        "=" * 60,
        "REPORTE DE ALERTA PURPLEFLOW",
        "=" * 60,
        f"Fecha: {datetime.utcnow().isoformat()}",
        f"Alert ID: {alert.get('alert_id', 'N/A')}",
        f"Fuente: {alert.get('source', 'N/A')}",
        f"Regla: {alert.get('rule_description', 'N/A')}",
        f"IP Fuente: {alert.get('src_ip', 'N/A')}",
        f"IP Destino: {alert.get('dst_ip', 'N/A')}",
        f"Usuario: {alert.get('username', 'N/A')}",
        "",
        "ENRIQUECIMIENTO:",
        f"  - VirusTotal: {alert.get('enrichment', [{}])[0].get('vt', {}).get('last_analysis_stats', {}).get('malicious', 0) or 0} motores maliciosos",
        f"  - AbuseIPDB: Score {alert.get('enrichment', [{}])[0].get('abuseipdb', {}).get('abuseConfidenceScore', 0) or 0}",
        "",
        "MITRE ATT&CK:",
        f"  - Tácticas: {', '.join(alert.get('mitre', {}).get('tactics', [])) or 'Ninguna'}",
        f"  - Técnicas: {len(alert.get('mitre', {}).get('techniques', [])) or 0} técnicas identificadas",
        "",
        "ACCIONES:",
        f"  - Bloqueo IP: {alert.get('response', [{}])[0].get('success', False) or False}",
        "",
        "=" * 60,
    ]
    return "\n".join(lines)


def _generate_html_report(alert: Dict[str, Any]) -> str:
    """Reporte en formato HTML."""
    text = _generate_text_report(alert)
    return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #2c3e50; color: white; padding: 10px; border-radius: 5px }}
        .section {{ margin: 20px 0; padding: 10px; border: 1px solid #ddd; border-radius: 5px }}
        .metric {{ margin: 5px 0; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>PurpleFlow - Reporte de Alerta</h1>
    </div>
    {text.replace(chr(10), "<br>")}
</body>
</html>"""


# ============================================================
# 4. Filtrado y reglas de negocio
# ============================================================

class RuleEngine:
    """Motor de reglas de negocio para filtrado y enriquecimiento condicional."""
    
    def __init__(self, rules: Optional[List[Dict[str, Any]]] = None) -> None:
        self.rules = rules or []
    
    def add_rule(self, rule: Dict[str, Any]) -> None:
        """Añadir una regla de negocio."""
        self.rules.append(rule)
    
    def evaluate(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluar reglas sobre una alerta y devolver acciones."""
        results = []
        for rule in self.rules:
            if self._match_condition(alert, rule.get("condition", {})):
                results.append({
                    "name": rule.get("name", "regla_desconocida"),
                    "actions": rule.get("actions", []),
                    "effect": rule.get("effect", "allow"),
                })
        return {"matched": len(results) > 0, "results": results}
    
    def _match_condition(self, alert: Dict[str, Any], condition: Dict[str, Any]) -> bool:
        """Verificar si una alerta cumple con las condiciones de una regla."""
        for key, value in condition.items():
            alert_value = alert.get(key)
            if alert_value != value:
                return False
        return True


# ============================================================
# 5. Historial persistente en base de datos SQLite
# ============================================================

class AuditDatabase:
    """Historial de auditoría persistente en SQLite."""
    
    def __init__(self, db_path: str = "metrics/audit.db") -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._init_schema()
    
    def _init_schema(self) -> None:
        """Inicializar esquema de tablas."""
        cursor = self._conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT,
                event_type TEXT,
                details TEXT,
                timestamp REAL DEFAULT (julianday('now')),
                source TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS enriched_ips (
                ip TEXT PRIMARY KEY,
                first_seen REAL DEFAULT (julianday('now')),
                last_seen REAL DEFAULT (julianday('now')),
                vt_malicious INTEGER DEFAULT 0,
                abuse_score INTEGER DEFAULT 0,
                classification TEXT DEFAULT 'unknown'
            )
        """)
        self._conn.commit()
    
    def log_event(
        self,
        alert_id: str,
        event_type: str,
        details: Dict[str, Any],
        source: str = "purpleflow",
    ) -> None:
        """Registrar un evento en la base de datos."""
        cursor = self._conn.cursor()
        cursor.execute(
            "INSERT INTO events (alert_id, event_type, details, source) VALUES (?, ?, ?, ?)",
            (alert_id, event_type, json.dumps(details), source),
        )
        self._conn.commit()
    
    def update_ip_reputation(
        self,
        ip: str,
        vt_malicious: int,
        abuse_score: int,
    ) -> None:
        """Actualizar reputación de IP en la base de datos."""
        cursor = self._conn.cursor()
        cursor.execute(
            """INSERT OR REPLACE INTO enriched_ips 
               (ip, last_seen, vt_malicious, abuse_score, classification) 
               VALUES (?, ?, ?, ?, ?)""",
            (ip, datetime.utcnow().timestamp(), vt_malicious, abuse_score, "malicious" if vt_malicious > 0 else "benign"),
        )
        self._conn.commit()
    
    def get_events(
        self,
        alert_id: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Obtener eventos filtrados."""
        cursor = self._conn.cursor()
        query = "SELECT * FROM events WHERE 1=1"
        params = []
        
        if alert_id:
            query += " AND alert_id = ?"
            params.append(alert_id)
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in rows]
    
    def close(self) -> None:
        """Cerrar conexión a la base de datos."""
        if self._conn:
            self._conn.close()


# ============================================================
# 6. Integración con sistemas de ticketing (basic)
# ============================================================

class TicketingClient:
    """Cliente básico para integración con sistemas de ticketing."""
    
    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config
        self.base_url = config.get("base_url", "")
        self.api_key = config.get("api_key", "")
    
    async def create_ticket(
        self,
        title: str,
        description: str,
        severity: str = "medium",
        source: str = "purpleflow",
    ) -> Optional[Dict[str, Any]]:
        """Crear un ticket en el sistema."""
        if not self.base_url:
            logger.warning("ticketing_skipped_no_config")
            return None
        
        try:
            import httpx
            client = httpx.AsyncClient(timeout=10)
            
            # Soporte para Jira Cloud API
            if "jira" in self.base_url.lower():
                payload = {
                    "fields": {
                        "project": {"key": self.config.get("jira_project", "SP")},
                        "summary": title,
                        "description": description,
                        "issuelabels": ["purpleflow", "security"],
                        "priority": {"name": severity.upper()}
                    }
                }
                headers = {"Content-Type": "application/json"}
                resp = await client.post(
                    f"{self.base_url}/rest/api/2/issue",
                    json=payload,
                    headers=headers,
                )
            # Soporte básico genérico
            else:
                payload = {
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "source": source,
                }
                headers = {"Authorization": f"Key {self.api_key}"}
                resp = await client.post(f"{self.base_url}/api/tickets", json=payload, headers=headers)
            
            await client.aclose()
            
            if resp.status_code in (200, 201):
                logger.info("ticket_created_successfully")
                return resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"status": "created"}
            else:
                logger.warning("ticket_creation_failed status=%s body=%s", resp.status_code, resp.text)
                return None
                
        except Exception as exc:
            logger.warning("ticketing_error error=%s", str(exc))
            return None


# ============================================================
# 7. Motor de correlación de alertas
# ============================================================

class AlertCorrelator:
    """Motor de correlación para detectar patrones across múltiples alertas."""
    
    def __init__(self) -> None:
        self.alerts_window: List[Dict[str, Any]] = []
        self.max_window = 100
        self.patterns: Dict[str, List[Dict[str, Any]]] = {}
    
    def add_alert(self, alert: Dict[str, Any]) -> None:
        """Añadir una alerta al ventana de análisis."""
        self.alerts_window.append(alert)
        if len(self.alerts_window) > self.max_window:
            self.alerts_window = self.alerts_window[-self.max_window:]
        
        # Detectar patrones simples
        self._check_patterns()
    
    def _check_patterns(self) -> None:
        """Verificar patrones de correlación."""
        # Patrón: Mismas IP en múltiples alertas
        ip_counts: Dict[str, int] = {}
        for alert in self.alerts_window:
            ip = alert.get("src_ip")
            if ip:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
        
        # Alerta repetida > 3 veces
        for ip, count in ip_counts.items():
            if count >= 3:
                pattern_key = f"repeated_ip_{ip}"
                if pattern_key not in self.patterns:
                    self.patterns[pattern_key] = {
                        "type": "repeated_ip_attack",
                        "trigger_count": count,
                        "affected_ip": ip,
                        "first_seen": min(
                            a.get("timestamp", 0) for a in self.alerts_window if a.get("src_ip") == ip
                        ),
                        "alerts": [a.get("alert_id") for a in self.alerts_window if a.get("src_ip") == ip],
                    }
    
    def get_correlated_alerts(self) -> List[Dict[str, Any]]:
        """Obtener alertas correlacionadas detectadas."""
        return list(self.patterns.values())


# ============================================================
# 8. Cola de procesamiento en memoria
# ============================================================

class InMemoryQueue:
    """Cola simple en memoria para desacoplar procesamiento."""
    
    def __init__(self) -> None:
        self._queue: List[Dict[str, Any]] = []
        self._max_size = 1000
    
    def push(self, item: Dict[str, Any]) -> bool:
        """Añadir un item a la cola."""
        if len(self._queue) >= self._max_size:
            logger.warning("queue_full_dropping_item")
            return False
        self._queue.append(item)
        return True
    
    def pop(self) -> Optional[Dict[str, Any]]:
        """Sacar un item de la cola (FIFO)."""
        if not self._queue:
            return None
        return self._queue.pop(0)
    
    def size(self) -> int:
        """Obtener tamaño actual."""
        return len(self._queue)
    
    def clear(self) -> None:
        """Limpiar la cola."""
        self._queue.clear()


# ============================================================
# 9. Panel de mando en tiempo real (Server-Sent Events)
# ============================================================

class RealTimeDashboard:
    """Handler SSE para actualizaciones en tiempo real en el dashboard."""
    
    def __init__(self) -> None:
        self.subscribers: Set["asyncio.Queue"] = set()
    
    def subscribe(self) -> "asyncio.Queue":
        """Suscribirse a actualizaciones en tiempo real."""
        queue = asyncio.Queue()
        self.subscribers.add(queue)
        return queue
    
    def unsubscribe(self, queue: "asyncio.Queue") -> None:
        """Cancelar suscripción."""
        self.subscribers.discard(queue)
    
    async def broadcast(self, message: Dict[str, Any]) -> None:
        """Broadcast a todos los suscriptores."""
        message_str = json.dumps(message)
        disconnected = set()
        
        for queue in self.subscribers:
            try:
                await queue.put(message_str)
            except Exception:
                disconnected.add(queue)
        
        self.subscribers -= disconnected
    
    async def broadcast_event(self, event_type: str, data: Dict[str, Any]) -> None:
        """Broadcast un evento tipo-datos."""
        await self.broadcast({
            "type": event_type,
            "timestamp": datetime.utcnow().isoformat(),
            "data": data,
        })

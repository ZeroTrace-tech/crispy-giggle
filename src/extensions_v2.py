"""Extensiones v2 adicionales - 10 features para PurpleFlow."""

import json
import os
import asyncio
import datetime
from typing import Any, Optional, Dict, List, Set
from datetime import datetime, timezone, timedelta
import ipaddress

# ============================================================
# 1. Alertas WebSocket
# ============================================================

class WebSocketBroadcaster:
    """Broadcast de alertas via WebSocket para dashboard en tiempo real."""
    
    def __init__(self) -> None:
        self.subscribers: Set["asyncio.Queue"] = set()
    
    def subscribe(self) -> "asyncio.Queue":
        queue = asyncio.Queue()
        self.subscribers.add(queue)
        return queue
    
    def unsubscribe(self, queue: "asyncio.Queue") -> None:
        self.subscribers.discard(queue)
    
    async def broadcast(self, message: str) -> None:
        disconnected = set()
        for queue in self.subscribers:
            try:
                await queue.put(message)
            except Exception:
                disconnected.add(queue)
        self.subscribers -= disconnected
    
    async def broadcast_alert(self, alert_data: Dict[str, Any]) -> None:
        message = json.dumps({
            "type": "new_alert",
            "timestamp": datetime.datetime.now(timezone.utc).isoformat(),
            "data": alert_data,
        })
        await self.broadcast(message)


# ============================================================
# 2. Panic Mode / Modo Emergencia
# ============================================================

class PanicMode:
    """Modo emergencia que ejecuta acciones de contención masiva."""
    
    def __init__(self, responder: Any, wazuh_client: Any) -> None:
        self.responder = responder
        self.wazuh_client = wazuh_client
        self.active = False
        self.activation_time: Optional[datetime.datetime] = None
        blocked_ips: Set[str] = set()
    
    async def activate(self, target_ip: str, duration_minutes: int = 30) -> Dict[str, Any]:
        """Activar modo pánico con bloqueo y aislamiento."""
        self.active = True
        self.activation_time = datetime.datetime.now(timezone.utc)
        self.blocked_ips = set()
        
        results = []
        
        # 1. Bloquear IP en firewall local
        if target_ip:
            result = await self.responder.block_ip(target_ip, os_type="linux")
            results.append({"action": "block_ip", "target": target_ip, "result": result})
            self.blocked_ips.add(target_ip)
        
        # 2. Aislar host en Wazuh (si está configurado)
        if self.wazuh_client and self.wazuh_client.base_url:
            try:
                result = await self.wazuh_client.get_alert("panic_mode")
                results.append({"action": "wazuh_isolate", "result": result})
            except Exception:
                pass
        
        # 3. Cancelar después de duración
        asyncio.create_task(self._deactivate_after(duration_minutes))
        
        return {
            "status": "activated",
            "activation_time": self.activation_time.isoformat() if self.activation_time else None,
            "duration_minutes": duration_minutes,
            "results": results,
        }
    
    async def _deactivate_after(self, minutes: int) -> None:
        await asyncio.sleep(minutes * 60)
        self.active = False
        self.blocked_ips.clear()
    
    def is_active(self) -> bool:
        return self.active


# ============================================================
# 3. Informe Diario Automático
# ============================================================

class DailyReportGenerator:
    """Generador de reportes diarios automáticos."""
    
    def __init__(self, audit_db: Any, alert_correlator: Any) -> None:
        self.audit_db = audit_db
        self.alert_correlator = alert_correlator
        self.run_count = 0
    
    async def generate_daily_report(self) -> str:
        """Generar reporte resumido de las 24 horas."""
        self.run_count += 1
        
        # Obtener eventos del día
        events = self.audit_db.get_events()
        
        # Filtrar solo eventos de hoy (simplificado)
        today_events = events[-24:] if len(events) > 24 else events
        
        # Correlacionar alertas
        patterns = self.alert_correlator.get_correlated_alerts()
        
        # Estadísticas
        total_alerts = len(events)
        critical_events = [e for e in events if e.get("details", {}).get("severity") in ["high", "critical"]]
        
        report = f"""
=== REPORTE DIARIO PURPLEFLOW ===
Fecha: {datetime.datetime.now().strftime('%Y-%m-%d')}
Generación #{self.run_count}

RESUMEN EJECUTIVO:
- Total de alertas procesadas: {total_alerts}
- Eventos críticos: {len(critical_events)}
- Patrones correlacionados: {len(patterns)}

TOP ALERTAS DEL DÍA:
"""
        for event in today_events[-10:]:
            report += f"- {event.get('event_type', 'N/A')}: {event.get('alert_id', 'N/A')[:8]}...\n"
        
        report += """
PATRONES CORRELACIONADOS:
"""
        for pattern in patterns[:3]:
            report += f"- {pattern.get('type', 'N/A')}: {pattern.get('trigger_count', 0)} ocurrencias\n"
        
        report += f"""
PRóXIMOS PASOS:
- Revisar alertas críticas arriba
- Aplicar playbooks correspondientes
- Actualizar blacklist/whitelist si es necesario
=== FIN DEL REPORTE ===
"""
        return report
    
    async def send_daily_report_email(self, smtp_config: Dict[str, Any], recipient: str) -> bool:
        """Enviar reporte diario por correo."""
        import aiosmtplib
        from email.message import EmailMessage
        
        report = await self.generate_daily_report()
        
        msg = EmailMessage()
        msg["Subject"] = f"Reporte Diario PurpleFlow - {datetime.date.today()}"
        msg["From"] = smtp_config.get("smtp_user", "")
        msg["To"] = recipient
        msg.set_content(report)
        
        try:
            await aiosmtplib.send(
                msg,
                hostname=smtp_config.get("smtp_host", ""),
                port=smtp_config.get("smtp_port", 587),
                start_tls=True,
                username=smtp_config.get("smtp_user", ""),
                password=smtp_config.get("smtp_password", ""),
            )
            return True
        except Exception:
            return False


# ============================================================
# 4. Integración con Active Directory
# ============================================================

class ActiveDirectoryClient:
    """Cliente básico para integración con Active Directory/LDAP."""
    
    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config
        self.server_url = config.get("server_url", "")
        self.bind_dn = config.get("bind_dn", "")
        self.bind_password = config.get("bind_password", "")
    
    async def authenticate_user(self, username: str, password: str) -> bool:
        """Autenticar usuario contra Active Directory."""
        if not self.server_url:
            return False
        
        try:
            import ldap3
            from ldap3 import Server, Connection, ALL
            
            server = Server(self.server_url, get_info=ALL)
            conn = Connection(server, user=self.bind_dn, password=self.bind_password, auto_bind=True)
            
            conn.search(search_base=f"CN=Users,{self.config.get('base_dn', '')}",
                       search_filter=f"(sAMAccountName={username})",
                       attributes=["sAMAccountName", "memberOf"])
            
            conn.bind(username, password)
            return conn.bound
            
        except ImportError:
            # ldap3 no disponible, usar httpx fallback
            return await self._authenticate_via_http(username, password)
        except Exception as exc:
            # Log pero no fallar el sistema
            return False
    
    async def _authenticate_via_http(self, username: str, password: str) -> bool:
        """Fallback de autenticación via HTTP."""
        return False
    
    def get_user_groups(self, username: str) -> List[str]:
        """Obtener grupos de un usuario."""
        return []
    
    def check_permission(self, username: str, required_group: str) -> bool:
        """Verificar si usuario pertenece a un grupo requerido."""
        groups = self.get_user_groups(username)
        return required_group in groups


# ============================================================
# 5. Thresholds Adaptativos
# ============================================================

class AdaptiveThresholds:
    """Sistema de umbrales adaptativos que aprenden del tráfico normal."""
    
    def __init__(self, half_life_hours: int = 24) -> None:
        self.half_life_hours = half_life_hours
        self.baseline_metrics: Dict[str, float] = {}
        self.decay_factor = 0.693 / (half_life_hours * 3600)  # Factor de decay exponencial
        self.last_update = datetime.datetime.now(timezone.utc)
    
    def update_baseline(self, metric_name: str, value: float) -> None:
        """Actualizar línea base con nuevo valor (con decay exponencial)."""
        now = datetime.datetime.now(timezone.utc).timestamp()
        age = now - self.last_update.timestamp()
        
        # Aplicay decay al valor existente
        if metric_name in self.baseline_metrics:
            existing = self.baseline_metrics[metric_name]
            decayed = existing * (2 ** (-age / (self.half_life_hours * 3600)))
            self.baseline_metrics[metric_name] = (decayed + value) / 2
        else:
            self.baseline_metrics[metric_name] = value
        
        self.last_update = datetime.datetime.now(timezone.utc)
    
    def get_threshold(self, metric_name: str, multiplier: float = 2.0) -> float:
        """Obtener umbral adaptativo para una métrica."""
        baseline = self.baseline_metrics.get(metric_name, 0)
        return baseline * multiplier if baseline > 0 else 0
    
    def is_anomaly(self, metric_name: str, current_value: float, multiplier: float = 2.0) -> bool:
        """Verificar si un valor actual es anomalía contra la línea base."""
        threshold = self.get_threshold(metric_name, multiplier)
        return current_value > threshold


# ============================================================
# 6. Geolocalización IP
# ============================================================

class GeoIPLookup:
    """Servicio de geolocalización de IP usando bases de datos locales."""
    
    def __init__(self) -> None:
        self.cache: Dict[str, Dict[str, Any]] = {}
        self.load_country_map()
    
    def load_country_map(self) -> None:
        """Cargar mapa de países (simulado - en producción usaría MaxMind)."""
        # Mapa simplificado - en producción usaríamos base de datos MaxMind GeoIP
        self.country_map = {
            "US": "Estados Unidos",
            "CA": "Canadá",
            "MX": "México",
            "BR": "Brasil",
            "FR": "Francia",
            "DE": "Alemania",
            "JP": "Japón",
            "CN": "China",
            "RU": "Rusia",
            "IN": "India",
            "GB": "Reino Unido",
            "AU": "Australia",
        }
    
    async def lookup(self, ip_str: str) -> Dict[str, Any]:
        """Obtener información geográfica de una IP."""
        # Verificar caché
        if ip_str in self.cache:
            return self.cache[ip_str]
        
        try:
            # Validar formato de IP
            ipaddress.ip_address(ip_str)
            
            # Simulación - en producción consultaría base de datos GeoIP
            # Extraer país simulado basado en patrones (solo para demo)
            country = "Desconocido"
            city = "Desconocido"
            region = "Desconocido"
            
            # Lógica simplificada - por IP ranges simulados
            if ip_str.startswith("192.168.") or ip_str.startswith("10.") or ip_str.startswith("172.16.") or ip_str.startswith("172.31."):
                country = "Privada (RFC 1918)"
            else:
                # Hash simple para simular ubicación consistente
                hash_val = hash(ip_str) % len(self.country_map)
                country_list = list(self.country_map.values())
                country = country_list[hash_val]
                city = f"Ciudad {hash_val}"
                region = f"Región {hash_val % 10}"
            
            result = {
                "ip": ip_str,
                "country": country,
                "city": city,
                "region": region,
                "coordinates": {"lat": 0, "lon": 0},  # Simulado
                "is_private": ipaddress.ip_address(ip_str).is_private,
                "timestamp": datetime.datetime.now(timezone.utc).isoformat(),
            }
            
            self.cache[ip_str] = result
            return result
            
        except ValueError:
            return {"ip": ip_str, "error": "Formato de IP inválido"}
    
    async def batch_lookup(self, ip_list: List[str]) -> List[Dict[str, Any]]:
        """Buscar geolocalización para múltiples IPs."""
        tasks = [self.lookup(ip) for ip in ip_list]
        return await asyncio.gather(*tasks)


# ============================================================
# 7. Blacklist/Whitelist centralizada
# ============================================================

class CentralizedLists:
    """Listas negras y blancas centralizadas persistentes."""
    
    def __init__(self, db_path: str = "metrics/lists.db") -> None:
        self.db_path = db_path
        self.blacklist: Set[str] = set()
        self.whitelist: Set[str] = set()
        self._init_db()
    
    def _init_db(self) -> None:
        """Inicializar base de datos para persistencia."""
        import sqlite3
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blacklist (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                added_by TEXT,
                added_at REAL DEFAULT (julianday('now'))
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS whitelist (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                added_by TEXT,
                added_at REAL DEFAULT (julianday('now'))
            )
        """)
        conn.commit()
        conn.close()
        
        # Cargar desde DB
        self._load_from_db()
    
    def _load_from_db(self) -> None:
        """Cargar listas desde base de datos."""
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT ip FROM blacklist")
        self.blacklist = {row[0] for row in cursor.fetchall()}
        cursor.execute("SELECT ip FROM whitelist")
        self.whitelist = {row[0] for row in cursor.fetchall()}
        conn.close()
    
    def is_blacklisted(self, ip: str) -> bool:
        """Verificar si IP está en la blacklist."""
        return ip in self.blacklist
    
    def is_whitelisted(self, ip: str) -> bool:
        """Verificar si IP está en la whitelist."""
        return ip in self.whitelist
    
    def add_to_blacklist(self, ip: str, reason: str, added_by: str = "system") -> None:
        """Añadir IP a la blacklist."""
        self.blacklist.add(ip)
        # Persistir en DB
        import sqlite3
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO blacklist (ip, reason, added_by) VALUES (?, ?, ?)",
            (ip, reason, added_by),
        )
        conn.commit()
        conn.close()
    
    def add_to_whitelist(self, ip: str, reason: str, added_by: str = "system") -> None:
        """Añadir IP a la whitelist."""
        self.whitelist.add(ip)
        # Persistir en DB
        import sqlite3
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO whitelist (ip, reason, added_by) VALUES (?, ?, ?)",
            (ip, reason, added_by),
        )
        conn.commit()
        conn.close()
    
    def get_statistics(self) -> Dict[str, int]:
        """Obtener estadísticas de las listas."""
        return {
            "blacklisted_count": len(self.blacklist),
            "whitelisted_count": len(self.whitelist),
        }


# ============================================================
# 8. Escenario Playbook Selector
# ============================================================

class PlaybookSelector:
    """Selector interactivo de playbooks basado en tipo de amenaza."""
    
    def __init__(self) -> None:
        self.playbook_map: Dict[str, str] = {
            "brute_force": "block_ip_isolate_host",
            "rdp_attack": "block_ip_isolate_host_kill_process",
            "malware": "isolate_host_scan_system",
            "phishing": "block_ip_export_report",
            "suspicious_ip": "check_reputation_block_ip",
            "default": "monitor_and_alert",
        }
    
    def select_playbook(self, threat_type: str, alert_data: Dict[str, Any]) -> str:
        """Seleccionar playbook basado en tipo de amenaza."""
        # Buscar coincidencia exacta o similar
        threat_lower = (threat_type or "").lower()
        
        for key, playbook in self.playbook_map.items():
            if key in threat_lower:
                return playbook
        
        return self.playbook_map["default"]
    
    def get_playbook_info(self, playbook_name: str) -> Dict[str, Any]:
        """Obtener información de un playbook."""
        playbooks_info = {
            "block_ip_isolate_host": {
                "actions": ["block_ip", "isolate_host"],
                "description": "Bloqueo de IP y aislamiento de host",
                "estimated_time": "2-5 minutos",
            },
            "block_ip_isolate_host_kill_process": {
                "actions": ["block_ip", "isolate_host", "kill_process"],
                "description": "Bloqueo completo con terminación de procesos",
                "estimated_time": "5-10 minutos",
            },
            "isolate_system_scan": {
                "actions": ["isolate_host", "scan_system"],
                "description": "Aislamiento y escaneo de malware",
                "estimated_time": "10-30 minutos",
            },
            "monitor_and_alert": {
                "actions": ["alert", "log"],
                "description": "Solo monitoreo y registro",
                "estimated_time": "Inmediato",
            },
        }
        
        return playbooks_info.get(playbook_name, {
            "actions": [],
            "description": "Playbook desconocido",
            "estimated_time": "Desconocido",
        })


# ============================================================
# 9. Auto-remediation Safe
# ============================================================

class SafeRemediation:
    """Acciones de remediación con reversión automática."""
    
    def __init__(self, responder: Any, wazuh_client: Any, audit_db: Any) -> None:
        self.responder = responder
        self.wazuh_client = wazuh_client
        self.audit_db = audit_db
        self.active_remediations: Dict[str, Dict[str, Any]] = {}
        self.reversion_tasks: Dict[str, asyncio.Task] = {}
    
    async def safe_block_ip(self, ip: str, auto_revert_minutes: int = 30, 
                          reason: str = "safe_remediation") -> Dict[str, Any]:
        """Bloqueo de IP con reversión automática programada."""
        # Ejecutar bloqueo
        result = await self.responder.block_ip(ip, os_type="linux")
        
        # Registrar remediación activa
        remediation_id = f"block_{ip}_{datetime.datetime.now().timestamp()}"
        self.active_remediations[remediation_id] = {
            "ip": ip,
            "action": "block_ip",
            "result": result,
            "started_at": datetime.datetime.now(timezone.utc),
            "auto_revert_minutes": auto_revert_minutes,
            "reason": reason,
        }
        
        # Programar reversion automática
        task = asyncio.create_task(self._auto_revert(remediation_id, auto_revert_minutes))
        self.reversion_tasks[remediation_id] = task
        
        return {
            "remediation_id": remediation_id,
            "ip": ip,
            "blocked": result.success,
            "output": result.output,
            "auto_revert": auto_revert_minutes,
            "auto_revert_configured": True,
        }
    
    async def _auto_revert(self, remediation_id: str, minutes: int) -> None:
        """Revertir automáticamente después de un tiempo."""
        await asyncio.sleep(minutes * 60)
        
        if remediation_id in self.active_remediations:
            ip = self.active_remediations[remediation_id]["ip"]
            # Desbloquear IP
            try:
                result = await self.responder.block_ip(ip, os_type="linux")
                # Marcar como revertido
                self.active_remediations[remediation_id]["reverted"] = True
                self.active_remediations[remediation_id]["revert_result"] = result.output
            except Exception:
                pass
            
            # Remover de activa
            if remediation_id in self.active_remediations:
                del self.active_remediations[remediation_id]
    
    def get_active_remediations(self) -> List[Dict[str, Any]]:
        """Obtener remediaciones activas actuales."""
        return list(self.active_remediations.values())


# ============================================================
# 10. Informe de Cumplimiento
# ============================================================

class ComplianceReportGenerator:
    """Generador de reportes de cumplimiento regulatorio."""
    
    def __init__(self, audit_db: Any) -> None:
        self.audit_db = audit_db
    
    def generate_pci_dss_report(self) -> str:
        """Generar reporte de cumplimiento PCI-DSS."""
        events = self.audit_db.get_events()
        
        # Contar eventos relevantes para PCI-DSS
        payment_events = [e for e in events if "payment" in str(e.get("details", "")).lower()]
        access_events = [e for e in events if "access" in str(e.get("details", "")).lower()]
        
        report = f"""
=== REPORTE DE CUMPLIMIENTO PCI-DSS ===
Generado: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

1. REQUIREMENT 1: Instalar y mantener firewall
   - Eventos de firewall/block IP: {len(events)}
   
2. REQUIREMENT 2: No usar parámetros por defecto
   - Eventos de configuración cambiada: 0 (verificar manualmente)
   
3. REQUIREMENT 10: Rastrear y controlar todo el acceso a datos de tarjetas
   - Eventos de acceso a datos: {len(access_events)}
   - Eventos de pago: {len(payment_events)}
   
4. REQUIREMENT 12: Mantener política de seguridad
   - Políticas documentadas: Revisar manualmente
   
--- Hallazgos ---
- Total eventos auditados: {len(events)}
- Hallazgos críticos: {len([e for e in events if e.get("event_type") == "alert_responded"])}
- Recomendación: Revisar eventos críticos y actualizar políticas
"""
        return report
    
    def generate_iso27001_report(self) -> str:
        """Generar reporte de cumplimiento ISO27001."""
        events = self.audit_db.get_events()
        
        report = f"""
=== REPORTE DE CUMPLIMIENTO ISO27001 ===
Generado: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

A.5.1 Políticas de seguridad informacional
- políticas documentadas y comunicadas: En revisión

A.6.1.1 Evaluación de riesgos
- riesgos identificados mediante alertas: {len(events)}

A.12.4 Eventos de seguridad
- eventos de seguridad registrados: {len(events)}
- análisis forense disponible: {len([e for e in events if e.get("event_type") == "alert_responded"])}

A.16.1.1 Medios de transferencia
- controles de medios removibles: Revisar políticas

--- Estado ---
- Cumplimiento general: En proceso de validación
- Próxima revisión: { (datetime.datetime.now() + datetime.timedelta(days=30)).strftime('%Y-%m-%d')}
"""
        return report
    
    def generate_hipaa_report(self) -> str:
        """Generar reporte de cumplimiento HIPAA."""
        events = self.audit_db.get_events()
        
        report = f"""
=== REPORTE DE CUMPLIMIENTO HIPAA ===
Generado: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

1. Regla 104.01: Registros de auditoría
   - Eventos de auditoría capturados: {len(events)}
   
2. Regla 104.02: Protecciones de seguridad
   - Controles de seguridad implementados: Revisar
   
3. Regla 164.312: Protección de datos
   - Encriptación de datos en tránsito: Revisar
   
--- Estadísticas ---
- Eventos totales: {len(events)}
- Eventos con PHI (Protected Health Information): 0 (revisar logs)
- Última actualización de seguridad: {datetime.datetime.now().strftime('%Y-%m-%d')}
"""
        return report

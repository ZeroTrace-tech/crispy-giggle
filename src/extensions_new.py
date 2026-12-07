# Nuevas features para PurpleFlow - las 5 pendientes

import json
import os
import asyncio
import datetime
from datetime import timedelta
from typing import Any, Optional, Dict, List
from fastapi import HTTPException

# ============================================================
# 11. Reportes semanales programados
# ============================================================

class WeeklyReportScheduler:
    """Programador de reportes semanales automáticos."""
    
    def __init__(self, report_generator: Any, smtp_config: Dict[str, Any], 
                 recipient: str, enabled: bool = False) -> None:
        self.report_generator = report_generator
        self.smtp_config = smtp_config
        self.recipient = recipient
        self.enabled = enabled
        self.next_run: Optional[datetime.datetime] = None
    
    def enable(self) -> None:
        """Activar el programador de reportes semanales."""
        self.enabled = True
        # Programar para el próximo lunes a las 9 AM
        today = datetime.datetime.now()
        days_until_monday = (7 - today.weekday()) % 7
        if days_until_monday == 0 and today.hour >= 9:
            days_until_monday = 7  # Próximo lunes
        next_monday = today + datetime.timedelta(days=days_until_monday)
        self.next_run = datetime.datetime(next_monday.year, next_monday.month, next_monday.day, 9, 0, 0)
        logger.info("weekly_scheduler_enabled next_run=%s", self.next_run)
    
    def disable(self) -> None:
        """Desactivar el programador."""
        self.enabled = False
        logger.info("weekly_scheduler_disabled")
    
    async def generate_weekly_report(self) -> str:
        """Generar reporte semanal."""
        if not self.enabled:
            return "Scheduler desactivado"
        return await self.report_generator.generate_daily_report()
    
    async def send_weekly_email(self) -> bool:
        """Enviar reporte semanal por correo."""
        if not self.enabled:
            return False
        report = await self.generate_weekly_report()
        if report == "Scheduler desactivado":
            return False
        success = await send_email_notification(
            subject=f"Reporte Semanal PurpleFlow - Semana de {datetime.date.today().strftime('%Y-%m-%d')}",
            body=report,
            recipient=self.recipient,
            smtp_host=self.smtp_config.get("smtp_host", ""),
            smtp_port=self.smtp_config.get("smtp_port", 587),
            smtp_user=self.smtp_config.get("smtp_user", ""),
            smtp_password=self.smtp_config.get("smtp_password", ""),
        )
        return success


# ============================================================
# 12. Panel de control HTML simple
# ============================================================

class SimpleDashboard:
    """Panel de control HTML básico sin dependencias frontend."""
    
    def __init__(self, total_alerts: int = 0, critical_alerts: int = 0, 
                 uptime_hours: float = 0.0) -> None:
        self.total_alerts = total_alerts
        self.critical_alerts = critical_alerts
        self.uptime_hours = uptime_hours
        self.last_update = datetime.datetime.now(timezone.utc)
    
    def generate_html(self) -> str:
        """Generar HTML del panel de control."""
        # Determinar clases CSS basado en la severidad
        critical_class = "critical" if self.critical_alerts > 0 else "normal"
        alerts_class = "critical" if self.critical_alerts > self.total_alerts * 0.3 else "normal"
        
        uptime_days = int(self.uptime_hours // 24)
        uptime_hours_remainder = self.uptime_hours % 24
        uptime_minutes = round((uptime_hours_remainder * 60) % 60)
        
        html = f"""
        <!DOCTYPE html>
        <html lang="es">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>PurpleFlow - Panel Simple</title>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Arial, sans-serif; margin: 0; padding: 20px; background: #f4f6f8; color: #333; }}
                .container {{ max-width: 800px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); }}
                h1 {{ color: #666; border-bottom: 2px solid #e0e0e0; padding-bottom: 10px; }}
                .metric {{ margin: 15px 0; padding: 12px; background: #f8f9fa; border-radius: 6px; border-left: 4px solid #6c757d; }}
                .metric.critical {{ border-left-color: #dc3545; background: #fdf2f2; color: #dc3545; }}
                .metric.normal {{ border-left-color: #28a745; background: #d1e7dd; color: #155724; }}
                .metric h3 {{ margin: 0 0 8px 0; font-size: 1.1em; }}
                .metric p {{ margin: 0; font-size: 1.4em; font-weight: bold; }}
                .uptime {{ margin-top: 20px; padding-top: 20px; border-top: 1px solid #e0e0e0; font-size: 0.9em; color: #666; }}
                .status-ok {{ color: #28a745; }}
                .status-alert {{ color: #dc3545; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>🟣 PurpleFlow - Panel Simple</h1>
                
                <div class="metric {{ alerts_class }}">
                    <h3>Alertas Totales</h3>
                    <p>{{total_alerts}}</p>
                </div>
                
                <div class="metric {{ critical_class }}">
                    <h3>Alertas Críticas</h3>
                    <p>{{critical_alerts}}</p>
                </div>
                
                <div class="metric">
                    <h3>Disponibilidad</h3>
                    <p>{{uptime}}</p>
                </div>
                
                <div class="uptime">
                    <p>Última actualización: {{last_update}}</p>
                    <p>Funcionando desde hace {{uptime_hours}} horas</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        # Reemplazar placeholders
        html = html.replace("{{total_alerts}}", str(self.total_alerts))
        html = html.replace("{{critical_alerts}}", str(self.critical_alerts))
        
        # Formatear uptime
        days = int(self.uptime_hours // 24)
        hours_rem = self.uptime_hours % 24
        minutes = round((uptime_days * 24 + hours_rem) * 60) if days == 0 else round(self.uptime_hours * 60)
        if days > 0:
            html = html.replace("{{uptime}}", f"{days} día{'s' if days > 1 else ''} y {minutes} minutos")
        else:
            html = html.replace("{{uptime}}", f"{round(self.uptime_hours)} horas")
        html = html.replace("{{last_update}}", self.last_update.strftime('%Y-%m-%d %H:%M:%S'))
        
        return html


# ============================================================
# 13. Modo mantenimiento
# ============================================================

class MaintenanceMode:
    """Modo mantenimiento que desactiva alertas y notificaciones."""
    
    def __init__(self) -> None:
        self.active = False
        self.activation_time: Optional[datetime.datetime] = None
        self.reason: str = ""
        self.duration_hours: int = 24
        self.auto_deactivate = True
    
    def activate(self, reason: str = "mantenimiento programado", 
                 duration_hours: int = 24, auto_deactivate: bool = True) -> Dict[str, Any]:
        """Activar modo mantenimiento."""
        self.active = True
        self.activation_time = datetime.datetime.now(timezone.utc)
        self.reason = reason
        self.duration_hours = duration_hours
        self.auto_deactivate = auto_deactivate
        logger.warning("Modo mantenimiento activado: reason=%s, duration=%dh", reason, duration_hours)
        return {
            "status": "active",
            "reason": reason,
            "activated_at": self.activation_time.isoformat(),
            "expires_at": (datetime.datetime.now(timezone.utc) + timedelta(hours=duration_hours)).isoformat(),
        }
    
    def deactivate(self) -> Dict[str, Any]:
        """Desactivar modo mantenimiento."""
        self.active = False
        self.activation_time = None
        self.reason = ""
        logger.info("Modo mantenimiento desactivado")
        return {
            "status": "deactivated",
            "deactivated_at": datetime.datetime.now(timezone.utc).isoformat(),
        }
    
    def is_active(self) -> bool:
        return self.active
    
    def should_auto_deactivate(self) -> bool:
        if self.auto_deactivate and self.activation_time:
            elapsed = datetime.datetime.now(timezone.utc) - self.activation_time
            return elapsed.total_seconds() >= (self.duration_hours * 3600)
        return False


# ============================================================
# 14. Exportador de logs en JSON
# ============================================================

class JSONLogsExporter:
    """Exportador de historial de auditoría en formato JSON."""
    
    def __init__(self, audit_db: Any) -> None:
        self.audit_db = audit_db
    
    def export_recent_logs(self, hours: int = 24, event_type: Optional[str] = None) -> str:
        """Exportar logs recientes en formato JSON."""
        events = self.audit_db.get_events(event_type=event_type)
        # Filtrar por horas (simplificado)
        cutoff = datetime.datetime.now(timezone.utc) - datetime.timedelta(hours=hours)
        from datetime import timezone as tz
        recent = []
        for e in events:
            ts = e.get("timestamp")
            if ts:
                try:
                    event_time = datetime.datetime.fromtimestamp(ts, tz=tz.utc)
                    if event_time > cutoff:
                        recent.append(e)
                except (ValueError, TypeError):
                    recent.append(e)  # Incluir si hay error en el timestamp
            else:
                recent.append(e)
        return json.dumps(recent, indent=2, default=str)
    
    def export_all_logs(self) -> str:
        """Exportar todos los logs."""
        events = self.audit_db.get_events()
        return json.dumps(events, indent=2, default=str)
    
    def export_filtered_logs(self, fields: List[str], hours: int = 24) -> str:
        """Exportar logs con campos seleccionados."""
        events = self.export_recent_logs(hours=hours)
        data = json.loads(events)
        if not data:
            return "[]"
        # Seleccionar solo los campos solicitados
        filtered = []
        for item in data:
            filtered_item = {}
            for field in fields:
                if field in item:
                    filtered_item[field] = item[field]
            filtered.append(filtered_item)
        return json.dumps(filtered, indent=2)


# ============================================================
# 15. Validador de formato IP/Hash
# ============================================================

class InputValidator:
    """Validador de entradas para prevenir errores en el pipeline."""
    
    @staticmethod
    def validate_ip(ip_str: str) -> Dict[str, Any]:
        """Validar que una cadena sea una IP válida."""
        try:
            import ipaddress
            ip = ipaddress.ip_address(ip_str)
            return {
                "valid": True,
                "ip_version": ip.version,
                "is_private": ip.is_private,
                "is_loopback": ip.is_loopback,
                "is_globally_routeable": ip.is_global,
                "normalized": str(ip),
            }
        except ValueError as e:
            return {
                "valid": False,
                "error": str(e),
                "input": ip_str,
            }
    
    @staticmethod
    def validate_hash(hash_str: str, hash_type: str = "auto") -> Dict[str, Any]:
        """Validar un hash (MD5, SHA1, SHA256)."""
        import re
        
        hash_patterns = {
            "md5": r"^[a-fA-F0-9]{32}$",
            "sha1": r"^[a-fA-F0-9]{40}$", 
            "sha256": r"^[a-fA-F0-9]{64}$",
        }
        
        if hash_type == "auto":
            # Detectar tipo por longitud
            if len(hash_str) == 32:
                hash_type = "md5"
            elif len(hash_str) == 40:
                hash_type = "sha1"
            elif len(hash_str) == 64:
                hash_type = "sha256"
            else:
                hash_type = "desconocido"
        
        pattern = hash_patterns.get(hash_type, "")
        is_valid = bool(re.match(pattern, hash_str)) if pattern else False
        
        return {
            "valid": is_valid,
            "hash_type": hash_type,
            "hash_length": len(hash_str),
            "input": hash_str,
        }
    
    @staticmethod
    def validate_domain(domain: str) -> Dict[str, Any]:
        """Validar formato de dominio."""
        import re
        pattern = r"^([a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])\.)+[a-zA-Z]{2,}$"
        is_valid = bool(re.match(pattern, domain))
        return {
            "valid": is_valid,
            "input": domain,
        }


# Registrar en módulos importados previously
__all__ = [
    "WeeklyReportScheduler",
    "SimpleDashboard", 
    "MaintenanceMode",
    "JSONLogsExporter",
    "InputValidator",
]

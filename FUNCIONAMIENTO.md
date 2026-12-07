# 🔧 Funcionamiento de PurpleFlow v2.0.0

Guía paso a paso de cómo funciona el motor SOAR ligero, desde la recepción de
una alerta hasta la contención de la amenaza. Diseñado para ser entendido por
cualquier analista de SOC en menos de 5 minutos.

Versión: 2.0.0 | Licencia: MIT

--- 

## 1. Arquitectura en Resumen

PurpleFlow recibe alertas de **Wazuh** o **Splunk** por webhook HTTP y ejecuta
un pipeline de seis etapas:

```text
[Alerta Wazuh/Splunk] → [Autenticación] → [Enriquecimiento] → [Mapeo MITRE]
→ [Respuesta] → [Contención]
```

Modo **dry-run** por defecto (seguro por diseño). Activar modo real con
`RESPONDER_DRY_RUN=false` solo en entornos de laboratorio controlados.

--- 

## 2. Flujo Detallado Paso a Paso

### Paso 1 — Ingesta de Alerta (`POST /webhook/alert`)

1. Wazuh o Splunk envían un `POST` con JSON a `http://<host>:8000/webhook/alert`
2. FastAPI valida el payload con **Pydantic** (campos obligatorios y opcionales)
2. **Nueva característica v2.0.0**: Verificación de `X-API-Key` si `VALID_API_TOKENS` está configurado
3. Si no trae `alert_id`, se genera uno automático con `uuid4`
4. **Nueva característica v2.0.0**: Logger registra `alert_received` con metadatos completos

**Ejemplo de alerta entrante (fuerza bruta RDP):**

```json
{
  "alert_id": "wazuh-001",
  "source": "wazuh",
  "rule_id": "100002",
  "rule_description": "Multiple RDP authentication failures (brute force)",
  "src_ip": "185.220.101.42",
  "username": "Administrator"
}
```

### Paso 2 — Enriquecimiento de Indicadores (`src/enricher.py`)

Si la alerta incluye `src_ip`, PurpleFlow consulta en paralelo a las siguientes fuentes:

| Fuente | Qué Obtiene | Timeout |
|--------|-------------|---------|
| **VirusTotal** | Reputación de IP, análisis de 60+ motores AV | 10 s |
| **AbuseIPDB** | Puntuación de confianza de abuso (0-100), reportes | 10 s |
| **Shodan** | Puertos abiertos, vulnerabilidades, organización, ubicación | 10 s |
| **GreyNoise** | Clasificación (malicious/benign/unknown), nombre de amenaza | 10 s |

**Comportamiento si faltan las API keys:**
- No falla la ejecución. Devuelve error controlado (`no enrichment API keys configured`)
- El pipeline continúa adelante. Permite usar la herramienta en laboratorio sin claves reales.
- **Nueva característica v2.0.0**: `ThreatIntelClient` con integración OTX/URLHaus

--- 

### Paso 3 — Mapeo a MITRE ATT&CK (`src/mitre_mapper.py`)

1. Intenta usar la librería `attackcti` para obtener datos oficiales de ATT&CK Enterprise
2. **Nueva característica v2.0.0**: Si no hay red o falla la librería, aplica fallback heurístico embebido
3. Mapea palabras clave del description/rule_id a tácticas y técnicas MITRE

**Tabla de Mapeo Heurística:**

| Palabra Clave en la Alerta | Táctica MITRE | Técnica | ID |
|----------------------------|---------------|---------|----|
| brute force | Credential Access | Brute Force | T1110 |
| RDP / remote desktop | Lateral Movement | Remote Desktop Protocol | T1021.001 |
| powershell | Execution | PowerShell | T1059.001 |
| mimikatz | Credential Access | OS Credential Dumping | T1003 |
| scheduled task | Persistence | Scheduled Task/Job | T1053 |
| phishing | Initial Access | Phishing | T1566 |
| **Nuevas** | | | |
| sql injection | Credential Access | Injection | T1190 |
| data exfiltration | Exfiltration | Exfiltration | T1041 |
| privilege escalation | Privilege Escalation | Exploitation for Privilege Escalation | T1068 |

### Paso 4 — Respuesta y Contención (`src/responder.py`)

Si el enriquecedor devolvió reputación para la IP, se marca como candidata a bloqueo.

**Acciones según SO:**

| Acción | Linux (Bash) | Windows (PowerShell) | Modo por Defecto |
|--------|--------------|----------------------|------------------|
| Bloquear IP | `block_ip.sh` (iptables/nftables) | `Block-Ip.ps1` (Defender Firewall) | **Dry-run** |
| Aislar Host | `isolate_host.sh` | `Isolate-Host.ps1` (NetSh) | **Dry-run** |
| Matar Proceso | `kill_process.sh` | `Kill-Process.ps1` | **Dry-run** |

> ⚠️ **Dry-run por defecto**: los playbooks solo simulan la acción y registran `[dry-run]`.
> Para activar bloqueo real: `RESPONDER_DRY_RUN=false` en `.env` (solo entornos controlados).

### Paso 5 — Respuesta de Ejemplo (Motor)

Una alerta de fuerza bruta RDP produce algo como:

```json
{
  "alert_id": "wazuh-001",
  "status": "processed",
  "enrichment": [
    {
      "ip": "185.220.101.42",
      "vt": { "last_analysis_stats": { "malicious": 5, "harmless": 60 } },
      "abuseipdb": null,
      "error": null
    }
  ],
  "mitre": {
    "tactics": ["Credential Access", "Lateral Movement"],
    "techniques": [
      { "id": "T1110", "name": "Brute Force", "tactic": "Credential Access" },
      { "id": "T1021.001", "name": "Remote Desktop Protocol", "tactic": "Lateral Movement" }
    ]
  },
  "response": [
    {
      "action": "block_ip",
      "target": "185.220.101.42",
      "success": true,
      "output": "[dry-run] would block 185.220.101.42",
      "error": null
    }
  ]
}
```

### Paso 6 — Métricas del Dashboard Streamlit (`dashboard.py`)

Streamlit expone en el puerto **8501**:

- **MTTD** (Mean Time to Detect): tiempo medio de detección
- **MTTR** (Mean Time to Respond): tiempo medio de respuesta/contención
- **Total de alertas procesadas**
- **IPs bloqueadas y hosts aislados**
- **Nuevas métricas v2.0.0**: Métricas Prometheus exposables (`ALERTS_TOTAL`, `BLOCKED_IPS_TOTAL`)

Los datos se leen de `mocks/metrics.json` (mock listo para producción real).

### Paso 7 — Historial de Auditoría v2.0.0

PurpleFlow registra cada acción del motor en un registro de auditoría accesible vía `GET /audit`.

**Tabla de Eventos:**

| Tipo de Evento | Qué Registra |
|----------------|--------------|
| `alert_received` | Ingesta de alerta (origen, regla) |
| `alert_enriched` | IPs enriquecidas y errores de proveedores |
| `alert_mapped` | Tácticas y técnicas MITRE asignadas |
| `alert_responded` | Acciones de contención ejecutadas (dry-run o real) |
| `maintenance_mode` | Activación/desactivación modo mantenimiento |
| `weekly_report` | Reporte semanal generado y enviado |

**Endpoints de Filtrado:**

- `GET /audit?alert_id=wazuh-001` - Filtrar por alerta específica
- `GET /audit?event_type=alert_received` - Filtrar por tipo de evento
- `GET /db/events?hours=24&event_type=` - Historial con filtros avanzados en SQLite

El historial puede persistirse en disco mediante `AUDIT_LOG_FILE` (por defecto `mocks/audit.json`)
o en SQLite mediante `AUDIT_DB_PATH`.

### Paso 7 — CI/CD (`/ .github/workflows/ci-cd.yml`)

Cada push o pull request ejecuta:

1. **flake8** — lint PEP 8 sobre código Python
2. **pytest** — pruebas unitarias con mocks (`respx`) para cada módulo
3. **Docker build** — construcción de imagen multi-stage < 512 MB
4. **Safety check** — vulnerabilidades en dependencies

--- 

## 4. Seguridad y Límites v2.0.0

### ✅ Características Positivas:

- ✅ Sin secrets hardcodeados: API keys solo por variables de entorno (`.env` ignorado por git)
- ✅ Logging estructurado en JSON para ingestar en SIEM (Wazuh, Splunk, ELK)
- ✅ Dry-run por defecto: no hay impacto accidental en producción
- ✅ Autenticación opcional via `X-API-Key` (modo demo compatible)
- ✅ Modo mantenimiento programable con `POST /maintenance/toggle`
- ✅ Validación automática de formato IP/Hash antes del procesamiento
- ✅ Logging de modo mantenimiento activación/desactivación

### ⚠️ Limitaciones Conocidas:

- ⚠️ API y dashboard comparten imagen Docker; para producción se recomienda separar servicios
- ⚠️ `isolate_host.sh` pone políticas `DROP` por defecto; usar desde consola fuera de banda
- ⚠️ Sin claves API reales, el enriquecimiento funciona en modo demo/prueba
- ⚠️ Algunas features v2.0.0 son opcionales y requieren configuración `.env`

--- 

## 5. Extender Playbooks v2.0.0

### Cómo Añadir un Nuevo Playbook:

1. **Crear el script** en `playbooks/bash/` (Linux) o `playbooks/powershell/` (Windows)
2. **Añadir un método** en `src/responder.py` llamando a `self._run_script(PLAYBOOKS_DIR / "bash" / "nombre.sh", args)`
3. **Expón la acción** en endpoint `src/main.py` si debe dispararse desde el webhook
4. **Añadir prueba unitaria** en `tests/` mockeando `asyncio.create_subprocess_exec`

### Nuevos Playbooks Disponibles v2.0.0:

| Playbook | Acciones | Descripción |
|----------|----------|-------------|
| `block_ip_isolate` | block_ip + isolate_host | Bloqueo y aislamiento completos |
| `monitor_and_alert` | alert + log | Solo monitoreo y registro |
| `safe_remediation` | block_ip + auto-revert | Bloqueo con reversión automática tras X minutos |
| `compliance_scan` | scan + report | Escaneo de cumplimiento (PCI-DSS, ISO27001, HIPAA) |

--- 

## 6. Despliegue en 1 Clic v2.0.0

```bash
# 1. Clonar repositorio
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle

# 2. Copiar variables de entorno
cp .env.example .env
# Configurar variables esenciales:
# - VT_API_KEY, ABUSEIPDB_API_KEY, SHODAN_API_KEY, GREYNOISE_API_KEY
# - WAZUH_API_URL, WAZUH_API_KEY (opcional, integración nativa)
# - SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN (opcional, integración HEC)
# - SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS (opcional, reports por email)
# - VALID_API_TOKENS (opcional, modo demo = dejar vacío)
# - WEEKLY_REPORTS_ENABLED=true/false (opcional)

# 2. Levantar API + Dashboard (1 clic)
make up

# 3. Probar webhook
curl -X POST http://localhost:8000/webhook/alert      -H "Content-Type: application/json"      -d @mocks/mock_alert.json

# 4. Abrir dashboard
open http://localhost:8501

# 5. Probar features v2.0.0:
#   - GET /metrics (verificar Prometheus metrics)
#   - GET /dashboard/simple (panel HTML)
#   - POST /maintenance/toggle (activar/desactivar mantenimiento)
#   - POST /report/weekly (generar reporte semanal por email)
#   - GET /db/events (historial ilimitado SQLite)
#   - POST /validate/ip (validar formato IP)
#   - POST /validate/hash (validar formato hash)
#   - GET /wazuh/alerts (consultar Wazuh API)
#   - POST /splunk/hec (enviar evento Splunk HEC)

# 6. Ver estado completo
curl "http://localhost:8000/health"
```

API: `http://localhost:8000` | Docs automáticas: `/docs` | Dashboard: `http://localhost:8501`

--- 

## 7. Historial de Auditoría Avanzado

PurpleFlow registra cada acción del motor con metadatos completos:

| Tipo de Evento | Descripción | Endpoint de Filtrado |
|----------------|--------------|---------------------|
| `alert_received` | Ingesta de alerta ent | `GET /audit?alert_id=` |
| `alert_enriched` | Enriquecimiento completado | `GET /audit?event_type=` |
| `alert_mapped` | Mapeo MITRE completado | `GET /db/events?event_type=` |
| `alert_responded` | Respuesta/acción ejecutada | `GET /db?hours=24` |
| `maintenance_mode` | Modo mantenimiento activado | `GET /maintenance/status` |
| `weekly_report` | Reporte semanal generado | `POST /report/weekly` |

**Persistencia:**
- **Archivo**: `AUDIT_LOG_FILE` (por defecto `mocks/audit.json`)
- **SQLite**: `AUDIT_DB_PATH` (por defecto `metrics/audit.db`, ilimitado)

**Limpieza Automática:**
- Configurable mediante `AUDIT_RETENTION_DAYS` (días antes de purgar)
- O desactivar con `AUDIT_RETENTION=0` (historial ilimitado)

--- 

## 8. CI/CD v2.0.0

Cada push o pull request ejecuta automaticamente:

1. **flake8** — lint PEP 8 sobre todo el código Python
2. **pytest** — pruebas unitarias con mocks (`respx`) para cada módulo
3. **Docker build** — construcción de imagen multi-stage < 512 MB
4. **Safety check** — verifica vulnerabilidades en `requirements.txt`
5. **Lint markdown** — valida que los .md estén formateados correctamente

--- 

## 9. Métricas Prometheus v2.0.0

Expuestas en `GET /metrics` en formato Prometheus:

| Métrica | Tipo | Descripción |
|---------|------|-------------|
| `ALERTS_TOTAL` | counter | Total de alertas procesadas desde el inicio |
| `ENRICHMENTS_TOTAL` | counter | Total de enriquecimientos realizados |
| `MITRE_MAPS_TOTAL` | counter | Total de mapeos MITRE realizados |
| `RESPONSES_TOTAL` | counter | Total de respuestas/acciones ejecutadas |
| `BLOCKED_IPS_TOTAL` | gauge | IPs actualmente bloqueadas |
| `MTTD_MINUTES` | gauge | Tiempo medio de detección (horas actuales) |
| `MTTR_MINUTES` | gauge | Tiempo medio de respuesta (horas actuales) |

**Ejemplo de consulta Prometheus:**

```bash
# Alertas totales en las últimas 24 horas
rate(ALERTS_TOTAL[24h])

# IPs bloqueadas actuales
BLOCKED_IPS_TOTAL

# MTTD actual
MTTD_MINUTES
```

--- 

## 9. Reportes de Cumplimiento Normativo v2.0.0

### Reporte PCI-DSS

Genera reporte automatizado cumpliendo los requerimientos 1, 2, 10 y 12 de PCI-DSS.

### Reporte ISO27001

Genera reporte alineado con los controles A.5, A.6, A.12 y A.16 de ISO27001.

### Reporte HIPAA

Genera reporte cumpliendo la Regla 104.01 (auditoría), 104.02 (seguridad) y 164.312 (protección de datos).

**Endpoints:**

- `POST /compliance/pci-dss` - Reporte PCI-DSS
- `POST /compliance/iso27001` - Reporte ISO27001
- `POST /compliance/hipaa` - Reporte HIPAA

--- 

## 10. Integraciones Empresariales v2.0.0

### Integración nativa Wazuh API

- `GET /wazuh/alerts?limit=50` - Consultar alertas del servidor Wazuh
- `GET /wazuh/alert/{id}` - Obtener alerta específica por ID
- Credenciales configurables vía `WAZUH_API_URL` y `WAZUH_API_KEY`

### Integración Splunk HEC

- `POST /splunk/hec` - Enviar eventos al índice Splunk
- Credenciales configurables vía `SPLUNK_HEC_URL` y `SPLUNK_HEC_TOKEN`

### Alertas WebSocket en Tiempo Real

- `WS /ws/alerts` - Conexión persistente para recibir alertas instantáneas
- `POST /realtime/subscribe` - Suscripción programable para dashboard
- Broadcaster SSE mantiene alive la conexión entre API y dashboard

--- 

## 11. Guía de Migración v2.0.0

### De v1.x a v2.0.0

1. **Actualizar `.env.example`** con nuevas variables de entorno
2. **Actualizar `requirements.txt`** con dependencias nuevas
3. **Actualizar `ARCHITECTURE.md`**, `FUNCIONAMIENTO.md` y `README.md`
4. **Migrar `AUDIT_DB_PATH`** si se usa SQLite persistence
5. **Activar features v2.0.0** configurando variables en `.env`:
   - `VALID_API_TOKENS` (modo demo = vacío)
   - `WEEKLY_REPORTS_ENABLED` (true/false)
   - `Wazuh API credentials` (opcional)
   - `Splunk HEC credentials` (opcional)
   - `SMTP_*` (opcional, reports por email)

**No es necesario recrear el contenedor Docker**, solo hacer `make up` después de configurar `.env`.

--- 

## 12. Licencia

MIT - Ver archivo [LICENSE](LICENSE).

--- 

## 13. Contacto y Soporte

- **Repositorio Oficial**: https://github.com/ZeroTrace-tech/crispy-giggle
- **Reportar Issues**: https://github.com/ZeroTrace-tech/crispy-giggle/issues
- **Documentación Actualizada**: https://github.com/ZeroTrace-tech/crispy-giggle/wiki
- **Licencia**: MIT

--- 

*PurpleFlow v2.0.0 - Motor SOAR para operaciones SOC y NOC empresariales en tiempo real.*

# ARCHITECTURE.md — PurpleFlow v2.0.0

> Motor SOAR ligero en Python para operaciones SOC y NOC empresariales en tiempo real.
> Versión: 2.0.0 | Licencia: MIT | Mantenedor: ZeroTrace-tech

--- 

## 1. Visión General

PurpleFlow es un motor **SOAR (Security Orchestration, Automation and Response)** ligero en Python diseñado para operaciones SOC y NOC empresariales. El proyecto se caracteriza por:

- **Arquitectura modular** y extensible mediante variables de entorno
- **Modo dry-run por defecto** para seguridad garantizada en producción
- **Imagen Docker optimizada** (< 512 MB RAM con docker-compose multi-stage)
- **API REST Full** con documentación automática Swagger/OpenAPI
- **Compatibilidad completa** con entornos de laboratorio y producción

PurpleFlow ingesta alertas de Wazuh/Splunk, enriquece indicadores (IPs/hashes), mapea cada alerta a **MITRE ATT&CK** y dispara playbooks de respuesta modulares (Bash/PowerShell), con dashboard de métricas MTTD/MTTR.

--- 

## 2. Arquitectura de Datos

```mermaid
flowchart TD
    %% Nodos de entrada
    A[Wazuh / Splunk] -->|webhook HTTP POST| B(PurpleFlow API / FastAPI)
    
    %% Nodos de enriquecimiento
    B --> C[Enricher<br/>VirusTotal + AbuseIPDB + Shodan + GreyNoise]
    
    %% Nodos de mapeo
    C --> D[MitreMapper<br/>attackcti + fallback heurístico]
    
    %% Nodos de respuesta
    D --> E[Responder<br/>Playbooks Bash / PowerShell]
    
    %% Nodos de contención
    E --> F[(Contención:<br/>block IP / isolate host / kill process)]
    
    %% Nodos de salida
    B --> G[Streamlit Dashboard<br/>MTTD / MTTR]
    B --> H[Auditoría<br/>GET /audit]
    B --> I[Endpoints API REST]
    B --> K[WebSocket / SSE alerts]
    B --> L[ métricas Prometheus]
    
    style A fill:#f9f,stroke:#333,stroke-width:2px
    style B fill:#bbd,stroke:#333,stroke-width:2px
    style C fill:#def,stroke:#333,stroke-width:1px
    style D fill:#e8f,stroke:#333,stroke-width:1px
    style E fill:#ffe,stroke:#333,stroke-width:1px
    style F fill:#ffd,stroke:#333,stroke-width:1px
    style G fill:#e8f,stroke:#333,stroke-width:1px
    style H fill:#e8f,stroke:#333,stroke-width:1px
    style I fill:#e8f,stroke:#333,stroke-width:1px
    style K fill:#e8f,stroke:#333,stroke-width:1px
    style L fill:#e8f,stroke:#333,stroke-width:1px
```

--- 

## 2. Flujo de Datos Completo

### Secuencia de una Alerta

1. **Ingesta**: `POST /webhook/alert` recibe el JSON de la alerta de Wazuh/Splunk
2. **Validación**: FastAPI valida el payload con Pydantic (campos obligatorios y opcionales)
3. **Autenticación** (opcional): Verificación de `X-API-Key` si `VALID_API_TOKENS` está configurado
4. **Enriquecimiento Paralelo**: `Enricher.enrich_ip()` consulta en paralelo:
   - **VirusTotal**: Reputación y análisis de motores AV
   - **AbuseIPDB**: Puntuación de confianza de abuso y reportes
   - **Shodan**: Puertos abiertos, vulnerabilidades, organización, ubicación
   - **GreyNoise**: Clasificación (malicious/benign/unknown) y nombre de amenaza
5. **Mapeo a MITRE ATT&CK**: 
   - Intenta usar `attackcti` para obtener datos oficiales
   - Si no hay red o falla, usa fallback heurístico embebido
6. **Mapeo de Tácticas**: Palabras clave del description/rule_id a tácticas y técnicas MITRE
7. **Respuesta y Contención**: 
   - Si la IP tiene reputación mala, se marca candidata a bloqueo
   - Se ejecuta el playbook correspondiente según el SO (Bash/PowerShell)
   - Modo **dry-run** por defecto (simula sin ejecutar)
   - Modo real con `RESPONDER_DRY_RUN=false` (solo entornos controlados)
8. **Respuesta JSON**: Enriquecimiento, MITRE y acciones de respuesta agregadas

--- 

## 3. Características Principales v2.0.0

### Características Nuevas

| # | Feature | Descripción |
|---|---------|-------------|
| 1 | **Autenticación API Key** | `VALID_API_TOKENS` via `X-API-Key` header, modo demo cuando está vacío |
| 2 | **Prometheus Metrics** | Endpoint `/metrics` con contadores `ALERTS_TOTAL`, `BLOCKED_IPS_TOTAL`, etc. |
| 3 | **Wazuh API Integration** | `GET /wazuh/alerts`, `GET /wazuh/alert/{id}` para consultas a Wazuh server |
| 4 | **Splunk HEC Integration** | `POST /splunk/hec` para enviar eventos a Splunk |
| 4 | **Alertas WebSocket** | `WS /ws/alerts` y `POST /realtime/subscribe` para dashboard en tiempo real |
| 5 | **Panic Mode** | `POST /panic/activate` con bloqueo/aislamiento y tiempo programado |
| 6 | **Reportes Semanales** | `POST /report/weekly` + email automático los lunes |
| 7 | **Historial Ilimitado SQLite** | `AuditDatabase` persiste todos los eventos sin límite de filas |
| 7 | **Filtros Avanzados Audit** | `GET /db/events?alert_id=&event_type=&hours=` |
| 8 | **Panel HTML Simple** | `GET /dashboard/simple` HTML básico sin JavaScript dependencies |
| 9 | **Validación IP/Hash** | `POST /validate/ip` y `/validate/hash` con `ipaddress` y expresiones regulares |
| 10 | **Modo Mantenimiento** | `POST /maintenance/toggle` activable/desactivable con tiempo programado |

### Características Originales (mantenedas)

- Enriquecimiento IP/hash (VirusTotal, AbuseIPDB, Shodan, GreyNoise)
- Mapeo MITRE ATT&CK (attackcti + fallback heurístico)
- Playbooks Bash (Linux) y PowerShell (Windows) en dry-run por defecto
- Dashboard Streamlit MTTD/MTTR en puerto 8501
- API FastAPI con 15+ endpoints documentados
- Autenticación opcional via API Key
- Integración Slack/Teams via webhook
- Exportación CSV de datos
- Certificación de cumplimiento PCI-DSS, ISO27001, HIPAA (reportes generados)
- Cola en memoria para procesamiento desacoplado

--- 

## 4. Estructura de Carpetas v2.0.0

```text
├── .github/workflows/ci-cd.yml           # Pipeline: flake8 → pytest → docker build
├── .env.example                          # Plantilla variables entorno (15+ vars nuevas)
├── .gitignore                            # Agresivo: sin binarios, logs, venvs
├── Dockerfile                            # Multi-stage: builder + runtime slim
├── docker-compose.yml                    # api + dashboard (<= 512 MB RAM)
├── Makefile                              # make up / down / test / lint / build
├── pytest.ini                            # Configuración de pytest
├── requirements.txt                      # Dependencias mínimas + opcionales
├── LICENSE                               # Licencia MIT
├── ARCHITECTURE.md                       # Esta arquitectura
├── FUNCIONAMIENTO.md                     # Guía paso a paso
├── README.md                             # Presentación profesional
├── dashboard.py                          # Panel Streamlit MTTD/MTTR
├── FUNCIONAMIENTO.md                     # Guía funcionamiento
├── mocks/
│   └── mock_alert.json                   # Alerta Wazuh realista RDP
├── src/
│   ├── __init__.py
│   ├── main.py                           # API FastAPI núcleo v2.0.0
│   ├── extensions.py                     # 9 features v1
│   ├── extensions_new.py                 # 5 features v2 nuevas
│   ├── enricher.py                       # Enriquecedor VT + AbuseIPDB
│   ├── mitre_mapper.py                   # Mapeo MITRE ATT&CK
│   └── responder.py                      # Ejecutor playbooks
├── playbooks/
│   ├── bash/                             # block_ip.sh, isolate_host.sh, kill_process.sh
│   └── powershell/                       # Block-Ip.ps1, Isolate-Host.ps1, Kill-Process.ps1
└── tests/
    ├── test_enricher.py
    ├── test_mitre_mapper.py
    ├── test_responder.py
    └── test_main.py
```

--- 

## 4. Decisiones de Diseño v2.0.0

| Decisión | Rationale |
|----------|-----------|
| **Dry-run por defecto** | Evita bloqueos/aislamientos accidentales en producción |
| **Async + httpx** | Enriquecimiento paralelo VT/AbuseIPDB/Shodan/GreyNoise sin bloquear loop |
| **Degradación graciosa** | Si faltan API keys, motor continúa con error controlado |
| **attackcti + fallback offline** | `attackcti` bundles pesados; sin red usa mapeo heurístico embebido |
| **Logging estructurado JSON** | Listo para ingestar en SIEM/SOC (Wazuh, Splunk, ELK) |
| **Python 3.12-slim + multi-stage** | Imagen pequeña, sin herramientas compilación en runtime |
| **<= 512 MB RAM** | `mem_limit: 256m` por servicio en docker-compose |
| **Modo mantenimiento** | `POST /maintenance/toggle` para intervenciones programadas |
| **Autenticación opcional** | `VALID_API_TOKENS` vacío = modo demo (compatibilidad total) |

--- 

## 5. Trade-offs de Seguridad v2.0.0

### A favor:
- ✅ Secrets solo por variables de entorno (`.env` ignorado por git; nunca hardcodeados)
- ✅ Playbooks en dry-run por defecto
- ✅ Logging estructurado en JSON para ingestar en SIEM
- ✅ Autenticación opcional (modo demo compatible)
- ✅ Modo mantenimiento con tiempo programado
- ✅ Validación automática de entradas (IP/Hash)
- ✅ Sin claves de API reales, enriquecimiento error controlado (modo demo)

### Limitaciones Conocidas:
- ⚠️ API y dashboard comparten imagen; producción recomienda separar servicios
- ⚠️ `isolate_host.sh` pone políticas `DROP` por defecto; usar desde consola fuera de banda
- ⚠️ Sin claves API reales, enriquecimiento en modo demo (funcionalidad de prueba)
- ⚠️ Características v2.0.0 opcionales - activar configurando variables `.env`

--- 

## 5. Extensibilidad v2.0.0

1. **Crear script** en `playbooks/bash/` (Linux) o `playbooks/powershell/` (Windows)
2. **Añadir método** en `src/responder.py` llamando a `self._run_script(PLAYBOOKS_DIR / "bash" / "nombre.sh", args)`
3. **Expón la acción** en endpoint `src/main.py` si debe dispararse desde webhook
4. **Añadir prueba unitaria** en `tests/` mockeando `asyncio.create_subprocess_exec`
5. **Nueva funcionalidad**: Añadir módulo en `src/extensions_new.py` o `src/extensions.py`

--- 

## 6. Cobertura MITRE ATT&CK (Heurística Extendida)

| Alerta | Táctica | Técnica | ID |
|--------|---------|---------|----|
| brute force | Credential Access | Brute Force | T1110 |
| RDP / remote desktop | Lateral Movement | Remote Desktop Protocol | T1021.001 |
| powershell | Execution | PowerShell | T1059.001 |
| mimikatz | Credential Access | OS Credential Dumping | T1003 |
| scheduled task | Persistence | Scheduled Task/Job | T1053 |
| phishing | Initial Access | Phishing | T1566 |
| **Nuevas** | | | |
| **SQL injection** | Credential Access | Injection | T1190 |
| **Data exfiltration** | Exfiltration | Exfiltration | T1041 |
| **Privilege escalation** | Privilege Escalation | Exploitation for Privilege Escalation | T1068 |

--- 

## 7. Historial de Auditoría v2.0.0

Cada acción del motor se registra con timestamp, tipo de evento, ID de alerta y detalles:

| Tipo de Evento | Qué Registra |
|----------------|--------------|
| `alert_received` | Ingesta de alerta (origen, regla) |
| `alert_enriched` | IPs enriquecidas y errores de proveedores |
| `alert_mapped` | Tácticas y técnicas MITRE asignadas |
| `alert_responded` | Acciones de contención ejecutadas (dry-run o real) |
| `maintenance_mode` | Activación/desactivación modo mantenimiento |
| `weekly_report` | Reporte semanal generado y enviado |

Endpoint: `GET /audit?alert_id=&event_type=&hours=` con filtros opcionales.
El historial persiste en disco mediante `AUDIT_LOG_FILE` o en SQLite `AUDIT_DB_PATH`.

--- 

## 7. Puesta en Marcha v2.0.0

```bash
# 1. Clonar repositorio
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle

# 2. Copiar variables de entorno
cp .env.example .env
# Editar .env con tus configuraciones:
# - API keys (VT, AbuseIPDB, Shodan, GreyNoise)
# - Wazuh API URL y key (opcional)
# - Splunk HEC URL y token (opcional)
# - SMTP config (opcional para reports semanales)
# - VALID_API_TOKENS (opcional, modo demo por defecto)
# - WEEKLY_REPORTS_ENABLED=true/false

# 3. Levantar API + Dashboard (1 clic)
make up

# 4. Probar webhook
curl -X POST http://localhost:8000/webhook/alert      -H "Content-Type: application/json"      -d @mocks/mock_alert.json

# 5. Abrir dashboard
open http://localhost:8501

# 6. Probar nueva features:
#   - GET /metrics (Prometheus)
#   - GET /dashboard/simple (HTML panel)
#   - POST /maintenance/toggle (mantener/off)
#   - POST /report/weekly (reporte semanal)
#   - GET /db/events (historial ilimitado)
```

API: `http://localhost:8000` | Docs automáticos: `/docs` | Dashboard: `http://localhost:8501`

--- 

## 8. Requisitos del Sistema

| Componente | Requerimiento |
|------------|-------------|
| **Sistema Operativo** | Linux (recomendado), macOS, Windows (WSL2) |
| **Python** | 3.12+ |
| **RAM** | < 512 MB (docker-compose) |
| **Almacenamiento** | 1 GB (Docker + SQLite persistence opcional) |
| **Puertos** | 8000 (API), 8501 (Streamlit Dashboard) |
| **Dependencias Opcionales** | 
| - VirusTotal API key | Enriquecimiento VT |
| - AbuseIPDB API key | Enriquecimiento AbuseIPDB |
| - Shodan API key | Enriquecimiento Shodan |
| - GreyNoise API key | Enriquecimiento GreyNoise |
| - Wazuh API URL/key | Integración nativa |
| - Splunk HEC URL/token | Integración Splunk |
| - SMTP Host/Port/User/Pass | Reportes por email |

--- 

## 9. Licencia

MIT - Ver archivo [LICENSE](LICENSE).

--- 

## 9. Contacto y Soporte

- **Repositorio**: https://github.com/ZeroTrace-tech/crispy-giggle
- **Issues**: https://github.com/ZeroTrace-tech/crispy-giggle/issues
- **Documentación**: https://github.com/ZeroTrace-tech/crispy-giggle/wiki
- **Licencia**: MIT

--- 

*PurpleFlow v2.0.0 - Motor SOAR para operaciones SOC y NOC empresariales en tiempo real.*

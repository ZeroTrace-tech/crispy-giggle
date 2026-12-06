# ARCHITECTURE.md — PurpleFlow

Flujo de datos, decisiones de diseño, trade-offs de seguridad y guía de
extensión de playbooks. Pensado para que un técnico de SOC entienda el
valor del proyecto en menos de 2 minutos.

---

## 1. Visión general

PurpleFlow es un motor SOAR ligero en Python que:

1. **Ingiere** alertas de Wazuh/Splunk vía webhook HTTP (`/webhook/alert`).
2. **Enriquece** IPs y hashes con VirusTotal, AbuseIPDB, Shodan y GreyNoise.
3. **Mapea** cada alerta al framework MITRE ATT&CK (`attackcti` + fallback heurístico).
4. **Responde** con playbooks modulares en Bash (Linux) y PowerShell (Windows):
   bloqueo de IP, aislamiento de host y kill de proceso.
5. **Expone** un dashboard Streamlit con métricas MTTD/MTTR.

Todo configurable por variables de entorno, sin secrets hardcodeados y en
modo dry-run por defecto (seguro por diseño).

---

## 2. Flujo de datos

```mermaid
flowchart TD
    A[Wazuh / Splunk] -->|webhook HTTP POST| B(PurpleFlow API / FastAPI)
    B --> C[Enricher<br/>VirusTotal + AbuseIPDB]
    C --> D[MitreMapper<br/>attackcti + fallback]
    D --> E[Responder<br/>Playbooks Bash / PowerShell]
    E --> F[(Contención:<br/>block IP / isolate host / kill process)]
    B --> G[Streamlit Dashboard<br/>MTTD / MTTR]
    B --> H[Auditoría<br/>GET /audit]
    G --> I[(métricas en mocks/metrics.json)]
```

Secuencia de una alerta:

1. `POST /webhook/alert` recibe el JSON de la alerta.
2. Si hay `src_ip`, `Enricher.enrich_ip()` consulta VirusTotal y AbuseIPDB en
   paralelo con `httpx.AsyncClient` y timeouts de 10 s.
3. `MitreMapper.map_alert()` devuelve tácticas y técnicas MITRE (usa
   `attackcti` si hay red, si no, un mapeo heurístico embebido).
4. Si el enriquecedor devolvió reputación para la IP,
   `Responder.block_ip()` ejecuta el playbook correspondiente (dry-run por defecto).
5. La respuesta JSON agrega enriquecimiento, MITRE y acciones de respuesta.

---

## 3. Estructura de carpetas

```
├── .github/workflows/ci-cd.yml   # Pipeline: flake8 -> pytest -> docker build
├── .env.example                  # Plantilla de variables de entorno
├── .gitignore                    # Agresivo: sin binarios, logs, venvs
├── Dockerfile                    # Multi-stage: builder + runtime slim
├── docker-compose.yml            # api + dashboard (<= 512 MB RAM)
├── Makefile                      # make up / down / test / lint / build
├── pytest.ini                    # Configuración de pytest
├── requirements.txt              # Dependencias mínimas
├── dashboard.py                  # Panel Streamlit (MTTD/MTTR)
├── FUNCIONAMIENTO.md             # Guía paso a paso de funcionamiento
├── mocks/
│   └── mock_alert.json           # Alerta Wazuh realista (fuerza bruta RDP)
├── src/
│   ├── __init__.py
│   ├── logger.py                 # Logging estructurado en JSON
│   ├── main.py                   # API FastAPI y orquestación del pipeline
│   ├── enricher.py               # Enriquecedor VT + AbuseIPDB
│   ├── mitre_mapper.py           # Mapeo MITRE ATT&CK
│   └── responder.py              # Ejecutor de playbooks
├── playbooks/
│   ├── bash/                     # block_ip.sh, isolate_host.sh, kill_process.sh
│   └── powershell/               # Block-Ip.ps1, Isolate-Host.ps1, Kill-Process.ps1
└── tests/
    ├── test_enricher.py
    ├── test_mitre_mapper.py
    ├── test_responder.py
    └── test_main.py
```

---

## 4. Decisiones de diseño

| Decisión | Rationale |
|----------|-----------|
| **Dry-run por defecto** | Evita bloqueos/aislamientos accidentales en producción. `RESPONDER_DRY_RUN=false` solo en entornos controlados. |
| **Async + httpx** | Enriquecimiento paralelo de VT y AbuseIPDB con timeouts; no bloquea el loop de FastAPI. |
| **Degradación graciosa** | Si faltan API keys o un proveedor falla, el motor sigue funcionando con error controlado. |
| **attackcti + fallback offline** | `attackcti` puede descargar bundles STIX pesados; sin red se usa un mapeo heurístico embebido (T1110, T1021.001, etc.). |
| **Logging estructurado JSON** | Listo para ingestar en SIEM/SOC (Wazuh, Splunk, ELK). |
| **Python 3.12-slim + multi-stage** | Imagen pequeña, sin herramientas de compilación en runtime. |
| **<= 512 MB RAM** | `mem_limit: 256m` por servicio en docker-compose. |

---

## 5. Trade-offs de seguridad

**A favor:**
- Secrets solo por variables de entorno (`.env` ignorado por git; nunca hardcodeados).
- Playbooks en dry-run por defecto.
- Logging sin secrets; validación de entrada con Pydantic.

**Limitaciones conocidas:**
- API y dashboard comparten imagen; para producción se recomienda separar servicios, añadir autenticación y TLS.
- `isolate_host.sh` pone políticas por defecto en `DROP`, lo que puede cortar sesiones remotas. Ejecutar desde consola fuera de banda.
- Sin claves de API reales, el enriquecimiento devuelve error controlado (modo demostración).

---

## 6. Cómo extender playbooks

1. Crea el script en `playbooks/bash/` (Linux) o `playbooks/powershell/` (Windows).
2. Añade un método en `src/responder.py` (por ejemplo, `quarantine_file`) que llame a `self._run_script(PLAYBOOKS_DIR / "bash" / "nombre.sh", args)`.
3. Expón la nueva acción en el endpoint de `src/main.py` si debe dispararse desde el webhook.
4. Añade una prueba unitaria en `tests/` mockeando `asyncio.create_subprocess_exec`.

---

## 7. Cobertura MITRE ATT&CK (ejemplo heurístico)

| Palabra clave en alerta | Táctica | Técnica | ID |
|-------------------------|---------|---------|----|
| brute force | Credential Access | Brute Force | T1110 |
| RDP / remote desktop | Lateral Movement | Remote Desktop Protocol | T1021.001 |
| powershell | Execution | PowerShell | T1059.001 |
| mimikatz | Credential Access | OS Credential Dumping | T1003 |
| scheduled task | Persistence | Scheduled Task/Job | T1053 |
| phishing | Initial Access | Phishing | T1566 |

## 8. Historial de auditoría

Cada acción del motor se registra con timestamp, tipo de evento, ID de alerta y detalles:

| Tipo de evento | Qué registra |
|----------------|--------------|
| `alert_received` | Ingesta de alerta (origen, regla) |
| `alert_enriched` | IPs enriquecidas y errores de proveedores |
| `alert_mapped` | Tácticas y técnicas MITRE asignadas |
| `alert_responded` | Acciones de contención ejecutadas (dry-run o real) |

Endpoint: `GET /audit` con filtros opcionales `?alert_id=...` y `?event_type=...`.
El historial puede persistirse en disco mediante la variable de entorno
`AUDIT_LOG_FILE` (por defecto `mocks/audit.json`).

---

## 9. Puesta en marcha

---

## 8. Puesta en marcha

```bash
# 1. Copiar variables de entorno
cp .env.example .env   # editar .env con tus API keys (opcional en demo)

# 2. Levantar API + dashboard (1 clic)
make up

# 3. Probar webhook
curl -X POST http://localhost:8000/webhook/alert \
     -H "Content-Type: application/json" \
     -d @mocks/mock_alert.json

# 4. Abrir dashboard
open http://localhost:8501
```

API: `http://localhost:8000` | Docs automáticos: `/docs` | Dashboard: `http://localhost:8501`

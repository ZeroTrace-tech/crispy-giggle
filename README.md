# PurpleFlow v2.0.0

> Motor SOAR ligero en Python para operaciones SOC y NOC empresariales en tiempo real.
> 
> [![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://python.org)
> [![Docker](https://img.shields.io/badge/docker--compose-blue.svg)](https://docker.com)
> [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
> [![SOAR lightweight](https://img.shields.io/badge/SOAR-lightweight-purple.svg)](https://github.com/ZeroTrace-tech/crispy-giggle)
> [![tests: pytest](https://img.shields.io/badge/tests-pytest-red.svg)](https://pytest.org)
> [![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-darkpurple.svg)](https://attack.mitre.org)
> [![CI/CD: GitHub Actions](https://img.shields.io/badge/CI%2CD-GitHub%20Actions-gray.svg)](.github/workflows/ci-cd.yml)
> [![Docker](https://img.shields.io/badge/docker--compose-blue.svg)](https://docker.com)

---

## 📋 Descripción

PurpleFlow es un **motor SOAR (Security Orchestration, Automation and Response)** ligero en Python
diseñado para operaciones **SOC y NOC empresariales** en tiempo real. El proyecto se caracteriza por su
arquitectura modular, facilidad de extensión y enfoque en la seguridad por diseño.

**Versión actual: 2.0.0**

Características principales:
- **Autenticación API Key** opcional con modo demo incluido
- **Enriquecimiento de indicadores** (IPs/hashes) via VirusTotal, AbuseIPDB, Shodan, GreyNoise
- **Mapeo MITRE ATT&CK** (attackcti + fallback heurístico embebido)
- **Playbooks modulares** Bash (Linux) y PowerShell (Windows)
- **Dashboard Streamlit** con métricas MTTD/MTTR
- **Prometheus metrics** exponibles en `/metrics`
- **Wazuh API integration** nativa
- **Splunk HEC integration**
- **Alertas WebSocket** en tiempo real
- **Panel HTML simple** para visualizaciones rápidas
- **Modo mantenimiento** programable
- **Validación automática** de formato IP/Hash
- **Reportes semanales** por email automatizado
- **Historial ilimitado** en SQLite
- **Filtros avanzados** en auditoría
- **Exportación JSON** de logs
- **Modo mantenimiento** programable
- **Reportes de cumplimiento** (PCI-DSS, ISO27001, HIPAA)

--- 

## 🚀 Instalación en 1 Clic

```bash
# 1. Clonar repositorio
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle

# 2. Copiar y configurar variables de entorno
cp .env.example .env
# Editar .env con tus configuraciones (ver .env.example para cada variable)

# 3. Levantar API + Dashboard (1 clic)
make up

# 4. Probar el webhook con la alerta de ejemplo
curl -X POST http://localhost:8000/webhook/alert      -H "Content-Type: application/json"      -d @mocks/mock_alert.json

# 5. Abrir el dashboard
open http://localhost:8501
```

**API principal**: `http://localhost:8000`
**Documentación automática**: `http://localhost:8000/docs`
**Dashboard Streamlit**: `http://localhost:8501`

--- 

## 🛠️ Características v2.0.0

### Características Nuevas (5 features principales)

| # | Feature | Descripción | Endpoint |
|---|---------|-------------|----------|
| 1 | **Reportes Semanales** | Scheduler cron + email automático los lunes | `POST /report/weekly` |
| 2 | **Panel HTML Simple** | Dashboard básico en HTML sin JS dependencies | `GET /dashboard/simple` |
| 3 | **Modo Mantenimiento** | Activar/desactivar con tiempo programado | `POST /maintenance/toggle` |
| 3 | **Exportar Logs JSON** | Historial auditoría en JSON con filtros | `GET /logs/export/json` |
| 5 | **Validación IP/Hash** | Validación automática antes del pipeline | `POST /validate/ip` y `/validate/hash` |

### Características Originales (mantenedas)

- **Autenticación API Key**: `VALID_API_TOKENS` vía `X-API-Key` header, modo demo cuando está vacío
- **Enriquecimiento IP/hash**: VirusTotal, AbuseIPDB, Shodan, GreyNoise (en paralelo con timeouts)
- **Mapeo MITRE ATT&CK**: attackcti + fallback heurístico embebido
- **Playbooks Bash/PowerShell**: Modo dry-run por defecto, `RESPONDER_DRY_RUN=false` para real
- **Dashboard Streamlit**: MTTD/MTTR en puerto 8501
- **API FastAPI**: 15+ endpoints con documentación Swagger automática
- **Integraciones Slack/Teams**: Webhooks configurables en `.env`
- **Exportación CSV**: Datos a formato CSV con selección de campos
- **Historial SQLite**: Ilimitado en `metrics/audit.db`
- **Testing**: `pytest` con `respx` mocks para todos los módulos
- **CI/CD**: GitHub Actions con flake8, pytest, docker build

--- 

## 📦 Estructura del Repositorio

```
├── .github/workflows/ci-cd.yml           # Pipeline CI/CD completo
├── .env.example                          # 25+ variables de configuración
├── .gitignore                            # Agresivo: sin binarios, logs, venvs
├── Dockerfile                            # Multi-stage < 512 MB
├── docker-compose.yml                    # api + dashboard
├── LICENSE                               # Licencia MIT
├── Makefile                              # make up/down/test/lint/build
├── pytest.ini                            # Configuración pytest
├── requirements.txt                      # Dependencias mínimas + opcionales
├── ARCHITECTURE.md                       # Arquitectura técnica v2.0.0
├── FUNCIONAMIENTO.md                     # Guía paso a paso v2.0.0
├── README.md                             # Presentación v2.0.0
├── dashboard.py                          # Panel Streamlit MTTD/MTTR
├── FUNCIONAMIENTO.md                     # Guía funcionamiento v2.0.0
├── mocks/
│   └── mock_alert.json                   # Alerta Wazuh realista RDP
├── src/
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

## 📦 Requisitos del Sistema

| Componente | Requerimiento |
|------------|-------------|
| **Sistema Operativo** | Linux (recomendado), macOS, Windows (WSL2) |
| **Python** | 3.12+ |
| **RAM** | < 512 MB (docker-compose) |
| **Almacenamiento** | 1 GB (Docker + SQLite persistence opcional) |
| **Puertos** | 8000 (API FastAPI), 8501 (Streamlit Dashboard) |
| **API Keys Opcionales** | |
| - VirusTotal | Enriquecimiento VT |
| - AbuseIPDB | Enriquecimiento AbuseIPDB |
| - Shodan | Enriquecimiento Shodan |
| - GreyNoise | Enriquecimiento GreyNoise |
| - Wazuh API | Integración nativa (`WAZUH_API_URL`, `WAZUH_API_KEY`) |
| - Splunk HEC | Integración (`SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`) |
| - SMTP | Reportes por email (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`) |

--- 

## 📦 Variables de Entorno `.env.example`

| Variable | Descripción | Requerido |
|----------|-------------|-----------|
| `VT_API_KEY` | VirusTotal API key | Opcional |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | Opcional |
| `SHODAN_API_KEY` | Shodan API key | Opcional |
| `GREYNOISE_API_KEY` | GreyNoise API key | Opcional |
| `WAZUH_API_URL` | URL del servidor Wazuh | Opcional |
| `WAZUH_API_KEY` | Key del servidor Wazuh | Opcional |
| `SPLUNK_HEC_URL` | URL del HEC de Splunk | Opcional |
| `SPLUNK_HEC_TOKEN` | Token del HEC de Splunk | Opcional |
| `VALID_API_TOKENS` | Tokens API separ por coma | Opcional (modo demo = vacío) |
| `SMTP_HOST` | Servidor SMTP para reports | Opcional |
| `SMTP_PORT` | Puerto SMTP (default: 587) | Opcional |
| `SMTP_USER` | Usuario SMTP | Opcional |
| `SMTP_PASS` | Contraseña SMTP | Opcional |
| `WEEKLY_REPORTS_ENABLED` | Activar reports semanales | Opcional (false) |
| `AUDIT_DB_PATH` | Ruta SQLite historial | Opcional (metrics/audit.db) |
| `AUDIT_RETENTION_DAYS` | Días retención historial | Opcional (30) |
| `THRESHOLD_HALF_LIFE_HOURS` | Half-life para thresholds adaptativos | Opcional (24) |
| `RECIPIENT_EMAIL` | Email para reports semanales | Opcional |

--- 

## 📜 Licencia

MIT - Ver archivo [LICENSE](LICENSE).

--- 

## 🤝 Contacto

- **Repositorio Oficial**: https://github.com/ZeroTrace-tech/crispy-giggle
- **Issues y Soporte**: https://github.com/ZeroTrace-tech/crispy-giggle/issues
- **Documentación Actualizada**: Siempre en el repositorio Wiki
- **Mantenedor**: ZeroTrace-tech

--- 

*PurpleFlow v2.0.0 - Motor SOAR para operaciones SOC y NOC empresariales en tiempo real.*

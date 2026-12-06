# 🟣 PurpleFlow — Automated SOC Enrichment & Response Engine

> Motor SOAR ligero en Python que ingiere alertas de Wazuh/Splunk, enriquece
> indicadores (VirusTotal / AbuseIPDB), mapea cada alerta a **MITRE ATT&CK** y
> dispara playbooks de respuesta modulares (Bash / PowerShell), con dashboard
> de métricas MTTD/MTTR.

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://python.org)
[![Docker](https://img.shields.io/badge/docker--compose-blue.svg)](https://docker.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SOAR lightweight](https://img.shields.io/badge/SOAR-lightweight-purple.svg)](https://github.com/ZeroTrace-tech/crispy-giggle)
[![tests: pytest](https://img.shields.io/badge/tests-pytest-red.svg)](https://pytest.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-darkpurple.svg)](https://attack.mitre.org)
[![CI/CD: GitHub Actions](https://img.shields.io/badge/CI%2CD-GitHub%20Actions-gray.svg)](.github/workflows/ci-cd.yml)

---

## 📖 Descripción

PurpleFlow es un proyecto de portafolio diseñado para demostrar capacidades de
**SOC, SOAR y Purple Team** de forma compacta y lista para producción:

| Componente | Tecnología |
|------------|------------|
| API / ingesta | FastAPI + Pydantic |
| Enriquecimiento | httpx (VirusTotal + AbuseIPDB + Shodan + GreyNoise) |
| Mapeo MITRE | attackcti + fallback heurístico |
| Respuesta | Playbooks Bash (Linux) y PowerShell (Windows) |
| Dashboard | Streamlit (MTTD / MTTR) |
| Pruebas | pytest + respx |
| Contenedor | Docker multi-stage, < 512 MB RAM |
| CI/CD | GitHub Actions (flake8 → pytest → docker build) |

---

## 🏗️ Arquitectura

```mermaid
flowchart TD
    A[Wazuh / Splunk] -->|webhook HTTP| B[PurpleFlow API / FastAPI]
    B --> C[Enricher<br/>VirusTotal + AbuseIPDB + Shodan + GreyNoise]
    C --> D[MitreMapper<br/>attackcti + fallback]
    D --> E[Responder<br/>Playbooks Bash / PowerShell]
    E --> F[(Contención:<br/>block IP / isolate host / kill)]
    B --> G[Streamlit Dashboard<br/>MTTD / MTTR]
```

## 🎬 Demo

![Demo GIF placeholder](docs/assets/demo.gif)

_Nota: `docs/assets/demo.gif` es un marcador de posición. Graba una demostración real
(API + dashboard) y añádela aquí sin superar los 400 MB de repositorio._


---

## 🚀 Instalación en 1 clic

```bash
# 1. Clonar el repositorio
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle

# 2. Copiar variables de entorno (editar .env con tus API keys si las tienes)
cp .env.example .env

# 3. Levantar API + dashboard con Docker Compose
make up

# 4. Probar el webhook con la alerta Wazuh de ejemplo
curl -X POST http://localhost:8000/webhook/alert \
     -H "Content-Type: application/json" \
     -d @mocks/mock_alert.json

# 5. Abrir el dashboard
# http://localhost:8501

# 6. Detener
make down
```

**Endpoints principales:**

| Método | Ruta | Descripción |
|--------|------|-------------|
| `GET` | `/health` | Estado del servicio |
| `POST` | `/webhook/alert` | Ingesta y procesamiento de alerta |
| `GET` | `/audit` | Historial de auditoría de acciones del SOAR |
| `GET` | `/docs` | Documentación automática OpenAPI/Swagger |

---

## 🧪 Ejemplo de uso

**Alerta Wazuh simulada (fuerza bruta RDP):**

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

**Respuesta del motor (dry-run activo):**

```json
{
  "alert_id": "wazuh-001",
  "status": "processed",
  "enrichment": [
    {
      "ip": "185.220.101.42",
      "error": "no enrichment API keys configured"
    }
  ],
  "mitre": {
    "tactics": ["Credential Access", "Lateral Movement"],
    "techniques": [
      {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
      {"id": "T1021.001", "name": "Remote Desktop Protocol", "tactic": "Lateral Movement"}
    ]
  },
  "response": [
    {
      "action": "block_ip",
      "target": "185.220.101.42",
      "success": true,
      "output": "[dry-run] would block 185.220.101.42"
    }
  ]
}
```



## 📜 Historial de auditoría

PurpleFlow registra cada evento del pipeline en un registro de auditoría accesible
vía `GET /audit`. Puedes filtrar por `alert_id` o `event_type`:

| Tipo de evento | Qué registra |
|----------------|--------------|
| `alert_received` | Ingesta de alerta (origen, regla) |
| `alert_enriched` | IPs enriquecidas y errores de proveedores |
| `alert_mapped` | Tácticas y técnicas MITRE asignadas |
| `alert_responded` | Acciones de contención ejecutadas (dry-run o real) |

Ejemplo de consulta:

```bash
curl "http://localhost:8000/audit?alert_id=wazuh-001"
```

El historial puede persistirse en disco configurando la variable de entorno
`AUDIT_LOG_FILE` (por defecto `mocks/audit.json`).

---

## 📋 Stack tecnológico

- **Python 3.12** (slim)
- **FastAPI** — API de ingesta asíncrona
- **httpx** — cliente HTTP con timeouts
- **attackcti** — datos de MITRE ATT&CK Enterprise
- **Streamlit** — dashboard de métricas
- **pytest / respx / flake8** — pruebas y lint
- **Docker** — multi-stage build, `mem_limit: 256m` por servicio

---

## 🎯 Cobertura MITRE ATT&CK (ejemplo heurístico)

| Alerta | Táctica | Técnica |
|--------|---------|---------|
| Fuerza bruta RDP | Credential Access | T1110 Brute Force |
| Acceso RDP | Lateral Movement | T1021.001 RDP |
| Ejecución PowerShell | Execution | T1059.001 |
| Mimikatz | Credential Access | T1003 |
| Tarea programada | Persistence | T1053 |
| Phishing | Initial Access | T1566 |

---

## 🗺️ Roadmap

- [x] Ingesta de alertas vía webhook (Wazuh/Splunk)
- [x] Enriquecimiento IP/hash (VirusTotal, AbuseIPDB)
- [x] Mapeo MITRE ATT&CK (attackcti + fallback)
- [x] Playbooks Bash y PowerShell (block / isolate / kill)
- [x] Dashboard Streamlit con MTTD/MTTR
- [x] CI/CD en GitHub Actions (lint, tests, build Docker)
- [ ] Alertas en tiempo real vía WebSocket al dashboard
- [ ] Integración nativa con Wazuh API y Splunk HEC
- [ ] Métricas persistentes (Prometheus + Grafana)

---

## 🤝 Contribución

1. Crea un *fork* del repositorio.
2. Crea una rama: `git checkout -b feature/nombre`.
3. Realiza tus cambios y añade pruebas unitarias en `tests/`.
4. Ejecuta `make lint` y `make test`.
5. Abre un *Pull Request* describiendo el cambio y su impacto en SOC.

**Guía rápida para añadir un playbook:**
1. Crea el script en `playbooks/bash/` o `playbooks/powershell/`.
2. Añade el método en `src/responder.py` llamando a `_run_script`.
3. Prueba con `pytest` mockeando `asyncio.create_subprocess_exec`.

---

## 📄 Licencia

MIT — ver archivo [LICENSE](LICENSE).

---

## ⚠️ Descargo de responsabilidad

Este proyecto es educativo y de portafolio. Los playbooks de contención pueden
afectar disponibilidad de sistemas reales. **El respondedor funciona en modo
dry-run por defecto.** Úsalo solo en entornos de laboratorio o con cambios
aprobados y controlados.


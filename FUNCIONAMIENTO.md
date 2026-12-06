# 🔧 Funcionamiento de PurpleFlow

Guía paso a paso de cómo funciona el motor SOAR ligero, desde la recepción de
una alerta hasta la contención de la amenaza. Diseñado para ser entendido por
cualquier analista de SOC en menos de 5 minutos.

---

## 1. Arquitectura en resumen

PurpleFlow recibe alertas de **Wazuh** o **Splunk** por webhook HTTP y ejecuta
un pipeline de cuatro etapas:

```
[Alerta Wazuh/Splunk] → [Enriquecimiento] → [Mapeo MITRE ATT&CK] → [Respuesta]
```

---

## 2. Flujo detallado

### Paso 1 — Ingesta de alerta (`/webhook/alert`)

1. Wazuh o Splunk envían un `POST` con JSON a `http://<host>:8000/webhook/alert`.
2. FastAPI valida el payload con **Pydantic** (campos obligatorios y opcionales).
3. Si no trae `alert_id`, se genera uno automático con `uuid4`.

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

---

### Paso 2 — Enriquecimiento de indicadores (`src/enricher.py`)

Si la alerta incluye `src_ip`, PurpleFlow consulta en paralelo:

| Fuente | Qué obtiene | Timeout |
|--------|-------------|---------|
| **VirusTotal** | Reputación de IP, análisis de motores AV | 10 s |
| **AbuseIPDB** | Puntuación de confianza de abuso, reportes | 10 s |
| **Shodan** | Puertos abiertos, vulnerabilidades, organización, ubicación | 10 s |
| **GreyNoise** | Clasificación (malicious/benign/unknown), nombre de amenaza | 10 s |

**Comportamiento si faltan las API keys:**
- No falla. Devuelve un error controlado (`no enrichment API keys configured`)
- El pipeline sigue adelante. Esto permite usar la herramienta en laboratorio sin claves reales.

---

### Paso 3 — Mapeo a MITRE ATT&CK (`src/mitre_mapper.py`)

1. Intenta usar la librería `attackcti` para obtener datos oficiales de ATT&CK Enterprise.
2. Si no hay red o la librería falla, aplica un **fallback heurístico embebido**:

| Palabra clave en la alerta | Táctica MITRE | Técnica | ID |
|----------------------------|---------------|---------|-----|
| brute force | Credential Access | Brute Force | T1110 |
| RDP / remote desktop | Lateral Movement | Remote Desktop Protocol | T1021.001 |
| powershell | Execution | PowerShell | T1059.001 |
| mimikatz | Credential Access | OS Credential Dumping | T1003 |
| scheduled task | Persistence | Scheduled Task/Job | T1053 |
| phishing | Initial Access | Phishing | T1566 |

---

### Paso 4 — Respuesta y contención (`src/responder.py`)

Si el enriquecedor devolvió reputación para la IP, se marca como candidata a bloqueo.
Se ejecuta el playbook correspondiente según el sistema operativo:

| Acción | Linux (Bash) | Windows (PowerShell) | Modo por defecto |
|--------|--------------|----------------------|------------------|
| Bloquear IP | `block_ip.sh` (iptables/nftables) | `Block-Ip.ps1` (Windows Defender Firewall) | **Dry-run** |
| Aislar host | `isolate_host.sh` | `Isolate-Host.ps1` (NetSh) | **Dry-run** |
| Matar proceso | `kill_process.sh` | `Kill-Process.ps1` | **Dry-run** |

> ⚠️ **Dry-run por defecto:** los playbooks solo simulan la acción y registran `[dry-run]`. Para activar el bloqueo real, establecer `RESPONDER_DRY_RUN=false` en `.env` (solo en entornos de laboratorio controlados).

---

## 3. Despliegue en 1 clic

```bash
# 1. Clonar
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle

# 2. Configurar variables de entorno
cp .env.example .env
# Editar .env con tus claves de VirusTotal y AbuseIPDB (opcional)

# 3. Levantar API + Dashboard
make up

# 4. Probar con la alerta de ejemplo
curl -X POST http://localhost:8000/webhook/alert \
     -H "Content-Type: application/json" \
     -d @mocks/mock_alert.json

# 5. Ver dashboard
open http://localhost:8501
```

---

## 4. Respuesta de ejemplo (motor)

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

---

## 5. Métricas del dashboard (`dashboard.py`)

Streamlit expone en el puerto **8501**:

- **MTTD** (Mean Time to Detect): tiempo medio de detección.
- **MTTR** (Mean Time to Respond): tiempo medio de respuesta/contención.
- Total de alertas procesadas.
- IPs bloqueadas y hosts aislados.

Los datos se leen de `mocks/metrics.json` (mock listo para producción real).

---


## 6. Historial de auditoría

PurpleFlow registra cada acción del motor en un registro de auditoría accesible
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

## 6. CI/CD (`/ .github/workflows/ci-cd.yml`)

Cada push o pull request ejecuta:

1. **flake8** — lint PEP 8.
2. **pytest** — pruebas unitarias con mocks (`respx`) para cada módulo.
3. **Docker build** — construcción de imagen multi-stage.

---

## 7. Seguridad y límites

- ✅ Sin secrets hardcodeados: API keys solo por variables de entorno (`.env` ignorado por git).
- ✅ Logging estructurado en JSON para ingestar en SIEM.
- ✅ Dry-run por defecto: no hay impacto accidental en producción.
- ⚠️ `isolate_host.sh` pone reglas `DROP` por defecto; usar desde consola fuera de banda.
- ⚠️ Sin claves de API reales, el enriquecimiento devuelve error controlado (modo demostración).

---

## 8. Extender playbooks

1. Crear el script en `playbooks/bash/` o `playbooks/powershell/`.
2. Añadir el método en `src/responder.py` llamando a `_run_script()`.
3. Exponer la acción en `src/main.py` si debe dispararse desde el webhook.
4. Añadir prueba unitaria en `tests/` mockeando `asyncio.create_subprocess_exec`.
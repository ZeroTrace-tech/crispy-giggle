# PurpleFlow v2.0.0 Configuration

## Environment Variables

| Variable | Descripción | Requerido |
|----------|-------------|----------|
| `VT_API_KEY` | VirusTotal API key | Opcional |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | Opcional |
| `SHODAN_API_KEY` | Shodan API key | Opcional |
| `GREYNOISE_API_KEY` | GreyNoise API key | Opcional |
| `WAZUH_API_URL` | URL del servidor Wazuh | Opcional |
| `WAZUH_API_KEY` | Key del servidor Wazuh | Opcional |
| `SPLUNK_HEC_URL` | URL del HEC de Splunk | Opcional |
| `SPLUNK_HEC_TOKEN` | Token del HEC de Splunk | Opcional |
| `VALID_API_TOKENS` | Tokens API separados por coma | Opcional (modo demo = vacío) |
| `SMTP_HOST` | Servidor SMTP para reports | Opcional |
| `SMTP_PORT` | Puerto SMTP (default: 587) | Opcional |
| `SMTP_USER` | Usuario SMTP | Opcional |
| `SMTP_PASS` | Contraseña SMTP | Opcional |
| `WEEKLY_REPORTS_ENABLED` | Activar reports semanales | Opcional (false) |
| `AUDIT_DB_PATH` | Ruta SQLite historial | Opcional (metrics/audit.db) |
| `AUDIT_RETENTION_DAYS` | Días retención historial | Opcional (30) |
| `THRESHOLD_HALF_LIFE_HOURS` | Half-life para thresholds adaptativos | Opcional (24) |
| `RECIPIENT_EMAIL` | Email para reports semanales | Opcional |

## Wazuh Integration

1. Obtain API key from Wazuh Manager
2. Set `WAZUH_API_URL` and `WAZUH_API_KEY` in `.env`
3. Test: `curl http://localhost:8000/wazuh/alerts?limit=5`

## Splunk HEC Integration

1. Obtain HEC URL and Token from Splunk
2. Set `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN` in `.env`
3. Test: `curl -X POST http://localhost:8000/splunk/hec -H "Content-Type: application/json" -d '{"test": true}'`

## SMTP Email Configuration

1. Obtain SMTP server credentials
2. Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` in `.env`
3. Enable reports: `WEEKLY_REPORTS_ENABLED=true` and set `RECIPIENT_EMAIL`

## Quick Setup

```bash
git clone https://github.com/ZeroTrace-tech/crispy-giggle.git
cd crispy-giggle
cp .env.example .env
make up
```

Access: API `http://localhost:8000` | Dashboard `http://localhost:8501`

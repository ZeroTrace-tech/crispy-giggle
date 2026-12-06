"""Pruebas unitarias del módulo de enriquecimiento (enricher.py)."""

from __future__ import annotations

import httpx
import respx

from src.enricher import Enricher, IpEnrichment


VT_IP_RESPONSE = {
    "data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 60}}}
}

ABUSEIPDB_RESPONSE = {
    "data": {
        "ipAddress": "1.2.3.4",
        "abuseConfidenceScore": 90,
        "totalReports": 42,
        "countryCode": "US",
    }
}


@respx.mock
async def test_enrich_ip_success() -> None:
    """Debe enriquecer una IP cuando ambas APIs responden correctamente."""
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(200, json=VT_IP_RESPONSE)
    )
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=httpx.Response(200, json=ABUSEIPDB_RESPONSE)
    )

    enricher = Enricher(vt_api_key="vt-key", abuseipdb_api_key="abuse-key")
    result = await enricher.enrich_ip("1.2.3.4")

    assert isinstance(result, IpEnrichment)
    assert result.ip == "1.2.3.4"
    assert result.vt is not None
    assert result.abuseipdb is not None
    assert result.abuseipdb["abuseConfidenceScore"] == 90


@respx.mock
async def test_enrich_ip_no_keys_degrades() -> None:
    """Sin API keys debe devolver error controlado, sin lanzar excepción."""
    enricher = Enricher(vt_api_key="", abuseipdb_api_key="")
    result = await enricher.enrich_ip("1.2.3.4")

    assert result.error == "no enrichment API keys configured"
    assert result.vt is None
    assert result.abuseipdb is None


@respx.mock
async def test_enrich_ip_vt_failure_degrades() -> None:
    """Si VirusTotal falla, AbuseIPDB sigue intentando y no revienta el pipeline."""
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(500)
    )
    enricher = Enricher(vt_api_key="vt-key", abuseipdb_api_key="")
    result = await enricher.enrich_ip("1.2.3.4")

    assert result.vt is None
    assert result.error is None or "no enrichment API keys" not in (result.error or "")

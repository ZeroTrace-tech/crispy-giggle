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

SHODAN_RESPONSE = {
    "ip_str": "1.2.3.4",
    "org": "Example ISP",
    "ports": [22, 80, 443],
    "vulns": ["CVE-2021-0001"],
    "country_name": "United States",
}

GREYNOISE_RESPONSE = {
    "ip": "1.2.3.4",
    "classification": "malicious",
    "name": "example-threat",
    "link": "https://viz.greynoise.io/ip/1.2.3.4",
}


@respx.mock
async def test_enrich_ip_success_all_providers() -> None:
    """Debe enriquecer una IP cuando todos los proveedores responden correctamente."""
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(200, json=VT_IP_RESPONSE)
    )
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=httpx.Response(200, json=ABUSEIPDB_RESPONSE)
    )
    respx.get("https://api.shodan.io/shodan/host/1.2.3.4").mock(
        return_value=httpx.Response(200, json=SHODAN_RESPONSE)
    )
    respx.get("https://api.greynoise.io/v3/community/1.2.3.4").mock(
        return_value=httpx.Response(200, json=GREYNOISE_RESPONSE)
    )

    enricher = Enricher(
        vt_api_key="vt-key",
        abuseipdb_api_key="abuse-key",
        shodan_api_key="shodan-key",
        greynoise_api_key="greynoise-key",
    )
    result = await enricher.enrich_ip("1.2.3.4")

    assert isinstance(result, IpEnrichment)
    assert result.ip == "1.2.3.4"
    assert result.vt is not None
    assert result.abuseipdb is not None
    assert result.shodan is not None
    assert result.greynoise is not None
    assert result.shodan["org"] == "Example ISP"
    assert result.greynoise["classification"] == "malicious"


@respx.mock
async def test_enrich_ip_shodan_failure_degrades() -> None:
    """Si Shodan falla, los demás proveedores siguen funcionando."""
    respx.get("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4").mock(
        return_value=httpx.Response(200, json=VT_IP_RESPONSE)
    )
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=httpx.Response(200, json=ABUSEIPDB_RESPONSE)
    )
    respx.get("https://api.shodan.io/shodan/host/1.2.3.4").mock(
        return_value=httpx.Response(403)
    )
    respx.get("https://api.greynoise.io/v3/community/1.2.3.4").mock(
        return_value=httpx.Response(200, json=GREYNOISE_RESPONSE)
    )

    enricher = Enricher(
        vt_api_key="vt-key",
        abuseipdb_api_key="abuse-key",
        shodan_api_key="shodan-key",
        greynoise_api_key="greynoise-key",
    )
    result = await enricher.enrich_ip("1.2.3.4")

    assert result.vt is not None
    assert result.abuseipdb is not None
    assert result.shodan is None
    assert result.greynoise is not None
    assert result.error is None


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

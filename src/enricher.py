"""Enriquecimiento de indicadores: VirusTotal, AbuseIPDB, Shodan y GreyNoise.

Todas las llamadas externas van protegidas por timeouts. Si faltan las API
keys o un proveedor falla, el enriquecedor degrada graciosamente y el motor
sigue funcionando (diseño resiliente para SOC).
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from typing import Any

import httpx
from src.logger import get_logger

logger = get_logger("purpleflow.enricher")


@dataclass
class IpEnrichment:
    """Resultado de enriquecer una única dirección IP."""

    ip: str
    vt: dict[str, Any] | None = None
    abuseipdb: dict[str, Any] | None = None
    shodan: dict[str, Any] | None = None
    greynoise: dict[str, Any] | None = None
    error: str | None = None


class Enricher:
    """Enriquecedor asíncrono de IPs y hashes de archivo."""

    def __init__(
        self,
        vt_api_key: str | None = None,
        abuseipdb_api_key: str | None = None,
        shodan_api_key: str | None = None,
        greynoise_api_key: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.vt_api_key = vt_api_key or os.getenv("VT_API_KEY", "")
        self.abuseipdb_api_key = abuseipdb_api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        self.shodan_api_key = shodan_api_key or os.getenv("SHODAN_API_KEY", "")
        self.greynoise_api_key = greynoise_api_key or os.getenv("GREYNOISE_API_KEY", "")
        self.timeout = timeout
        self._client = httpx.AsyncClient(timeout=timeout)

    async def enrich_ip(self, ip: str) -> IpEnrichment:
        """Enriquece una IP contra VirusTotal, AbuseIPDB, Shodan y GreyNoise."""
        result = IpEnrichment(ip=ip)
        if not any(
            [
                self.vt_api_key,
                self.abuseipdb_api_key,
                self.shodan_api_key,
                self.greynoise_api_key,
            ]
        ):
            result.error = "no enrichment API keys configured"
            logger.warning(
                "enrichment_skipped ip=%s reason=%s", ip, result.error
            )
            return result

        async def _vt() -> None:
            if not self.vt_api_key:
                return
            try:
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
                resp = await self._client.get(url, headers={"x-apikey": self.vt_api_key})
                resp.raise_for_status()
                result.vt = resp.json().get("data", {}).get("attributes", {})
            except httpx.HTTPError as exc:
                logger.warning("vt_error ip=%s error=%s", ip, str(exc))

        async def _abuseipdb() -> None:
            if not self.abuseipdb_api_key:
                return
            try:
                url = "https://api.abuseipdb.com/api/v2/check"
                resp = await self._client.get(
                    url,
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": self.abuseipdb_api_key, "Accept": "application/json"},
                )
                resp.raise_for_status()
                result.abuseipdb = resp.json().get("data", {})
            except httpx.HTTPError as exc:
                logger.warning("abuseipdb_error ip=%s error=%s", ip, str(exc))

        async def _shodan() -> None:
            if not self.shodan_api_key:
                return
            try:
                url = f"https://api.shodan.io/shodan/host/{ip}"
                resp = await self._client.get(url, params={"key": self.shodan_api_key})
                resp.raise_for_status()
                result.shodan = resp.json()
            except httpx.HTTPError as exc:
                logger.warning("shodan_error ip=%s error=%s", ip, str(exc))

        async def _greynoise() -> None:
            if not self.greynoise_api_key:
                return
            try:
                url = f"https://api.greynoise.io/v3/community/{ip}"
                resp = await self._client.get(
                    url, headers={"key": self.greynoise_api_key}
                )
                resp.raise_for_status()
                result.greynoise = resp.json()
            except httpx.HTTPError as exc:
                logger.warning("greynoise_error ip=%s error=%s", ip, str(exc))

        await asyncio.gather(
            _vt(), _abuseipdb(), _shodan(), _greynoise(), return_exceptions=True
        )
        return result

    async def enrich_hash(self, file_hash: str) -> dict[str, Any]:
        """Enriquece un hash de archivo contra VirusTotal."""
        out: dict[str, Any] = {"hash": file_hash, "vt": None, "error": None}
        if not self.vt_api_key:
            out["error"] = "no VirusTotal API key configured"
            return out
        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            resp = await self._client.get(url, headers={"x-apikey": self.vt_api_key})
            resp.raise_for_status()
            out["vt"] = resp.json().get("data", {}).get("attributes", {})
        except httpx.HTTPError as exc:
            out["error"] = str(exc)
            logger.warning("vt_hash_error hash=%s error=%s", file_hash, str(exc))
        return out

    async def aclose(self) -> None:
        await self._client.aclose()

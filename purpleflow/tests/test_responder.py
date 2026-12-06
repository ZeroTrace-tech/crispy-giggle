"""Pruebas unitarias del módulo de respuesta (responder.py)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from src.responder import Responder


class FakeProcess:
    """Doble de prueba para asyncio.create_subprocess_exec."""

    def __init__(
        self, returncode: int = 0, stdout: bytes = b"ok", stderr: bytes = b""
    ) -> None:
        self.returncode = returncode
        self._stdout = stdout
        self._stderr = stderr

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr


async def test_block_ip_dry_run() -> None:
    """En dry-run no debe ejecutar scripts y reportar éxito simulado."""
    responder = Responder(dry_run=True)
    result = await responder.block_ip("1.2.3.4")

    assert result.success is True
    assert "[dry-run]" in result.output
    assert result.target == "1.2.3.4"


async def test_block_ip_executes_script() -> None:
    """Sin dry-run debe invocar el script de bash correspondiente."""
    responder = Responder(dry_run=False)
    fake = FakeProcess(returncode=0, stdout=b"Blocked 1.2.3.4", stderr=b"")

    with patch(
        "src.responder.asyncio.create_subprocess_exec", return_value=fake
    ) as mocked:
        result = await responder.block_ip("1.2.3.4", os_type="linux")

    assert result.success is True
    assert mocked.called
    assert "block_ip.sh" in str(mocked.call_args)


async def test_isolate_host_missing_script() -> None:
    """Si falta el script, debe devolver fallo controlado sin lanzar."""
    responder = Responder(dry_run=False)
    result = await responder._run_script(Path("/no/existe/isolate.sh"), [])
    assert result.success is False
    assert "script not found" in (result.error or "")

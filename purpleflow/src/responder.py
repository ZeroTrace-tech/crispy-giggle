"""Ejecutor de playbooks de respuesta (Bash/Linux y PowerShell/Windows).

Ejecuta scripts de contención bajo /playbooks. Por defecto funciona en
modo dry-run (no bloquea ni aísla nada real) para evitar impactos
accidentales en producción. Cambiar RESPONDER_DRY_RUN=false solo en
entornos controlados y con cambios aprobados.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from pathlib import Path

from src.logger import get_logger

logger = get_logger("purpleflow.responder")

PLAYBOOKS_DIR = Path(__file__).resolve().parent.parent / "playbooks"


@dataclass
class ActionResult:
    """Resultado de una única acción de contención."""

    action: str
    target: str
    success: bool
    output: str
    error: str | None = None


class Responder:
    """Ejecuta playbooks de contención (bloqueo IP, aislamiento, kill)."""

    def __init__(self, dry_run: bool | None = None) -> None:
        if dry_run is None:
            self.dry_run = os.getenv("RESPONDER_DRY_RUN", "true").lower() == "true"
        else:
            self.dry_run = dry_run

    async def block_ip(self, ip: str, os_type: str = "linux") -> ActionResult:
        """Bloquea una IP en el firewall del host."""
        if self.dry_run:
            return ActionResult("block_ip", ip, True, f"[dry-run] would block {ip}", None)
        if os_type == "windows":
            return await self._run_script(PLAYBOOKS_DIR / "powershell" / "Block-Ip.ps1", [ip])
        return await self._run_script(PLAYBOOKS_DIR / "bash" / "block_ip.sh", [ip])

    async def isolate_host(self, host: str, os_type: str = "linux") -> ActionResult:
        """Aísla un host dropping todo el tráfico no establecido."""
        if self.dry_run:
            return ActionResult(
                "isolate_host", host, True, f"[dry-run] would isolate {host}", None
            )
        if os_type == "windows":
            return await self._run_script(
                PLAYBOOKS_DIR / "powershell" / "Isolate-Host.ps1", [host]
            )
        return await self._run_script(PLAYBOOKS_DIR / "bash" / "isolate_host.sh", [host])

    async def kill_process(self, pid: int | str, os_type: str = "linux") -> ActionResult:
        """Mata un proceso por PID."""
        target = str(pid)
        if self.dry_run:
            return ActionResult(
                "kill_process", target, True, f"[dry-run] would kill {target}", None
            )
        if os_type == "windows":
            return await self._run_script(
                PLAYBOOKS_DIR / "powershell" / "Kill-Process.ps1", [target]
            )
        return await self._run_script(PLAYBOOKS_DIR / "bash" / "kill_process.sh", [target])

    async def _run_script(self, script: Path, args: list[str]) -> ActionResult:
        if not script.exists():
            return ActionResult(
                script.stem,
                " ".join(args),
                False,
                "",
                f"script not found: {script}",
            )
        if script.suffix == ".ps1":
            cmd: list[str] = ["pwsh", "-File", str(script), *args]
        else:
            cmd = ["bash", str(script), *args]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()
            output = stdout.decode(errors="replace")
            error = stderr.decode(errors="replace") if proc.returncode != 0 else None
            success = proc.returncode == 0
            logger.info(
                "playbook_executed script=%s rc=%s success=%s",
                str(script),
                proc.returncode,
                success,
            )
            return ActionResult(script.stem, " ".join(args), success, output, error)
        except (OSError, asyncio.CancelledError) as exc:
            logger.error("playbook_failed script=%s error=%s", str(script), str(exc))
            return ActionResult(script.stem, " ".join(args), False, "", str(exc))

"""Configuración de pytest: asegura que la raíz del repo esté en sys.path."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

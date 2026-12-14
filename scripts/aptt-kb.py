#!/usr/bin/env python3
"""Host-native entry point for offline KB commands; no application services required."""

from __future__ import annotations

import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP_ROOT / "src"))

from vre.knowledge_base_cli import run_kb_cli  # noqa: E402, I001


if __name__ == "__main__":
    run_kb_cli(sys.argv[1:])

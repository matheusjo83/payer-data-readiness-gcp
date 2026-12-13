"""Experimental Evidence Framework (ADR 0015). Core, contracts, templates and fixtures are
provider-neutral; provider adapters live under eef.providers.<cloud>."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent
KIT_VERSION = (ROOT / "VERSION").read_text().strip()

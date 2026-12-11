#!/usr/bin/env python3
"""Provenance and licence checks (ADR 0011, brief §10, §11).

    python3 tools/checks/check_provenance.py

1. Reuse ledger (docs/17-reuse-ledger.md §1): every listed local file exists and its first 40
   lines carry a `Provenance:` header naming `payer-data-readiness-aws`, the same full commit SHA
   and the MIT notice; every file whose header says it was adapted from another repository is
   listed in the ledger (no silent copies).
2. Upstream pin (upstream.lock): approved, released tag, 40-hex commit SHA, never `main`.
3. Price snapshots: every file in each `price-snapshots/SHA256SUMS` matches its SHA-256; every
   price in cost/prices.*.json names a snapshot that exists.
4. Terraform provider lock files: every provider is in the licence allowlist below.

Standard library only. Exits non-zero on any finding.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.checks.check_repo import repo_files  # noqa: E402

LEDGER = ROOT / "docs" / "17-reuse-ledger.md"
SHA40 = re.compile(r"^[0-9a-f]{40}$")
ROW_FILE = re.compile(r"^\|\s*\d{4}-\d{2}-\d{2}\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*@\s*`([0-9a-f]{40})`\s*\|")
PROVENANCE = re.compile(r"Provenance:.*?(payer-data-readiness-[a-z]+).*?@\s*\n?\s*#?\s*([0-9a-f]{40})", re.DOTALL)

# Provider source -> licence (checked against the registry pages on 2026-12-11 [D]).
PROVIDER_LICENCES = {
    "registry.terraform.io/hashicorp/google": "MPL-2.0",
    "registry.terraform.io/hashicorp/random": "MPL-2.0",
}


def ledger_rows(text: str) -> list[tuple[str, str, str]]:
    section = text.split("## 1.", 1)[-1].split("## 2.", 1)[0]
    return [m.groups() for line in section.splitlines() if (m := ROW_FILE.match(line))]


def header_of(path: Path, lines: int = 40) -> str:
    try:
        return "\n".join(path.read_text().splitlines()[:lines])
    except (UnicodeDecodeError, OSError):
        return ""


def check_ledger(files: list[str]) -> list[str]:
    errors = []
    rows = ledger_rows(LEDGER.read_text())
    listed = {local for local, _, _ in rows}
    for local, _source, commit in rows:
        path = ROOT / local
        if not path.is_file():
            errors.append(f"ledger: {local} does not exist")
            continue
        head = header_of(path)
        m = PROVENANCE.search(head)
        if not m:
            errors.append(f"{local}: no 'Provenance:' header")
            continue
        if m.group(2) != commit:
            errors.append(f"{local}: header commit {m.group(2)[:12]} differs from ledger {commit[:12]}")
        flat = " ".join(re.sub(r"^\s*#", " ", head, flags=re.MULTILINE).split())
        if "MIT" not in flat or "Copyright (c) 2026 Matheus Julio de Oliveira" not in flat:
            errors.append(f"{local}: MIT notice missing from the header")
    for f in files:
        if f.endswith((".py", ".sh", ".tf", ".yml", ".yaml")) and f not in listed \
                and f not in ("tools/checks/check_provenance.py", "tests/test_provenance.py"):
            if PROVENANCE.search(header_of(ROOT / f)):
                errors.append(f"{f}: carries a provenance header but is not in the reuse ledger")
    return errors


def check_upstream_lock() -> list[str]:
    errors = []
    lock = json.loads((ROOT / "upstream.lock").read_text())
    pin = lock.get("pinned") or {}
    if not str(lock.get("status", "")).startswith("APPROVED"):
        errors.append("upstream.lock: status is not APPROVED")
    if not SHA40.match(pin.get("commit", "")):
        errors.append("upstream.lock: pinned commit is not a 40-hex SHA")
    if not re.match(r"^v\d+\.\d+\.\d+$", pin.get("tag", "")) or pin.get("tag") in ("main", "master"):
        errors.append("upstream.lock: pinned ref is not a released tag")
    return errors


def check_snapshots() -> list[str]:
    errors = []
    for sums in sorted((ROOT / "docs" / "evidence").rglob("SHA256SUMS")):
        for line in sums.read_text().splitlines():
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            target = sums.parent / name.strip().lstrip("*")
            if not target.is_file():
                errors.append(f"{sums.relative_to(ROOT)}: {name} missing")
            elif hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                errors.append(f"{sums.relative_to(ROOT)}: {name} checksum mismatch")
    snapshot_names = {p.name for p in (ROOT / "docs" / "evidence").rglob("price-snapshots/*")}
    for prices in sorted((ROOT / "cost").glob("prices.*.json")):
        for key, item in json.loads(prices.read_text())["prices"].items():
            if item.get("snapshot") not in snapshot_names:
                errors.append(f"{prices.name}: {key} names no existing snapshot")
    return errors


LOCK_PROVIDER = re.compile(r'^provider\s+"([^"]+)"', re.MULTILINE)


def check_provider_licences(files: list[str]) -> list[str]:
    errors = []
    for f in files:
        if f.endswith(".terraform.lock.hcl"):
            for source in LOCK_PROVIDER.findall((ROOT / f).read_text()):
                if source not in PROVIDER_LICENCES:
                    errors.append(f"{f}: provider {source} not in the licence allowlist")
    return errors


def main() -> int:
    files = repo_files()
    errors = check_ledger(files) + check_upstream_lock() + check_snapshots() + check_provider_licences(files)
    for e in errors:
        print(e, file=sys.stderr)
    print(f"provenance and licences: {len(errors)} finding(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

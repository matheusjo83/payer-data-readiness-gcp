"""Validate the cumulative registry of authorized source transitions (A-26 phase 1.2).

A published evidence package records the SHA-256 of the tools that produced it. When such a tool is
changed later, the old evidence is not republished. Each change is instead declared by hand in
`docs/evidence/source-transitions.json`:
- one transition per authorized change;
- `from` and `to` hashes, the authorizing brief, a specific reason;
- `prev`, the digest of the previous transition (the first one chains to the origin).

This module only **reads and checks** the registry. Nothing generates a transition from the current
hash: an evidence builder must never authorize its own change.

Checks, all fail closed:
- the origin equals the hash recorded in the historical evidence it names;
- the sequence numbers are contiguous;
- each `from` equals the previous `to`;
- no hash repeats;
- every transition carries an authorization and a reason, and the reasons are unique;
- the `prev` chain is intact, so an edited earlier transition breaks it;
- the file's current hash equals the last `to`.

Limit: the registry and this checker live in the same repository. An agent able to change both
together, and to recompute the chain, is not stopped by this alone. Review of the diff and the
protected-set and signing controls remain necessary.

    python3 tools/checks/source_transitions.py
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = "docs/evidence/source-transitions.json"
SCHEMA = "pdr.source-transitions/1.0"
FIELDS = ("seq", "from", "to", "authorized_by", "reason", "prev")
AUTO = re.compile(r"(?i)\b(auto|automatic|builder|generated|current hash)\b")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def origin_digest(origin_sha: str) -> str:
    return hashlib.sha256(f"origin:{origin_sha}".encode()).hexdigest()


def digest(t: dict) -> str:
    return hashlib.sha256(json.dumps({k: t.get(k) for k in FIELDS}, sort_keys=True).encode()).hexdigest()


def _recorded(root: Path, recorded_in: str, path: str) -> str | None:
    try:
        prov = json.loads((root / recorded_in).read_text())
    except (OSError, ValueError):
        return None
    for s in prov.get("sources", []):
        if s.get("path") == path:
            return s.get("sha256")
    return None


def validate(registry: dict, root: Path = ROOT, current: dict[str, str] | None = None) -> list[str]:
    """Errors (empty if valid). `current` maps path -> sha256; default: hash the files under `root`."""
    errs = []
    if registry.get("schema") != SCHEMA:
        errs.append(f"schema is not {SCHEMA}")
    seen_paths = set()
    for src in registry.get("sources", []):
        path = src.get("path", "?")
        if path in seen_paths:
            errs.append(f"{path}: listed twice")
        seen_paths.add(path)
        origin = src.get("origin", {})
        o_sha = origin.get("sha256", "")
        if not HEX64.match(o_sha or ""):
            errs.append(f"{path}: origin hash missing or malformed")
            continue
        rec = _recorded(root, origin.get("recorded_in", ""), path)
        if rec != o_sha:
            errs.append(f"{path}: origin {o_sha[:12]} differs from the hash recorded in {origin.get('recorded_in')}")
        prev_to, prev_digest, hashes, reasons = o_sha, origin_digest(o_sha), {o_sha}, set()
        for i, t in enumerate(src.get("transitions", []), 1):
            tag = f"{path} transition {i}"
            if t.get("seq") != i:
                errs.append(f"{tag}: seq {t.get('seq')} is not {i}")
            if t.get("from") != prev_to:
                errs.append(f"{tag}: from {str(t.get('from'))[:12]} does not continue from {prev_to[:12]}")
            to = t.get("to", "")
            if not HEX64.match(to or ""):
                errs.append(f"{tag}: to hash missing or malformed")
            elif to in hashes:
                errs.append(f"{tag}: to {to[:12]} repeats an earlier hash")
            auth, reason = (t.get("authorized_by") or "").strip(), (t.get("reason") or "").strip()
            if not auth or AUTO.search(auth):
                errs.append(f"{tag}: authorization missing or not human ({auth!r})")
            if not reason:
                errs.append(f"{tag}: reason missing")
            elif reason in reasons:
                errs.append(f"{tag}: reason repeats an earlier transition")
            if t.get("prev") != prev_digest:
                errs.append(f"{tag}: chain broken (prev does not match the previous transition)")
            hashes.add(to)
            reasons.add(reason)
            prev_to, prev_digest = to, digest(t)
        cur = (current or {}).get(path) if current is not None else (
            sha256_file(root / path) if (root / path).exists() else None)
        if cur != prev_to:
            errs.append(f"{path}: current hash {str(cur)[:12]} is not the last authorized hash {prev_to[:12]}")
    return errs


def accepted(registry: dict, path: str, recorded: str, current: str, root: Path = ROOT) -> bool:
    """True if `path` moved from `recorded` to `current` only through authorized transitions."""
    if validate(registry, root, None):
        return False
    for src in registry.get("sources", []):
        if src.get("path") == path and src["origin"]["sha256"] == recorded:
            ts = src.get("transitions", [])
            return (ts[-1]["to"] if ts else recorded) == current
    return False


def main() -> int:
    reg = json.loads((ROOT / REGISTRY).read_text())
    errs = validate(reg)
    for e in errs:
        print(e)
    print(f"source transitions: {sum(len(s.get('transitions', [])) for s in reg.get('sources', []))} "
          f"transition(s), {len(errs)} finding(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())

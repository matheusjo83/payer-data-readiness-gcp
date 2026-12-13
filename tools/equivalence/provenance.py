"""Baseline and artifact provenance for the equivalence harness (0.5-01; doc 41 §3).

- The baseline is the upstream pin in upstream.lock (v3.10.0, 659ffa0, annotated tag c1abc16),
  never upstream main. A run refuses any other commit (`BaselineMismatch`).
- The reference checkout is an isolated read-only copy outside the active repositories; each run
  works on its own `git archive` export of it, so the copy is never written.
- Every artifact a case compares is identified by SHA-256; a digest that does not match makes the
  case INCONCLUSIVE (integrity failure), never DIVERGENT.
- `tree_digest` hashes a checkout's files (paths and contents, sorted), excluding generated data,
  so the reference export and the candidate image's copy can be shown to hold the same code.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EXCLUDE_TOP = {".git", "data", ".upstream-sha", "results", "__pycache__"}


class BaselineMismatch(ValueError):
    pass


class IntegrityError(ValueError):
    pass


def pinned() -> dict:
    lock = json.loads((REPO / "upstream.lock").read_text())
    p = lock["pinned"]
    return {"repository": lock["repository"], "version": p["version"], "tag": p["tag"], "commit": p["commit"],
            "tag_object": p["tag_object"]["sha"]}


def check_baseline(declared: dict) -> dict:
    """The declared baseline must be exactly the pin."""
    pin = pinned()
    for k in ("repository", "version", "commit"):
        if declared.get(k) != pin[k]:
            raise BaselineMismatch(f"baseline {k} {declared.get(k)!r} is not the pinned {pin[k]!r} (upstream.lock)")
    return pin


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_artifact(p: Path, expected: str | None) -> str:
    if not p.is_file():
        raise FileNotFoundError(str(p))
    got = sha256_file(p)
    if expected is not None and got != expected:
        raise IntegrityError(f"{p.name}: digest differs from the recorded one")
    return got


def tree_listing(root: Path) -> dict[str, str]:
    """{relative path: SHA-256} of a checkout's files, generated data excluded."""
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if rel.parts[0] in EXCLUDE_TOP or "__pycache__" in rel.parts or not p.is_file() or p.is_symlink():
            continue
        out[rel.as_posix()] = sha256_file(p)
    return out


def listing_digest(listing: dict[str, str]) -> dict:
    lines = "".join(f"{k}\0{v}\n" for k, v in sorted(listing.items()))
    return {"files": len(listing), "sha256": hashlib.sha256(lines.encode()).hexdigest()}


def tree_digest(root: Path) -> dict:
    """{"files": n, "sha256": digest of 'path\\0sha256\\n' lines}, generated data excluded."""
    return listing_digest(tree_listing(root))


# The same listing computed inside the candidate image (stdlib only), printed as JSON.
TREE_LISTING_PY = r'''
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1]); ex = {".git", "data", ".upstream-sha", "results", "__pycache__"}; out = {}
for p in sorted(root.rglob("*")):
    rel = p.relative_to(root)
    if rel.parts[0] in ex or "__pycache__" in rel.parts or not p.is_file() or p.is_symlink():
        continue
    out[rel.as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
print(json.dumps(out, sort_keys=True))
'''

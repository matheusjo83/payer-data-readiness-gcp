"""Evidence manifest: provenance and integrity of every artifact (ADR 0015 of the source repository).

A manifest lists each artifact with its SHA-256, size, role (original or derived), the artifacts
it was derived from, the transformation, and its sanitization status (the findings of
eef.core.sanitize.scan_bytes at generation time).

Integrity is not authenticity: a matching hash proves the file did not change since the
manifest was written. It does not prove the measurement inside it is true. The manifest says so.

Determinism: `content_sha256` is computed over the sorted entries without the generation time,
so the same inputs give the same digest; `generated_at` is the only documented exception.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

from eef.core.sanitize import Sanitizer, scan_bytes

MANIFEST_SCHEMA = "pdr.eef-manifest/1.0"
INTEGRITY_NOTE = ("SHA-256 digests prove that each file is unchanged since this manifest was written; "
                  "they do not prove that the measurements are true (integrity, not authenticity).")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


class Manifest:
    def __init__(self, root: Path, generator: dict, source_commit: str | None, schema_version: str,
                 sanitizer: Sanitizer | None = None):
        self.root = Path(root)
        self.generator = generator
        self.source_commit = source_commit
        self.schema_version = schema_version
        self.sanitizer = sanitizer or Sanitizer()
        self.entries: dict[str, dict] = {}
        self.limitations: list[str] = []

    def _rel(self, path: Path) -> str:
        return Path(path).resolve().relative_to(self.root.resolve()).as_posix()

    def add(self, path: Path, role: str, transformation: str, derived_from: list[str] | None = None,
            source: str | None = None, scan: bool = True) -> dict:
        if role not in ("original", "derived"):
            raise ValueError("role is original or derived")
        if role == "derived" and not derived_from:
            raise ValueError("a derived artifact names what it was derived from")
        data = Path(path).read_bytes()
        rel = self._rel(path)
        findings = scan_bytes(rel, data, self.sanitizer) if scan else []
        e = {"path": rel, "sha256": sha256_bytes(data), "bytes": len(data), "role": role,
             "transformation": transformation, "derived_from": sorted(derived_from or []),
             "sanitization": {"status": "clean" if not findings else "findings", "findings": findings} if scan
             else {"status": "not_scanned", "findings": []}}
        if source:
            e["source"] = source
        self.entries[rel] = e
        return e

    def document(self, generated_at: str | None = None) -> dict:
        entries = [self.entries[k] for k in sorted(self.entries)]
        content = json.dumps({"entries": entries, "generator": self.generator, "source_commit": self.source_commit,
                              "schema_version": self.schema_version, "limitations": sorted(self.limitations)},
                             sort_keys=True, separators=(",", ":")).encode()
        return {
            "manifest_schema": MANIFEST_SCHEMA,
            "schema_version": self.schema_version,
            "generator": self.generator,
            "source_commit": self.source_commit,
            "generated_at": generated_at or dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "nondeterministic_fields": ["generated_at"],
            "integrity_note": INTEGRITY_NOTE,
            "limitations": sorted(self.limitations),
            "entries": entries,
            "content_sha256": sha256_bytes(content),
        }

    def write(self, path: Path, generated_at: str | None = None) -> dict:
        doc = self.document(generated_at)
        Path(path).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        return doc


def verify(manifest_path: Path, root: Path | None = None) -> list[str]:
    """Problems found re-reading a manifest: missing files, digest mismatches, content digest,
    unsanitized entries, derived entries whose sources are absent from the manifest."""
    doc = json.loads(Path(manifest_path).read_text())
    base = Path(root) if root else Path(manifest_path).parent
    errs = []
    paths = {e["path"] for e in doc["entries"]}
    for e in doc["entries"]:
        f = base / e["path"]
        if not f.is_file():
            errs.append(f"missing: {e['path']}")
            continue
        if sha256_file(f) != e["sha256"]:
            errs.append(f"digest mismatch: {e['path']}")
        if e["sanitization"]["status"] != "clean":
            errs.append(f"sanitization not proven ({e['sanitization']['status']}): {e['path']}")
        for src in e.get("derived_from", []):
            if src not in paths and not src.startswith("repo:"):
                errs.append(f"derived source not in manifest: {e['path']} <- {src}")
    content = json.dumps({"entries": doc["entries"], "generator": doc["generator"], "source_commit": doc["source_commit"],
                          "schema_version": doc["schema_version"], "limitations": doc["limitations"]},
                         sort_keys=True, separators=(",", ":")).encode()
    if sha256_bytes(content) != doc["content_sha256"]:
        errs.append("content_sha256 mismatch")
    return errs

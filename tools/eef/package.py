#!/usr/bin/env python3
"""Build the EEF transfer kit: a deterministic, self-contained, uncompressed tar of the
provider-neutral parts (contracts, core, templates, synthetic fixtures, conformance suite,
provider template) plus KIT-MANIFEST.json (every file with its SHA-256).

    python3 tools/eef/package.py [--out dist/eef] [--check]

The tar is uncompressed on purpose: its bytes depend only on the file contents (fixed order,
mtime 0, uid/gid 0, no owner names, mode 0644), so any Python rebuilds the same SHA-256 without
depending on a zlib build. `dist/eef/KIT-MANIFEST.json` is committed; `--check` rebuilds in a
temporary directory and fails if the tar digest or the file list drifted. The GCP provider is
not in the kit: it is the reference implementation, not part of the shared standard.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EEF = REPO / "eef"
INCLUDE = ["VERSION", "__init__.py", "GOVERNANCE.md", "LICENSE", "core", "contracts", "templates", "fixtures/synthetic", "conformance",
           "providers/__init__.py", "providers/_template"]
README = """EEF transfer kit {version}

Experimental Evidence Framework, provider-neutral parts, from payer-data-readiness-gcp (ADR 0015).
Contract pdr.cec/1.0.

Contents: eef/LICENSE (MIT, same text as the source repository's LICENSE), eef/GOVERNANCE.md (versions, compatibility, propagation), eef/contracts
(schema, conventions, compatibility, field dictionary, platform placeholders), eef/core,
eef/templates, eef/fixtures/synthetic (including minimal AWS and Azure documents), eef/conformance,
eef/providers/_template (with ADOPTION.md). KIT-MANIFEST.json lists every file with its SHA-256.
Python 3.12 or later (tested on 3.12, 3.13 and 3.14); standard library only.

Start with eef/providers/_template/ADOPTION.md, then run:
    python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid
Integrity is not authenticity: verify the tar's SHA-256 against the value published with the
source repository's commit.
"""


def kit_files() -> list[Path]:
    out = []
    for inc in INCLUDE:
        p = EEF / inc
        if p.is_file():
            out.append(p)
        else:
            out += [f for f in p.rglob("*") if f.is_file() and "__pycache__" not in f.parts and f.suffix != ".pyc"]
    return sorted(set(out), key=lambda f: f.relative_to(REPO).as_posix())


def build(out_dir: Path) -> dict:
    version = (EEF / "VERSION").read_text().strip()
    files = kit_files()
    entries = [{"path": f.relative_to(REPO).as_posix(), "sha256": hashlib.sha256(f.read_bytes()).hexdigest(), "bytes": f.stat().st_size}
               for f in files]
    manifest = {"kit": "eef", "version": version, "contract": "pdr.cec/1.0", "files": entries,
                "integrity_note": "SHA-256 proves integrity, not authenticity"}
    man_bytes = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    readme = README.format(version=version).encode()
    out_dir.mkdir(parents=True, exist_ok=True)
    tar_path = out_dir / f"eef-kit-{version}.tar"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        def add(name: str, data: bytes):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(data), 0, 0o644, 0, 0, "", ""
            tf.addfile(ti, io.BytesIO(data))
        add("README-KIT.txt", readme)
        add("KIT-MANIFEST.json", man_bytes)
        for f in files:
            add(f.relative_to(REPO).as_posix(), f.read_bytes())
    tar_path.write_bytes(buf.getvalue())
    digest = hashlib.sha256(buf.getvalue()).hexdigest()
    (out_dir / f"eef-kit-{version}.tar.sha256").write_text(f"{digest}  {tar_path.name}\n")
    manifest["tar"] = {"name": tar_path.name, "sha256": digest, "bytes": len(buf.getvalue())}
    (out_dir / "KIT-MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return manifest


def main(out: str | None = None, check: bool = False) -> int:
    committed = REPO / "dist" / "eef" / "KIT-MANIFEST.json"
    if check:
        with tempfile.TemporaryDirectory() as t:
            m = build(Path(t))
        if not committed.is_file():
            print("dist/eef/KIT-MANIFEST.json missing: run tools/eef/package.py")
            return 1
        c = json.loads(committed.read_text())
        if c != m:
            print("transfer kit drifted from dist/eef/KIT-MANIFEST.json: run tools/eef/package.py and commit the manifest")
            return 1
        print(f"transfer kit {m['version']} up to date: tar sha256 {m['tar']['sha256']}")
        return 0
    m = build(Path(out) if out else REPO / "dist" / "eef")
    print(f"eef-kit-{m['version']}.tar sha256 {m['tar']['sha256']} ({len(m['files'])} files)")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    sys.exit(main(a.out, a.check))

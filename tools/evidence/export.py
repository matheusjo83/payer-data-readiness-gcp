#!/usr/bin/env python3
"""Evidence export (backlog 0.4-03): one deterministic outer package per release or campaign.

    export.py --source docs/evidence/v0.3.0 --out out/pdr-evidence-v0.3.0.tar.gz [--nest upstream=PATH ...]

- every text file (and the content of every `.gz`) passes through the sanitizer; the replacement
  counts go into `MANIFEST.json`; a file that cannot be decoded is copied only if it is not text
  (binary), and listed as `not_sanitized`;
- upstream packages given with `--nest NAME=PATH` are nested **unchanged** under `nested/NAME/`
  (their own checksums stay valid; upstream's redaction is never redone or altered);
- `SHA256SUMS` covers every file in the package (sha256sum -c compatible), and its own digest is
  printed and written next to the archive;
- deterministic: sorted entries, mtime 0, uid/gid 0, fixed modes, gzip without a timestamp, so the
  same inputs give the same archive bytes.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.security.sanitize import Sanitizer


def _sanitize_bytes(san: Sanitizer, name: str, data: bytes) -> tuple[bytes, bool]:
    if name.endswith(".gz"):
        inner = gzip.decompress(data)
        out, ok = _sanitize_bytes(san, name[:-3], inner)
        return gzip.compress(out, mtime=0), ok
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data, False
    return san.text(text).encode("utf-8"), True


def build(source: Path, nests: dict[str, Path]) -> tuple[dict[str, bytes], dict]:
    san = Sanitizer()
    files: dict[str, bytes] = {}
    not_sanitized = []
    for p in sorted(x for x in source.rglob("*") if x.is_file()):
        rel = f"evidence/{p.relative_to(source).as_posix()}"
        data, ok = _sanitize_bytes(san, p.name, p.read_bytes())
        files[rel] = data
        if not ok:
            not_sanitized.append(rel)
    for name, root in sorted(nests.items()):
        if not name.isidentifier():
            raise ValueError(f"invalid nest name {name!r}")
        items = [root] if root.is_file() else sorted(x for x in root.rglob("*") if x.is_file())
        for p in items:
            rel = p.name if root.is_file() else p.relative_to(root).as_posix()
            files[f"nested/{name}/{rel}"] = p.read_bytes()
    manifest = {"schema": "pdr-evidence-export/1", "source": source.as_posix(), "nested": sorted(nests),
                "files": len(files), "sanitizer": san.report(), "not_sanitized": not_sanitized,
                "nested_unchanged": True}
    files["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    sums = "".join(f"{hashlib.sha256(files[k]).hexdigest()}  {k}\n" for k in sorted(files))
    files["SHA256SUMS"] = sums.encode()
    return files, manifest


def write(files: dict[str, bytes], out: Path) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid = len(files[name]), 0, 0o644, 0, 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(files[name]))
    data = gzip.compress(buf.getvalue(), mtime=0)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    out.with_name(out.name + ".sha256").write_text(f"{digest}  {out.name}\n")
    return digest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--nest", action="append", default=[], help="NAME=PATH, nested unchanged")
    a = ap.parse_args(argv)
    nests = {}
    for n in a.nest:
        k, _, v = n.partition("=")
        nests[k] = Path(v)
    files, manifest = build(a.source, nests)
    digest = write(files, a.out)
    print(json.dumps({"archive": a.out.as_posix(), "sha256": digest, "files": manifest["files"],
                      "replacements": manifest["sanitizer"].get("replacements", {}),
                      "not_sanitized": manifest["not_sanitized"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

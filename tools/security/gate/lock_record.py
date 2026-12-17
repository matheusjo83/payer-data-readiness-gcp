"""Record acquisition-lock entries from official origins (download-only; R1, reusable). pdr: security-relevant

    python3 -I tools/security/gate/lock_record.py --sources candidates/<id>/sources.json --out lock.json

For each source (`pdr.lock-sources/1.0`: name, type, url, version, platform, license, and optional fields kept
as given), the file is fetched over HTTPS with `build_pipeline.Tools.fetch` (no redirect away from HTTPS, size
bound) into a fresh temporary directory, hashed (SHA-256, size) and deleted. Nothing is extracted or executed.
SHA-512 is recorded too: vcpkg's asset cache names files by it, so a build can find them without network.
The output is the list of SG0 lock entries (`provenance.hash_source: official-origin-https`), ready to be reviewed
and committed by the owner: the hash is a trust-on-first-use record, authenticated only by that review and by
the protected branch (sg0_acquire, `pinned_in_trusted_lock`). Running it downloads third-party files: it needs
its own authorization; tests use a fake opener.

Optional `published_sha256` / `published_sha512`: the hash an independent authority publishes (vcpkg port file,
PyPI, the vcpkg tool metadata). A recorded hash that differs refuses the whole recording (`published_hash_mismatch`).

`--expect`: an earlier lock; every entry must match it (a second, independent recording confirms the first).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import strictjson as SJ  # noqa: E402

SCHEMA = "pdr.lock-sources/1.0"
REQUIRED = {"name", "type", "url", "version", "platform", "license"}


def parse_sources(data: bytes) -> list[dict]:
    doc = SJ.loads(data, max_bytes=256 << 10)
    if not isinstance(doc, dict) or set(doc) != {"schema", "sources"} or doc["schema"] != SCHEMA:
        raise ValueError("sources: schema and fields")
    out, names = [], set()
    for s in doc["sources"]:
        if not isinstance(s, dict) or not REQUIRED <= set(s) or {"sha256", "sha512", "size"} & set(s):
            raise ValueError("source: required fields, and no sha256/size (they are recorded, never typed)")
        if not str(s["url"]).startswith("https://") or s["name"] in names:
            raise ValueError(f"{s.get('name')}: HTTPS URL and unique name")
        names.add(s["name"])
        out.append(s)
    return out


def record(sources: list[dict], tools: BP.Tools | None = None) -> list[dict]:
    tools = tools or BP.Tools()
    out = []
    with tempfile.TemporaryDirectory(prefix="pdr-lock-") as d:
        for n, s in enumerate(sources):
            f = Path(d) / f"src{n}"
            tools.fetch(s["url"], f)
            h, h512, size = hashlib.sha256(), hashlib.sha512(), 0
            with open(f, "rb") as fh:
                while chunk := fh.read(1 << 20):
                    h.update(chunk)
                    h512.update(chunk)
                    size += len(chunk)
            f.unlink()
            for algo, got in (("sha256", h.hexdigest()), ("sha512", h512.hexdigest())):
                want = s.get(f"published_{algo}")
                if want is not None and want != got:
                    raise ValueError(f"published_hash_mismatch: {s['name']} {algo}")
            out.append({**s, "sha256": h.hexdigest(), "sha512": h512.hexdigest(), "size": size,
                        "provenance": {"source": s["url"], "hash_source": "official-origin-https"}})
    return out


def compare(new: list[dict], old: list[dict]) -> list[str]:
    by = {e["name"]: e for e in old}
    diffs = [e["name"] for e in new if (by.get(e["name"]) or {}).get("sha256") != e["sha256"]]
    return diffs + sorted(set(by) - {e["name"] for e in new})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sources", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--expect", type=Path)
    a = ap.parse_args(argv)
    entries = record(parse_sources(a.sources.read_bytes()))
    if a.expect:
        diffs = compare(entries, json.loads(a.expect.read_bytes()))
        if diffs:
            print(f"refused: recordings differ: {', '.join(diffs)}", file=sys.stderr)
            return 1
    a.out.write_text(json.dumps(entries, indent=1, sort_keys=True) + "\n")
    print(f"recorded {len(entries)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())

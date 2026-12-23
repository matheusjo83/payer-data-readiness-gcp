#!/usr/bin/env python3
"""Collect the official records of a CVE for an Unknown-severity triage (doc 71). pdr: security-relevant

    python3 tools/security/severity_evidence.py CVE-2026-1234 --out security/candidates/evidence/<candidate>

Reads two fixed public addresses (CVE Program, NVD), without credentials and without following redirects, and writes
each answer byte for byte. Prints the `evidence` items for the triage entry and what the records say. It classifies
nothing and authorizes nothing: SG1 recomputes everything from the committed bytes. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.security.gate import unknown_severity as US  # noqa: E402


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None  # urllib raises HTTPError for the 3xx answer


def _open(req, timeout):
    return urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)


def collect(cve: str, opener=_open, now=lambda: dt.datetime.now(dt.UTC)) -> list[dict]:
    """[{cve, source, data, sha256, retrieved_at, says}] of both sources; any failure raises, nothing partial."""
    if not re.fullmatch(US._CVE.pattern.strip("^$"), cve):
        raise ValueError("not a CVE identifier")
    out = []
    for source, url in sorted(US.SOURCES.items()):
        req = urllib.request.Request(url.format(cve=cve), headers={"User-Agent": "pdr-security-gate", "Accept": "application/json"})
        with opener(req, timeout=60) as r:
            if r.status != 200:
                raise OSError(f"{source}: HTTP {r.status}")
            data = r.read(US.MAX_BYTES + 1)
        try:
            says = US.READERS[source](data, cve)
            text = {"severities": says["severities"], "exploited": says["exploited"], "cvss_v2_only": says["v2_only"]}
        except US.Refused as e:
            if e.code == "unknown_severity_evidence_invalid":
                raise
            text = {"inconclusive": e.detail}
        out.append({"cve": cve, "source": source, "data": data, "sha256": hashlib.sha256(data).hexdigest(),
                    "retrieved_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"), "says": text})
    return out


def main(argv=None, **kw) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cve")
    ap.add_argument("--out", required=True, help="repository path under " + US.EVIDENCE_DIR)
    a = ap.parse_args(argv)
    names = {s: f"{a.out.rstrip('/')}/{a.cve}.{s}.json" for s in US.SOURCES}
    if not all(US._PATH.match(n) for n in names.values()):
        ap.error(f"--out must be {US.EVIDENCE_DIR}<candidate>")
    got = collect(a.cve, **kw)
    (ROOT / a.out).mkdir(parents=True, exist_ok=True)
    items = []
    for x in got:
        (ROOT / names[x["source"]]).write_bytes(x["data"])
        items.append({k: x[k] for k in ("cve", "source", "sha256", "retrieved_at")} | {"path": names[x["source"]]})
        print(f"{x['source']}: {json.dumps(x['says'], sort_keys=True)}", file=sys.stderr)
    print(json.dumps(items, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

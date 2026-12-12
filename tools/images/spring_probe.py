#!/usr/bin/env python3
"""Runtime negative probes for the two Spring MVC findings in HAPI (doc 33 §6.4, §6.5.1).

Runs against a HAPI container already listening on 127.0.0.1 (a local `pdrbench-` container,
synthetic/empty data). It checks that no request makes the server answer with an XSLT-rendered
view or a Server-Sent Events stream. These are negative probes: they show the preconditions are
absent for the requests tried, not that the code is unreachable by any request.

    spring_probe.py --base http://127.0.0.1:18080 --out probe.json
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request

PROBES = [
    ("metadata, Accept SSE", "/fhir/metadata", {"Accept": "text/event-stream"}),
    ("search, Accept SSE", "/fhir/Patient", {"Accept": "text/event-stream"}),
    ("root, Accept SSE", "/", {"Accept": "text/event-stream"}),
    ("unmapped path, Accept SSE", "/pdr-probe/stream", {"Accept": "text/event-stream"}),
    ("xsl view name", "/pdr-probe.xsl", {}),
    ("xslt view name", "/views/pdr-probe.xslt", {}),
    ("format xsl", "/fhir/Patient?_format=xsl", {}),
    ("format xslt", "/fhir/metadata?_format=application/xslt%2Bxml", {"Accept": "application/xslt+xml"}),
    ("path traversal to a view", "/fhir/..;/WEB-INF/views/x.xsl", {}),
    ("external entity url as view", "/fhir/metadata?view=http://127.0.0.1:1/x.xsl", {}),
    ("actuator mappings", "/actuator/mappings", {}),
    ("actuator beans", "/actuator/beans", {}),
]


def probe(base: str) -> list[dict]:
    out = []
    for name, path, headers in PROBES:
        req = urllib.request.Request(base + path, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, ctype, body = r.status, r.headers.get("Content-Type", ""), r.read(4096)
        except urllib.error.HTTPError as e:
            status, ctype, body = e.code, e.headers.get("Content-Type", ""), e.read(4096)
        except OSError as e:
            out.append({"probe": name, "path": path, "error": type(e).__name__})
            continue
        text = body.decode("utf-8", "replace").lower()
        sse = "text/event-stream" in ctype.lower() or text.startswith(("data:", "event:"))
        xslt = "xsl" in ctype.lower() or "<xsl:" in text or "xsltview" in text
        out.append({"probe": name, "path": path, "status": status, "content_type": ctype.split(";")[0],
                    "sse_stream": sse, "xslt_rendered": xslt})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not a.base.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise SystemExit("local targets only")
    res = probe(a.base.rstrip("/"))
    bad = [r for r in res if r.get("sse_stream") or r.get("xslt_rendered")]
    errors = [r for r in res if "error" in r]
    summary = {"probes": len(res), "any_sse_or_xslt": bool(bad), "inconclusive": len(errors)}
    with open(a.out, "w") as f:
        json.dump({"probes": res, **{k: v for k, v in summary.items() if k != "probes"}}, f, indent=1)
    print(json.dumps(summary))
    return 1 if bad else (2 if errors else 0)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Complementary scan analysis (A-24a §9, delivered decoupled in A-24a-R2; doc 43 §5).

Offline and standard library only. It never runs Docker, a scanner or any analysed binary: it reads
artifacts produced beforehand by the pinned scanners of tools/images/build_and_scan.py (Grype JSON,
SPDX SBOM, plain or .gz) and an independent inventory of compiled components, and reports facts.
It suppresses nothing and is not a gate: tools/images/gate.py and its policy are unchanged, and every
finding keeps the severity the scanner gave it (a missing or unrecognised one is Unknown).

    # baseline vs candidate image scans made with the same scanner and database
    python3 tools/security/scan_compare.py images --baseline-scan B.grype.json --candidate-scan C.grype.json \
        [--baseline-sbom B.spdx.json --candidate-sbom C.spdx.json] [--vendor-severity V.json] --out R.json

    # CycloneDX SBOM for compiled components that package catalogers cannot see (to be scanned by Grype)
    python3 tools/security/scan_compare.py sbom --inventory components.json --out components.cdx.json

    # findings of that SBOM scan, per compiled component, with the unidentified components listed
    python3 tools/security/scan_compare.py embedded --inventory components.json --scan components.grype.json \
        [--vendor-severity V.json] --out R.json

Inventory (schema pdr.embedded-components/1.0): {"schema", "artifacts": [{"name", "sha256",
"components": [{"name", "version" (null when unknown), "cpe" (null when unknown), "evidence"}]}]}.
Vendor severity file: {"CVE-…": {"severity": "Low|Medium|Moderate|High|Critical", "source": "..."}}.

Distinctions reported: findings by package match vs CPE match; compiled components; unidentified
components (never treated as clean); new and removed findings; applicability, always "not assessed"
here (applicability needs a separate, evidenced analysis); severity-source divergences (scanner vs
CVSS sources vs vendor). Absence of findings is never reported as absence of vulnerabilities.
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import sys
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
INVENTORY_SCHEMA = "pdr.embedded-components/1.0"
NOT_ASSESSED = "not assessed"
_VENDOR = {"critical": "Critical", "high": "High", "moderate": "Medium", "medium": "Medium", "low": "Low"}


def load(path: Path):
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return json.loads(data)


def cvss_bucket(score: float | None) -> str:
    if score is None:
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "Negligible"


def normalize(severity) -> str:
    """The scanner's label if it is one of SEVERITIES (any case); anything else, or nothing, is Unknown."""
    s = severity.strip().capitalize() if isinstance(severity, str) else ""
    return s if s in SEVERITIES else "Unknown"


def match_kind(m: dict) -> str:
    kinds = {d.get("type") for d in m.get("matchDetails", [])}
    if kinds and kinds <= {"cpe-match"}:
        return "cpe"
    if "cpe-match" in kinds:
        return "package+cpe"
    return "package"


def cvss_sources(m: dict) -> list[dict]:
    out, seen = [], set()
    for v in [m["vulnerability"], *m.get("relatedVulnerabilities", [])]:
        for c in v.get("cvss", []) or []:
            score = (c.get("metrics") or {}).get("baseScore")
            key = (c.get("source"), c.get("version"), score)
            if key not in seen:
                seen.add(key)
                out.append({"source": c.get("source"), "version": c.get("version"), "score": score, "bucket": cvss_bucket(score)})
    return out


def finding(m: dict, vendor: dict) -> dict:
    v, a = m["vulnerability"], m["artifact"]
    sev = normalize(v.get("severity"))
    sources = cvss_sources(m)
    vend = vendor.get(v["id"])
    vend_bucket = _VENDOR.get(str((vend or {}).get("severity", "")).lower())
    divergence = sorted({s["bucket"] for s in sources} | ({vend_bucket} if vend_bucket else set()) | {sev})
    return {"id": v["id"], "severity": sev, "package": a["name"], "version": a["version"], "type": a.get("type"),
            "match": match_kind(m), "fix_state": (v.get("fix") or {}).get("state"), "fix_versions": (v.get("fix") or {}).get("versions", []),
            "kev": bool(v.get("knownExploited")), "epss": max((e.get("epss", 0) for e in v.get("epss") or []), default=None),
            "cvss_sources": sources, "vendor_severity": vend, "severity_divergence": len(divergence) > 1,
            "applicability": NOT_ASSESSED}


def key(f: dict) -> tuple:
    return (f["id"], f["package"], f["version"], f["type"])


def by_severity(items) -> dict:
    c = collections.Counter(x["severity"] for x in items)
    return {s: c.get(s, 0) for s in SEVERITIES}


def summary(items: list[dict]) -> dict:
    return {"total": len(items), "by_severity": by_severity(items),
            "by_match": dict(sorted(collections.Counter(x["match"] for x in items).items())),
            "kev": sorted({x["id"] for x in items if x["kev"]}),
            "without_fix": by_severity([x for x in items if x["fix_state"] != "fixed"]),
            "severity_divergences": sorted({x["id"] for x in items if x["severity_divergence"]}),
            "critical": sorted(x["id"] for x in items if x["severity"] == "Critical")}


def findings(scan: dict, vendor: dict) -> dict:
    """One finding per key. When the scanner repeats a key, the worst severity and a known exploitation are kept."""
    out: dict = {}
    for f in (finding(m, vendor) for m in scan.get("matches", [])):
        old = out.get(key(f))
        if old is not None:
            worst = min(old, f, key=lambda x: SEVERITIES.index(x["severity"]))
            f = dict(worst, kev=old["kev"] or f["kev"])
        out[key(f)] = f
    return out


def db_identity(scan: dict) -> dict:
    d = scan.get("descriptor") or {}
    st = (d.get("db") or {}).get("status") or {}
    return {"scanner": d.get("name"), "version": d.get("version"),
            "db": {k: st.get(k) for k in ("built", "schemaVersion", "from") if k in st} or None}


def packages(spdx: dict) -> set:
    return {(p.get("name"), p.get("versionInfo")) for p in spdx.get("packages", []) if p.get("SPDXID") != "SPDXRef-DocumentRoot"}


def compare_images(base: dict, cand: dict, vendor: dict, base_sbom=None, cand_sbom=None) -> dict:
    b, c = findings(base, vendor), findings(cand, vendor)
    new = [c[k] for k in sorted(set(c) - set(b))]
    removed = [b[k] for k in sorted(set(b) - set(c))]
    res = {"schema": "pdr.scan-compare/2.0", "scanners": {"baseline": db_identity(base), "candidate": db_identity(cand)},
           "same_scanner_and_db": db_identity(base) == db_identity(cand),
           "baseline": summary(list(b.values())), "candidate": summary(list(c.values())),
           "new_in_candidate": summary(new) | {"findings": new}, "removed_in_candidate": summary(removed) | {"findings": removed},
           "unchanged": len(set(b) & set(c)),
           "note": "package catalogers do not see components compiled into binaries; see the `embedded` report"}
    if base_sbom is not None and cand_sbom is not None:
        pb, pc = packages(base_sbom), packages(cand_sbom)
        res["packages"] = {"added": sorted(f"{n}@{v}" for n, v in pc - pb), "removed": sorted(f"{n}@{v}" for n, v in pb - pc)}
    return res


def check_inventory(inv: dict) -> None:
    if inv.get("schema") != INVENTORY_SCHEMA:
        raise ValueError(f"inventory schema must be {INVENTORY_SCHEMA}")
    for a in inv.get("artifacts", []):
        if not a.get("name") or not isinstance(a.get("components"), list):
            raise ValueError("each artifact needs a name and a components list")
        for c in a["components"]:
            if not c.get("name") or "version" not in c or "cpe" not in c:
                raise ValueError(f"{a['name']}: each component needs name, version and cpe (null when unknown)")


def unidentified(inv: dict) -> list[dict]:
    return [{"artifact": a["name"], "component": c["name"], "missing": [k for k in ("version", "cpe") if not c.get(k)],
             "evidence": c.get("evidence")} for a in inv["artifacts"] for c in a["components"] if not c.get("version") or not c.get("cpe")]


def cyclonedx(inv: dict) -> dict:
    """Only identified components become SBOM entries; unidentified ones are listed, never dropped silently."""
    check_inventory(inv)
    comps = []
    for a in inv["artifacts"]:
        for c in a["components"]:
            if c.get("version") and c.get("cpe"):
                comps.append({"type": "library", "name": c["name"], "version": c["version"], "cpe": c["cpe"],
                              "properties": [{"name": "pdr:compiled_into", "value": a["name"]},
                                             {"name": "pdr:artifact_sha256", "value": a.get("sha256") or ""}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "pdr-compiled-components", "version": "1"},
                         "properties": [{"name": "pdr:unidentified", "value": json.dumps(unidentified(inv), sort_keys=True)}]},
            "components": comps}


def embedded(inv: dict, scan: dict, vendor: dict) -> dict:
    check_inventory(inv)
    fs = list(findings(scan, vendor).values())
    per = {}
    for a in inv["artifacts"]:
        names = {(c["name"], c.get("version")) for c in a["components"] if c.get("version") and c.get("cpe")}
        mine = [f for f in fs if (f["package"], f["version"]) in names]
        per[a["name"]] = {"sha256": a.get("sha256"), "components": [f"{n}@{v}" for n, v in sorted(names)], **summary(mine)}
    return {"schema": "pdr.embedded-scan/1.0", "scanner": db_identity(scan), "all": summary(fs), "per_artifact": per,
            "unidentified": unidentified(inv), "findings": sorted(fs, key=lambda x: (SEVERITIES.index(x["severity"]), x["id"])),
            "note": "CPE matching on versions read from binaries; components without version or CPE are unidentified, not clean; "
                    "applicability is not assessed here; a missing finding is not proof of absence"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("images")
    i.add_argument("--baseline-scan", type=Path, required=True)
    i.add_argument("--candidate-scan", type=Path, required=True)
    i.add_argument("--baseline-sbom", type=Path)
    i.add_argument("--candidate-sbom", type=Path)
    s = sub.add_parser("sbom")
    s.add_argument("--inventory", type=Path, required=True)
    e = sub.add_parser("embedded")
    e.add_argument("--inventory", type=Path, required=True)
    e.add_argument("--scan", type=Path, required=True)
    for p in (i, e):
        p.add_argument("--vendor-severity", type=Path)
    for p in (i, s, e):
        p.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    vendor = load(a.vendor_severity) if getattr(a, "vendor_severity", None) else {}
    if a.cmd == "images":
        res = compare_images(load(a.baseline_scan), load(a.candidate_scan), vendor,
                             load(a.baseline_sbom) if a.baseline_sbom else None, load(a.candidate_sbom) if a.candidate_sbom else None)
        brief = {"same_scanner_and_db": res["same_scanner_and_db"], "baseline": res["baseline"]["by_severity"],
                 "candidate": res["candidate"]["by_severity"], "new": res["new_in_candidate"]["by_severity"],
                 "removed": res["removed_in_candidate"]["by_severity"]}
    elif a.cmd == "sbom":
        res = cyclonedx(load(a.inventory))
        brief = {"components": len(res["components"]), "unidentified": len(unidentified(load(a.inventory)))}
    else:
        res = embedded(load(a.inventory), load(a.scan), vendor)
        brief = {"all": res["all"]["by_severity"], "unidentified": len(res["unidentified"]),
                 "severity_divergences": len(res["all"]["severity_divergences"])}
    a.out.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(brief, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

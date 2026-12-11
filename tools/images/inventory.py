#!/usr/bin/env python3
"""Deduplicated vulnerability inventory and derived-vs-base comparison (A-09 §6.1, §6.7; doc 27).

    tools/images/inventory.py --evidence docs/evidence/v0.3.0/images [--triage tools/images/triage.json]

Reads the Grype results (`scan/<image>.grype.json.gz`) and SBOMs (`sbom/<image>.spdx.json.gz`)
written by build_and_scan.py, and writes `vulnerability-inventory.json`:

- one entry per (vulnerability id, package, version, package type), with every image it appears
  in: the sum of per-image counts is **not** a count of distinct vulnerabilities;
- Critical and High in full; Medium and lower counted;
- per entry: fixed versions and fix state, severity and the namespace that rated it, CVSS where
  given, EPSS and CISA KEV as Grype reports them, ecosystem (OS, Python, Java, Go binary, other),
  location (which file or jar carries it), dependency kind (base OS package, upstream Python
  requirement, transitive Python, embedded in a jar, compiled into a binary), origin (inherited
  from the base image or added by the image), runtime exposure from the image class
  (policy.json), and the triage fields (applicability, mitigation, status, evidence) from
  `triage.json` — "untriaged" when absent, never silently "not applicable".

Also a package diff of every derived image against its base (added, removed, changed).
Offline; no network.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FULL = ("Critical", "High")


def _load_gz(p: Path) -> dict:
    with gzip.open(p, "rt") as f:
        return json.load(f)


def ecosystem(t: str) -> str:
    return {"deb": "os", "apk": "os", "rpm": "os", "python": "python", "java-archive": "java",
            "go-module": "go-binary", "binary": "binary"}.get(t, t or "other")


def dependency_kind(t: str, name: str, location: str, upstream_reqs: set[str]) -> str:
    if t in ("deb", "apk", "rpm"):
        return "OS package (base image or apt in the Dockerfile)"
    if t == "python":
        return "direct: upstream requirements.txt" if name.lower() in upstream_reqs else "transitive Python dependency"
    if t == "java-archive":
        if not location:
            return "Java library inside the image (path not carried by the SBOM scan; component in triage)"
        return f"embedded in {location}" if ".jar:" in location or location.count(".jar") > 1 or ".war" in location \
            else f"Java archive {location}"
    if t == "go-module":
        return f"compiled into {location}" if location else "Go standard library compiled into a binary (component in triage)"
    return "other"


def upstream_requirements() -> set[str]:
    p = Path.home() / ".cache" / "pdrgcp-images" / "upstream-export" / "requirements.txt"
    if not p.exists():
        return set()
    out = set()
    for line in p.read_text().splitlines():
        m = re.match(r"\s*([A-Za-z0-9_.\-]+)", line)
        if m and not line.strip().startswith("#"):
            out.add(m.group(1).lower().replace("_", "-"))
    return out


def sbom_packages(p: Path) -> dict[str, str]:
    doc = _load_gz(p)
    out = {}
    for pk in doc.get("packages", []):
        if pk.get("SPDXID") == "SPDXRef-DocumentRoot":
            continue
        purl = next((r["referenceLocator"] for r in pk.get("externalRefs", []) if r.get("referenceType") == "purl"), "")
        key = purl.split("@", 1)[0] if purl else f"other/{pk.get('name')}"
        if key.startswith("pkg:oci/"):
            continue  # the scanned archive itself, not a package
        out[key] = pk.get("versionInfo") or ""
    return out


def build(evidence: Path, triage: dict, policy: dict) -> dict:
    summary = json.loads((evidence / "images-summary.json").read_text())
    images = {i["name"]: i for i in summary["images"]}
    reqs = upstream_requirements()
    entries: dict[tuple, dict] = {}
    per_image = defaultdict(Counter)
    db = None
    for name in images:
        f = evidence / "scan" / f"{name}.grype.json.gz"
        if not f.exists():
            raise SystemExit(f"missing {f}: run build_and_scan.py first")
        g = _load_gz(f)
        st = (g.get("descriptor", {}).get("db") or {}).get("status") or {}
        db = db or {"built": st.get("built"), "schema": st.get("schemaVersion"),
                    "checksum": (st.get("from") or "").rpartition("checksum=")[2].replace("%3A", ":") or None}
        seen = set()
        for m in g.get("matches", []):
            v, a = m["vulnerability"], m["artifact"]
            sev = v.get("severity", "Unknown")
            key = (v["id"], a["name"], a["version"], a.get("type"))
            if key in seen:
                continue
            seen.add(key)
            per_image[name][sev] += 1
            if sev not in FULL:
                continue
            loc = next((x.get("path") for x in a.get("locations") or [] if x.get("path")), "")
            e = entries.get(key)
            if e is None:
                fix = v.get("fix") or {}
                cvss = [{"source": c.get("source"), "score": (c.get("metrics") or {}).get("baseScore"),
                         "version": c.get("version")} for c in v.get("cvss") or []][:3]
                ep = (v.get("epss") or [{}])[0]
                e = entries[key] = {
                    "id": v["id"], "aliases": sorted({r["id"] for r in m.get("relatedVulnerabilities") or []} - {v["id"]}),
                    "package": a["name"], "version": a["version"], "type": a.get("type"),
                    "ecosystem": ecosystem(a.get("type")), "severity": sev,
                    "severity_source": v.get("namespace"), "cvss": cvss,
                    "fix_state": fix.get("state"), "fixed_in": fix.get("versions") or [],
                    "epss": ep.get("epss"), "epss_percentile": ep.get("percentile"),
                    "known_exploited": bool(v.get("knownExploited")),
                    "location": loc, "dependency": dependency_kind(a.get("type"), a["name"], loc, reqs),
                    "images": [], "origin": {}, "exposure": {}}
            e["images"].append(name)
    # origin: present in the base image's results → inherited
    by_image_keys = defaultdict(set)
    for key, e in entries.items():
        for i in e["images"]:
            by_image_keys[i].add(key)
    for key, e in entries.items():
        for i in sorted(e["images"]):
            base = images[i].get("derived_from")
            e["origin"][i] = f"inherited from {base}" if base and key in by_image_keys.get(base, ()) else \
                ("upstream image as published" if not base else "added by this image")
            classes = policy["images"].get(i, {}).get("classes", [])
            e["exposure"][i] = ("runtime" if "runtime" in classes else "data generation (isolated)"
                                if "data_generation" in classes else "reference only (not deployed as is)")
        e["images"].sort()
        t = triage.get(f"{e['id']}|{e['package']}") or triage.get(e["id"]) or {}
        e["triage"] = {"applicability": t.get("applicability", "untriaged"),
                       "mitigation": t.get("mitigation", "none yet"),
                       "status": t.get("status", "open (visible)"),
                       "component": t.get("component"), "evidence": t.get("evidence")}
    items = sorted(entries.values(), key=lambda e: (["Critical", "High"].index(e["severity"]), e["package"], e["id"]))
    lower_counts = Counter()
    for name in images:
        for sev, n in per_image[name].items():
            if sev not in FULL:
                lower_counts[sev] += n
    return {
        "schema_version": 1, "class": "measured (scanner output) + triage (analysis)",
        "grype_db": db, "tools": summary["tools"], "upstream_commit": summary["upstream"]["commit"],
        "note": "Entries are deduplicated across images: one entry per (id, package, version, type). Per-image counts below are occurrences, not distinct vulnerabilities.",
        "distinct": {s: sum(1 for e in items if e["severity"] == s) for s in FULL},
        "distinct_ids": {s: len({e["id"] for e in items if e["severity"] == s}) for s in FULL},
        "occurrences_per_image": {i: dict(per_image[i]) for i in sorted(per_image)},
        "lower_severities_occurrences": dict(lower_counts),
        "known_exploited": sorted({f"{e['id']} {e['package']}" for e in items if e["known_exploited"]}),
        "entries": items,
        "derived_vs_base": diff_images(evidence, images),
    }


def diff_images(evidence: Path, images: dict) -> dict:
    out = {}
    for name, i in images.items():
        base = i.get("derived_from")
        if not base or base not in images:
            continue
        a = sbom_packages(evidence / images[base]["sbom"])
        b = sbom_packages(evidence / i["sbom"])
        added = sorted(k for k in b if k not in a)
        removed = sorted(k for k in a if k not in b)
        changed = sorted(f"{k} {a[k]} -> {b[k]}" for k in a.keys() & b.keys() if a[k] != b[k])
        out[name] = {"base": base, "base_digest": images[base].get("image_id"), "digest": i.get("image_id"),
                     "packages_base": len(a), "packages": len(b), "added": len(added), "removed": len(removed),
                     "changed": len(changed), "added_sample": added[:40], "removed_sample": removed[:20],
                     "changed_list": changed[:40]}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", type=Path, required=True)
    ap.add_argument("--triage", type=Path, default=REPO / "tools" / "images" / "triage.json")
    ap.add_argument("--policy", type=Path, default=REPO / "tools" / "images" / "policy.json")
    a = ap.parse_args(argv)
    triage = json.loads(a.triage.read_text()) if a.triage.exists() else {}
    triage = {k: v for k, v in triage.items() if not k.startswith("_")}
    inv = build(a.evidence, triage, json.loads(a.policy.read_text()))
    (a.evidence / "vulnerability-inventory.json").write_text(json.dumps(inv, indent=1, sort_keys=True) + "\n")
    print(json.dumps({"distinct": inv["distinct"], "distinct_ids": inv["distinct_ids"],
                      "known_exploited": inv["known_exploited"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

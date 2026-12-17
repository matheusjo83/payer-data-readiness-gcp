"""Security metrics with explicit deduplication levels (A-24a-R3 §14). pdr: security-relevant

Never one number for everything:
- unique CVEs: distinct vulnerability ids;
- component/CVE pairs: distinct (component name, component version, id);
- occurrences per artifact: distinct (artifact, component name, component version, id): the same
  vulnerable library compiled into two extensions counts twice here and once in the pairs;
- identified / unidentified components and scanner coverage (identified relevant components submitted
  to the scanner over all relevant inventoried components);
- severity by source (scanner, each CVSS source, vendor), KEV, new and removed, applicability unknown.
A-24a example: 18 unique Critical CVEs, 18 pairs, 23 occurrences (OpenSSL 3.6.0's 5 in two extensions).
"""

from __future__ import annotations

import collections


def _components(inventory: dict):
    for a in inventory.get("artifacts", []):
        for c in a.get("components", []):
            yield a["name"], c


def occurrences(inventory: dict, findings: list[dict]) -> list[tuple]:
    """(artifact, component, version, id, severity) for every finding of a component inside an artifact."""
    by_comp = collections.defaultdict(list)
    for f in findings:
        by_comp[(f["package"], f["version"])].append(f)
    out = set()
    for art, c in _components(inventory):
        if c.get("version") and c.get("cpe"):
            for f in by_comp.get((c["name"], c["version"]), []):
                out.add((art, c["name"], c["version"], f["id"], f["severity"]))
    return sorted(out)


def summarize(inventory: dict, findings: list[dict], *, new: list[dict] | None = None, removed: list[dict] | None = None) -> dict:
    occ = occurrences(inventory, findings)
    sev_levels = sorted({f["severity"] for f in findings} | {"Critical", "High"})

    def by_sev(rows, key):
        return {s: len({key(r) for r in rows if r[-1] == s}) for s in sev_levels}

    rows = [(f["package"], f["version"], f["id"], f["severity"]) for f in findings]
    comps = list(_components(inventory))
    relevant = [c for _, c in comps if c.get("relevant", True)]
    identified = [c for c in relevant if c.get("version") and c.get("cpe")]
    sources = collections.Counter()
    for f in findings:
        for s in f.get("cvss_sources", []):
            sources[(s.get("source"), s.get("bucket"))] += 1
        if f.get("vendor_severity"):
            sources[("vendor", f["vendor_severity"].get("severity"))] += 1
    return {
        "unique_cves": {"total": len({f["id"] for f in findings}), "by_severity": by_sev(rows, lambda r: r[2])},
        "component_cve_pairs": {"total": len({(r[0], r[1], r[2]) for r in rows}), "by_severity": by_sev(rows, lambda r: (r[0], r[1], r[2]))},
        "occurrences_per_artifact": {"total": len(occ), "by_severity": by_sev(occ, lambda r: r[:4]),
                                     "by_artifact": dict(collections.Counter(r[0] for r in occ))},
        "components": {"inventoried": len(comps), "relevant": len(relevant), "identified": len(identified),
                       "unidentified": len(relevant) - len(identified)},
        "scanner_coverage": {"identified_relevant_submitted": len(identified), "relevant": len(relevant),
                             "ratio_basis_points": len(identified) * 10000 // len(relevant) if relevant else None,
                             "note": "coverage of what was submitted to the scanner; not proof of absence of other components"},
        "severity_by_source": {f"{s}|{b}": n for (s, b), n in sorted(sources.items(), key=lambda x: (str(x[0][0]), str(x[0][1])))},
        "kev": sorted({f["id"] for f in findings if f.get("kev")}),
        "new": len(new or []), "removed": len(removed or []),
        "applicability_unknown": len({f["id"] for f in findings if f.get("applicability", "not assessed") == "not assessed"}),
    }

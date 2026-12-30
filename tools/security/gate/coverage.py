"""Proof that the scanner has data for each component it was asked about (1.17.0, doc 105). pdr: security-relevant

A scanner answers a product it does not know with the same silence as a product without flaws. So SG1 asks the same scanner, with the
same database, about a **canary** of each identity in the inventory: a version known to be affected, and the CVE that must come back.

- the canary comes back: the scanner has data for that identity, and its silence about the candidate's version means something;
- it does not, or there is no canary for the identity: **refused** (`coverage_not_demonstrated`). No data is not absence of flaws;
- a component of the very version of a canary, without that CVE in its own scan: refused (`coverage_contradicted`).

A component cleared by the positive control of contract 1.3 (`supplementary`) needs no canary: that is the same proof, from another source.
Files of system packages are left to the conventional scan, which must have recognised the image's distribution.

`CANARIES` has only answers this scanner was seen to give in stored scans (docs/evidence/gate-inventory/canaries.json). `grpc:grpc` is not
there on purpose: what comes back for it is about the Go library. A canary shows that there is data for a product, not that every flaw of
the product is in it. Findings of canaries are never findings of the candidate.
"""

from __future__ import annotations

from tools.security import scan_compare as SC
from tools.security.gate import observe as OBS
from tools.security.gate.contract import reason

CANARIES = {  # vendor:product -> (affected version, CVE that must come back)
    "arm:mbed_tls": ("3.6.4", "CVE-2025-54764"),
    "google:brotli": ("1.1.0", "CVE-2026-111497"),
    "haxx:curl": ("8.17.0", "CVE-2025-14017"),
    "libexpat_project:libexpat": ("2.11.0", "CVE-2026-137992"),
    "openssl:openssl": ("3.6.0", "CVE-2025-15467"),
    "postgresql:postgresql": ("18.3", "CVE-2026-116304"),
    "sqlite:sqlite": ("3.54.1", "CVE-2026-119586"),
    "trustedfirmware:mbed_tls": ("3.6.4", "CVE-2026-25833"),
    "xmlsoft:libxml2": ("2.15.4", "CVE-2026-137074"),
    "zlib:zlib": ("1.3.1", "CVE-2026-27171"),
}


def _components(inventory: dict):
    """(key, component, vendor:product) of every component the scanner is asked about, whatever `relevant` says."""
    for a in inventory["artifacts"]:
        for c in a["components"]:
            if c.get("version") and c.get("cpe"):
                yield f"{a['name']}::{c['name']}", c, (OBS.identity(c["cpe"]) or (None,))[0]


def _name(identity: str) -> str:
    return "canary-" + identity.replace(":", "-")


def sbom(inventory: dict) -> dict:
    """The canaries of the identities of `inventory`, in the same form as the compiled components."""
    ids = sorted({i for _, _, i in _components(inventory) if i in CANARIES})
    return SC.cyclonedx({"schema": SC.INVENTORY_SCHEMA, "artifacts": [{"name": "canaries", "sha256": None, "components": [
        {"name": _name(i), "version": CANARIES[i][0], "cpe": f"cpe:2.3:a:{i}:{CANARIES[i][0]}:*:*:*:*:*:*:*", "evidence": "canary"} for i in ids]}]})


def _answers(scan: dict | None, name: str, version: str, cve: str) -> bool:
    return any((m["artifact"]["name"], m["artifact"]["version"]) == (name, version) and
               cve in {m["vulnerability"]["id"], *(r.get("id") for r in m.get("relatedVulnerabilities") or [])} for m in (scan or {}).get("matches", []))


def evaluate(inventory: dict, results: dict, *, proven_by_source: set, obs: dict | None) -> tuple[list[dict], dict]:
    """(reasons, evidence)."""
    rs, shown, asked = [], set(), 0
    for key, c, i in _components(inventory):
        where = f"{c['name']} in {key.split('::')[0]}"
        asked += 1
        if key in proven_by_source:
            continue
        if i not in CANARIES:
            rs.append(reason("coverage_not_demonstrated", f"{where}: no known answer of the scanner for this product"))
            continue
        version, cve = CANARIES[i]
        if not _answers(results.get("coverage"), _name(i), version, cve):
            rs.append(reason("coverage_not_demonstrated", f"{where}: the scanner did not return {cve} for {i} {version}"))
        elif c["version"] == version and not _answers(results.get("compiled"), c["name"], version, cve):
            rs.append(reason("coverage_contradicted", f"{where}: {cve} came back for the canary and not for the component"))
        else:
            shown.add(i)
    distro = ((results.get("conventional") or {}).get("distro") or {}).get("name")
    if (obs or {}).get("system_files") and (not obs.get("system_id") or distro != obs["system_id"]):
        rs.append(reason("coverage_not_demonstrated", "system packages: the conventional scan did not recognise the distribution of the image"))
    return rs, {"components": asked, "by_canary": sorted(shown), "by_source": len(proven_by_source), "distribution": distro}

"""SG1: static inspection before any build that could execute the artifact. pdr: security-relevant

Inputs: the compiled-component inventory of the artifacts (`pdr.embedded-components/1.0`, written from
strings, symbol tables and official build manifests, never from execution), the scan records of the
conventional and the compiled-component scans (`pdr.scan-record/1.0` plus the scanner JSON), an optional
baseline scan (to find new Highs), the High triage file and the policy. Reuses
tools/security/scan_compare.py for findings, matches and severity sources.

Distinguishes: identified, partially identified and unknown components; complete scan, incomplete scan
(target is not exactly the inventory SBOM, database identity missing) and scanner failure (exit code,
missing or altered result). Blocks on: unknown or partial relevant components, any scan missing,
incomplete or failed, database invalid or older than the policy window at scan time, any Critical, any
KEV, any new High without a triage entry, any finding of unknown severity without an individual evaluation from
official records (`unknown_severity`, doc 71), any exception present in the image policy. A version match is
not treated as proof of exploitation, and the absence of reachability is not treated as remediation:
neither changes a verdict here.

Subject (A24A-SIGN.R R1): the result records exactly what was evaluated, so SG4 can bind the record to one
authorization and refuse it for any other artifact: `evidence.subject.artifacts_sha256` (the sorted SHA-256 of
every inventory artifact, `null` when any is missing or malformed), and per scan the target type and SHA-256 and the result
hash. Target types: `compiled_sbom` (compiled scan: the canonical CycloneDX of the inventory, always) and, for the
conventional scan, exactly one of `sbom` (the SBOM file the authorization signs) or `image_config` (the config
digest of the authorized image). Any other or missing type is recorded as given and refused by SG4; it does not
change this stage's verdict.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json

from tools.security import scan_compare as SC
from tools.security.gate import supplementary as SUP
from tools.security.gate import metrics as M
from tools.security.gate import unknown_severity as US
from tools.security.gate.contract import canonical, fail_closed, reason, result

SCAN_SCHEMA = "pdr.scan-record/1.0"
CONVENTIONAL_TARGET_TYPES = ("sbom", "image_config")


def parse_time(s: str) -> dt.datetime:
    t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if t.tzinfo is None:
        raise ValueError("timestamp without timezone")
    return t


def classify_inventory(inv: dict) -> dict:
    out = {"identified": [], "partial": [], "unknown": []}
    for a in inv.get("artifacts", []):
        for c in a.get("components", []):
            key = f"{a['name']}::{c['name']}"
            has_v, has_c = bool(c.get("version")), bool(c.get("cpe"))
            cls = "identified" if has_v and has_c else ("partial" if has_v or has_c else "unknown")
            if cls == "identified" and c.get("cpe_status") is not None:
                # 1.3: an inferred CPE is a query key, not an identity; only a supplementary record upgrades it (check()).
                cls = "partial"
            out[cls].append({"component": key, "relevant": c.get("relevant", True)})
    return out


def sbom_sha256(inv: dict) -> str:
    return hashlib.sha256(canonical(SC.cyclonedx(inv))).hexdigest()


def check_scan(kind: str, rec: dict | None, data: dict | None, *, expected_target: str, p: dict, now: dt.datetime) -> list[dict]:
    if not rec:
        return [reason("scan_missing", kind)]
    rs = []
    if rec.get("schema") != SCAN_SCHEMA or rec.get("kind") != kind:
        rs.append(reason("scan_record_invalid", kind))
    if rec.get("exit_code") != 0 or data is None:
        return rs + [reason("scanner_failure", kind)]
    if rec.get("result_sha256") != hashlib.sha256(canonical(data)).hexdigest():
        rs.append(reason("scan_result_altered", kind))
    if (rec.get("target") or {}).get("sha256") != expected_target:
        rs.append(reason("scan_incomplete", f"{kind}: target is not the evaluated SBOM/image"))
    db = rec.get("db") or {}
    if any(not db.get(k) for k in p["vulnerability_db"]["require_identity"]) or db.get("valid") is not True:
        rs.append(reason("db_invalid", kind))
    else:
        age = (parse_time(rec["scanned_at"]) - parse_time(db["built"])).total_seconds() / 3600
        if age < 0 or age > p["vulnerability_db"]["max_age_hours_at_approval"]:
            rs.append(reason("db_outdated", f"{kind}: {age:.1f} h at scan time"))
        if parse_time(rec["scanned_at"]) > now + dt.timedelta(minutes=5):
            rs.append(reason("scan_time_in_future", kind))
    return rs


@fail_closed("SG1")
def check(subject: str, *, inventory: dict, scans: dict, results: dict, pol: dict, triage: dict, image_policy: dict,
          conventional_target: str, conventional_target_type: str | None = None, baseline: dict | None = None,
          vendor: dict | None = None, now: dt.datetime | None = None, supplementary: dict | None = None,
          triage_evidence: dict | None = None) -> dict:
    """`triage_evidence`: path -> bytes of the official records the Unknown entries of `triage` name.
    `supplementary` (contract 1.3): {"<artifact>::<component>": record bytes} from `supplementary.scan` for the
    components whose CPE is only inferred; every record must belong to such a component."""
    p = pol["policy"]
    now = now or dt.datetime.now(dt.UTC)
    SC.check_inventory(inventory)
    rs: list[dict] = []
    inv = classify_inventory(inventory)
    supplementary = supplementary or {}
    inferred = {f"{a['name']}::{c['name']}": c for a in inventory.get("artifacts", []) for c in a.get("components", [])
                if c.get("cpe_status") is not None}
    for key in sorted(set(supplementary) - set(inferred)):
        rs.append(reason("supplementary_unexpected", key))
    for key, comp in sorted(inferred.items()):
        if comp.get("cpe_status") != "inferred":
            rs.append(reason("component_unidentified", f"{key}: cpe_status {comp.get('cpe_status')!r}"))
            continue
        ok, found = SUP.evaluate(supplementary.get(key), component_key=key, src=comp.get("source"), p=p, now=now, triage=triage)
        rs += [reason(code, detail) for code, detail in found]
        moved = [x for x in inv["partial"] if x["component"] == key]
        inv["partial"] = [x for x in inv["partial"] if x["component"] != key]
        if ok:
            inv["identified"] += moved
        else:  # never waived by `relevant: false`: an inventory cannot exempt its own inferred identity
            inv["partial"] += [dict(x, relevant=True) for x in moved]
    for c in inv["unknown"] + inv["partial"]:
        if c["relevant"]:
            rs.append(reason("component_unidentified", c["component"]))
    cdx_sha = sbom_sha256(inventory)
    rs += check_scan("compiled", scans.get("compiled"), results.get("compiled"), expected_target=cdx_sha, p=p, now=now)
    rs += check_scan("conventional", scans.get("conventional"), results.get("conventional"), expected_target=conventional_target, p=p, now=now)
    if image_policy.get("exceptions"):
        rs.append(reason("exception_present", "no exception is allowed by this gate"))
    findings: list[dict] = []
    compiled: list[dict] = []
    new: list[dict] = []
    removed: list[dict] = []
    if results.get("compiled") is not None:
        compiled = SC.embedded(inventory, results["compiled"], vendor or {})["findings"]
        findings += compiled
    if results.get("conventional") is not None:
        conv = SC.compare_images(baseline or {"matches": []}, results["conventional"], vendor or {})
        findings += list(SC.findings(results["conventional"], vendor or {}).values())
        new, removed = conv["new_in_candidate"]["findings"], conv["removed_in_candidate"]["findings"]
    block_sev = set(p["severity"]["block"])
    crit = sorted({f["id"] for f in findings if f["severity"] in block_sev})
    if crit:
        rs.append(reason("critical_present", f"{len(crit)} unique"))
    kev = sorted({f["id"] for f in findings if f.get("kev")})
    if kev:
        rs.append(reason("kev_present", f"{len(kev)} unique"))
    # compiled components have no baseline: every High found in them needs a triage entry
    untriaged = sorted({f["id"] for f in new + compiled if f["severity"] == "High"
                        and not any(k in triage and not US.is_entry(triage[k]) for k in (f"{f['id']}|{f['package']}", f["id"]))})
    if p["high"]["new_high_requires_triage"] and untriaged:
        rs.append(reason("high_not_evaluated", f"{len(untriaged)} unique"))
    # every finding of unknown severity, in any scan and whatever the baseline says: it was never classified
    unknown, unknown_ev = US.check([results.get("compiled"), results.get("conventional")], triage, triage_evidence or {},
                                   block=block_sev, now=now)
    rs += [reason(code, detail) for code, detail in unknown]
    ev = {"inventory": {k: len(v) for k, v in inv.items()}, "unidentified": [c["component"] for c in inv["unknown"] + inv["partial"]],
          "compiled_sbom_sha256": cdx_sha, "metrics": M.summarize(inventory, findings, new=new, removed=removed),
          "unknown_severity": unknown_ev,
          "scans": {k: {"scanner": (v or {}).get("scanner"), "db": (v or {}).get("db"), "scanned_at": (v or {}).get("scanned_at")}
                    for k, v in scans.items()},
          "subject": subject_binding(inventory, scans, compiled_target=cdx_sha, conventional_target=conventional_target,
                                     conventional_target_type=conventional_target_type, supplementary=supplementary)}
    limits = ["CPE and package matching on declared versions; applicability not assessed; a missing finding is not proof of absence"]
    return result("SG1", subject, reasons=rs, evidence=ev, policy=p, limits=limits)


def subject_binding(inventory: dict, scans: dict, *, compiled_target: str, conventional_target: str,
                    conventional_target_type: str | None, supplementary: dict | None = None) -> dict:
    """What this SG1 result is about (R1); SG4 compares it with the signed authorization."""
    arts = [a.get("sha256") for a in inventory.get("artifacts", [])]
    ok = all(isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h) for h in arts)
    return {"artifacts_sha256": sorted(set(arts)) if ok else None,
            "scans": {"compiled": {"target": {"type": "compiled_sbom", "sha256": compiled_target},
                                   "result_sha256": (scans.get("compiled") or {}).get("result_sha256")},
                      "conventional": {"target": {"type": conventional_target_type, "sha256": conventional_target},
                                       "result_sha256": (scans.get("conventional") or {}).get("result_sha256")}},
            "supplementary": sorted(SUP.sha256(b) for b in (supplementary or {}).values())}


def scan_record(kind: str, data: dict, *, target_sha256: str, scanned_at: str, exit_code: int = 0) -> dict:
    """Producer-side helper: the record that accompanies a scanner result."""
    d = (data.get("descriptor") or {})
    st = (d.get("db") or {}).get("status") or {}
    return {"schema": SCAN_SCHEMA, "kind": kind, "scanner": {"name": d.get("name"), "version": d.get("version")},
            "db": {"schemaVersion": st.get("schemaVersion"), "built": st.get("built"), "from": st.get("from"), "valid": st.get("valid")},
            "target": {"sha256": target_sha256}, "scanned_at": scanned_at, "exit_code": exit_code,
            "result_sha256": hashlib.sha256(canonical(data)).hexdigest()}


def load_json(path) -> dict:
    return json.loads(open(path, "rb").read())

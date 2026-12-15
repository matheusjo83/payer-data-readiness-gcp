"""SG4: verification of a **signed** authorization (A24A-SIGN.1; doc 46). pdr: security-relevant

Inputs: the record bytes (`pdr.signed-authorization/1.0`, canonical), its SSHSIG signature, the evidence
files of the decision, the trusted policy, the trust configuration (outside the clone; `trust.py`) and a
clock (`clock.py`). The verifier never signs and never trusts the record for time, signer keys, policy
pins or its own identity.

Checks, all fail closed (every reason is reported):
- trust root configured and enabled; policy from the trusted commit; approvals enabled in the policy;
- strict canonical record; requested kind equal to the record kind (`build` never authorizes
  `execution`, `execution` never `publication`; `cloud`, `budget`, `iam`, `campaign` are never
  authorizable); entry point inside the record's scope; single-use records refused (no trusted
  use-counter state exists: R6/§13);
- signer known, not revoked, inside its validity window; SSHSIG valid for the project namespace at the
  gate's time against the trust configuration's signers only;
- authorization ID not revoked (trust configuration or policy `revocations`), image not revoked;
- policy hash = record = a pinned, still valid policy hash; verifier hash (computed from the running
  verifier files) = record = a pinned verifier hash;
- evidence: every file present and equal to its signed hash (SBOM, both scans, provenance, SG1 result);
  scanner names/versions and DB identity equal to the record; the scans re-evaluated against the policy
  (Critical, KEV): a valid signature never overrides the policy; the SG1 result is `pass` under the same
  policy;
- time (R1, R5): issuance not in the future, DB built before issuance and at most the approval window
  old then; now before the **earliest** of: expiry, DB built + execution window, policy pin validity,
  signer validity; clock read twice, no backwards step or jump.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json

from tools.security import scan_compare as SC
from tools.security.gate import authorization as A
from tools.security.gate import clock as C
from tools.security.gate import trust as T
from tools.security.gate.contract import fail_closed, reason, result

EVIDENCE = {"sbom": "sbom_sha256", "conventional_scan": "conventional_scan_sha256", "compiled_scan": "compiled_scan_sha256",
            "provenance": "provenance_sha256", "sg1_result": "sg1_result_sha256"}


def _h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _evidence(r: dict, evidence: dict, pol: dict) -> list[dict]:
    rs = []
    ev = r["evidence"]
    for name, field in EVIDENCE.items():
        data = (evidence or {}).get(name)
        if data is None:
            rs.append(reason("evidence_missing", name))
        elif _h(data) != ev[field]:
            rs.append(reason("evidence_mismatch", name))
    if rs:
        return rs
    p = pol["policy"]
    for kind in ("conventional", "compiled"):
        scan = json.loads(evidence[f"{kind}_scan"])
        d = scan.get("descriptor") or {}
        st = (d.get("db") or {}).get("status") or {}
        if {"name": d.get("name"), "version": d.get("version")} != ev["scanners"][kind]:
            rs.append(reason("scanner_mismatch", kind))
        if (st.get("schemaVersion"), st.get("built"), st.get("from")) != (ev["db"]["schema_version"], ev["db"]["built"], ev["db"]["source"]):
            rs.append(reason("db_mismatch", kind))
        if st.get("valid") is not True:
            rs.append(reason("db_invalid", kind))
        fs = SC.findings(scan, {}).values()
        if any(f["severity"] in p["severity"]["block"] for f in fs) or (p["kev"] == "block" and any(f["kev"] for f in fs)):
            rs.append(reason("policy_violation", f"{kind}: Critical or KEV; a signature never overrides the policy"))
    sg1 = json.loads(evidence["sg1_result"])
    if sg1.get("stage") != "SG1" or sg1.get("status") != "pass" or sg1.get("reasons"):
        rs.append(reason("sg1_not_passed"))
    elif (sg1.get("policy") or {}).get("sha256") != pol["sha256"]:
        rs.append(reason("sg1_policy_mismatch"))
    return rs


@fail_closed("SG4")
def verify(subject: str, *, kind: str, entry_point: str, record: bytes | None, signature: bytes | None, evidence: dict | None,
           pol: dict, trust_cfg: dict | None, clock=None, runner=None, verifier_root=None) -> dict:
    clock = clock or C.SystemClock()
    now = C.read(clock)
    rs: list[dict] = []
    if kind not in A.KINDS:
        return result("SG4", subject, reasons=[reason("kind_not_authorizable", f"{kind}: security authorizations never cover it")])
    if not trust_cfg:
        rs.append(reason("trust_root_not_configured"))
    if not pol.get("trusted") or not pol.get("commit"):
        rs.append(reason("untrusted_origin", "policy not read from the trusted commit"))
    p = pol["policy"]
    if not p["approval"].get("enabled"):
        rs.append(reason("approvals_disabled"))
    if rs:
        return result("SG4", subject, reasons=rs, policy=p)
    if record is None or signature is None:
        return result("SG4", subject, reasons=[reason("approval_absent")], policy=p)
    try:
        r = A.parse(record)
    except A.AuthorizationError as e:
        return result("SG4", subject, reasons=[reason("record_malformed", str(e))], policy=p)
    if r["kind"] != kind:
        rs.append(reason("kind_mismatch", f"record {r['kind']}, requested {kind}"))
    if entry_point not in r["scope"]["entry_points"]:
        rs.append(reason("out_of_scope", entry_point))
    if not r["scope"]["reusable"] or r["scope"]["max_uses"] is not None:
        rs.append(reason("single_use_unsupported", "no trusted use-counter state; single-use authorizations stay blocked"))
    principal = r["signer"]["principal"]
    signers = [s for s in trust_cfg["signers"] if s["principal"] == principal]
    if not signers:
        rs.append(reason("unknown_signer"))
    elif all(s["revoked"] for s in signers):
        rs.append(reason("signer_revoked"))
    else:
        if not any(C.parse_utc(s["valid_after"]) <= now < C.parse_utc(s["valid_before"]) for s in signers if not s["revoked"]):
            rs.append(reason("signer_not_valid_now"))
        if not T.verify_signature(record, signature, principal=principal, cfg=trust_cfg, namespace=A.NAMESPACE, at=C.fmt_utc(now),
                                  **({"runner": runner} if runner else {})):
            rs.append(reason("bad_signature"))
    revoked = set(trust_cfg["revoked_authorizations"]) | set(p.get("revocations", {}).get("authorizations", []))
    if r["id"] in revoked:
        rs.append(reason("authorization_revoked"))
    if r["artifact"]["image_id"] in set(p.get("revocations", {}).get("images", [])):
        rs.append(reason("image_revoked"))
    pins = [x for x in trust_cfg["policy_pins"] if x["sha256"] == pol["sha256"]]
    if r["policy"]["sha256"] != pol["sha256"] or r["policy"]["version"] != p["version"]:
        rs.append(reason("policy_mismatch"))
    if not pins:
        rs.append(reason("policy_not_pinned"))
    vsha = T.verifier_sha256(verifier_root)
    if r["verifier"]["sha256"] != vsha or vsha not in {x["sha256"] for x in trust_cfg["verifier_pins"]}:
        rs.append(reason("verifier_divergent"))
    rs += _evidence(r, evidence or {}, pol)
    # time (R1, R5)
    issued, expires, built = C.parse_utc(r["issued_at"]), C.parse_utc(r["expires_at"]), C.parse_utc(r["evidence"]["db"]["built"])
    win_issue = dt.timedelta(hours=p["vulnerability_db"]["max_age_hours_at_approval"])
    win_exec = dt.timedelta(hours=p["vulnerability_db"].get("max_age_hours_at_execution", 24))
    if issued > now:
        rs.append(reason("issued_in_future"))
    if built > issued:
        rs.append(reason("db_after_issuance"))
    elif issued - built > win_issue:
        rs.append(reason("db_outdated_at_issuance"))
    if expires - issued > dt.timedelta(hours=p["approval"]["validity_hours"]):
        rs.append(reason("validity_exceeds_policy"))
    bounds = {"authorization": expires, "db": built + win_exec}
    if pins:
        bounds["policy_pin"] = min(C.parse_utc(x["valid_until"]) for x in pins)
    live = [s for s in signers if not s["revoked"]]
    if live:  # no live signer is already a block (unknown_signer / signer_revoked)
        bounds["signer"] = max(C.parse_utc(s["valid_before"]) for s in live)
    limit_name, limit = min(bounds.items(), key=lambda kv: kv[1])
    later = C.read(clock)
    if later < now or later - now > C.MAX_STEP:
        rs.append(reason("clock_inconsistent"))
    if max(now, later) >= limit:
        rs.append(reason("expired", f"bound: {limit_name}"))
    return result("SG4", subject, reasons=rs, policy=p,
                  evidence={"authorization_id": r["id"], "kind": r["kind"], "artifact": r["artifact"], "signer": principal,
                            "effective_until": C.fmt_utc(limit), "effective_bound": limit_name, "verifier_sha256": vsha},
                  limits=["host clock and trust configuration are trusted (doc 46 §2); single-use not supported"])

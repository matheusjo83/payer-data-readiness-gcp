"""SG4: verifiable approval of one exact image. Producer and verifier are separate. pdr: security-relevant

Producer (`produce`): binds an approval record `pdr.execution-approval/1.0` to the image ID, the policy
hash, the SG0-SG3 result hashes, the scan records, the database identity and the owner decision
reference; it computes `record_sha256` over the canonical record. It does not decide anything and its
output is not trusted by itself.

Verifier (`verify`): accepts a record only when it is read from the trusted commit (the protected
branch, `trusted.py`), never from the working tree or from the pull request under evaluation, so a pull
request cannot authorise itself by adding a record, and cannot change the policy that judges it (the
policy also comes from the trusted commit). It then checks: approvals enabled in the trusted policy;
the record's hash; the image ID; the policy hash equal to the trusted policy; every stage result
`pass` with a matching hash; database age at approval within the policy window; approval not
expired; the owner decision reference present in docs/05-approvals.md at the trusted commit.

What this does and does not prove (doc 45 §6):
- accidental-tamper protection and integrity: the record hash and the stage hashes;
- authenticity: **not proven**. A set of files and hashes in the repository proves only that they
  reached the protected branch; the ruleset requires a pull request and four checks but does not prove
  a human review or who wrote the record. Therefore `approval.enabled` is false in the policy and real
  execution authorisation stays blocked. Tests exercise the verifier with an injected trust root.
- human authorisation: only the owner's explicit decision in docs/05-approvals.md, by reference.
- local trust limits: whoever controls the local clone can rewrite `refs/remotes/origin/main`.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from tools.security.gate import trusted
from tools.security.gate.contract import digest, fail_closed, reason, result
from tools.security.gate.sg1_inspect import parse_time

SCHEMA = "pdr.execution-approval/1.0"
APPROVALS_DOC = "docs/05-approvals.md"


def _body(rec: dict) -> dict:
    return {k: v for k, v in rec.items() if k != "record_sha256"}


def produce(*, image_id: str, pol: dict, stages: dict, scans: dict, owner_decision: str, approved_at: str, sbom_sha256: str) -> dict:
    p = pol["policy"]
    rec = {"schema": SCHEMA, "image_id": image_id, "policy": {"version": p["version"], "sha256": pol["sha256"]},
           "stages": {k: {"status": v["status"], "sha256": digest(v)} for k, v in sorted(stages.items())},
           "scans": scans, "sbom_sha256": sbom_sha256, "owner_decision": owner_decision, "approved_at": approved_at,
           "expires_at": (parse_time(approved_at) + dt.timedelta(hours=p["approval"]["validity_hours"])).isoformat()}
    rec["record_sha256"] = digest(_body(rec))
    return rec


def record_path(p: dict, image_id: str) -> str:
    return f"{p['approval']['records_dir']}/{image_id.replace('sha256:', 'sha256-')}.json"


def _check_record(rec: dict, *, image_id: str, pol: dict, stages: dict | None, approvals_doc: str, now: dt.datetime) -> list[dict]:
    p = pol["policy"]
    rs: list[dict] = []
    if not isinstance(rec, dict) or rec.get("schema") != SCHEMA:
        return [reason("approval_invalid", "schema")]
    if rec.get("record_sha256") != digest(_body(rec)):
        rs.append(reason("approval_tampered"))
    if rec.get("image_id") != image_id:
        rs.append(reason("approval_for_other_image"))
    if (rec.get("policy") or {}).get("sha256") != pol["sha256"]:
        rs.append(reason("policy_mismatch"))
    want = {"SG0", "SG1", "SG2", "SG3"}
    got = rec.get("stages") or {}
    if set(got) != want or any(v.get("status") != "pass" for v in got.values()):
        rs.append(reason("stage_not_passed"))
    if stages is not None:
        for k in want:
            if k not in stages or digest(stages[k]) != (got.get(k) or {}).get("sha256"):
                rs.append(reason("stage_record_mismatch", k))
    approved = parse_time(rec["approved_at"])
    for kind, s in (rec.get("scans") or {}).items():
        built = (s.get("db") or {}).get("built")
        if not built:
            rs.append(reason("db_invalid", kind))
        elif (approved - parse_time(built)).total_seconds() / 3600 > p["vulnerability_db"]["max_age_hours_at_approval"]:
            rs.append(reason("db_outdated", kind))
    if set(rec.get("scans") or {}) != set(p["required_scans"]):
        rs.append(reason("scan_missing"))
    if not (approved <= now <= parse_time(rec["expires_at"])):
        rs.append(reason("approval_expired_or_future"))
    if parse_time(rec["expires_at"]) - approved > dt.timedelta(hours=p["approval"]["validity_hours"]):
        rs.append(reason("approval_validity_exceeds_policy"))
    dec = str(rec.get("owner_decision") or "")
    if not dec or f"| {dec} |" not in approvals_doc:
        rs.append(reason("owner_decision_not_found"))
    return rs


@fail_closed("SG4")
def verify(subject: str, *, image_id: str, pol: dict, stages: dict | None = None, repo: Path = trusted.REPO,
           now: dt.datetime | None = None, runner=None) -> dict:
    """`pol` must come from policy.load_trusted (same trusted commit is used for the record)."""
    now = now or dt.datetime.now(dt.UTC)
    if not pol.get("trusted") or not pol.get("commit"):
        return result("SG4", subject, reasons=[reason("untrusted_origin", "policy not read from the trusted commit")])
    p = pol["policy"]
    if not p["approval"].get("enabled"):
        return result("SG4", subject, reasons=[reason("approvals_disabled", p["approval"].get("disabled_reason", ""))], policy=p)
    kw = {"runner": runner} if runner else {}
    try:
        rec = trusted.read_json(record_path(p, image_id), pol["commit"], repo, **kw)
    except trusted.TrustError:
        return result("SG4", subject, reasons=[reason("approval_absent", "no record at the trusted commit")], policy=p)
    doc = trusted.read(APPROVALS_DOC, pol["commit"], repo, **kw).decode("utf-8", "replace")
    rs = _check_record(rec, image_id=image_id, pol=pol, stages=stages, approvals_doc=doc, now=now)
    return result("SG4", subject, reasons=rs, policy=p, evidence={"record_sha256": rec.get("record_sha256"), "trusted_commit": pol["commit"],
                                                                  "expires_at": rec.get("expires_at")},
                  limits=["integrity and trusted-branch origin only; authenticity of the producer not proven (doc 45 §6)"])

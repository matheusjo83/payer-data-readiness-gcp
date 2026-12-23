"""SG4: verification of a **signed** authorization (A24A-SIGN.1, A24A-SIGN.2; docs 46 and 48). pdr: security-relevant

Inputs: the record bytes (`pdr.signed-authorization/1.1`, canonical), its SSHSIG signature, the evidence files of
the decision (SBOM, both scans, provenance, and the result records of SG0-SG3), the policy, a `trust.Trust`
(configuration accepted together with its rollback state; `trust.py`, `rollback.py`) and a clock. The verifier
never signs and never trusts the record for time, signer keys, policy pins, stage outcomes or its own identity.

Checks, all fail closed (every reason is reported):
- trust loaded through a loader (rollback checked); policy trusted **and** equal to the single policy pin of the
  trust configuration (a policy merged on origin/main is not enough); approvals enabled in that policy;
- strict canonical record; kind and entry point; single-use refused (no trusted counter);
- signer known, key not revoked, inside its validity window; SSHSIG valid (pinned ssh-keygen, `trust.py`);
- authorization, image and signer-key revocations from the trust configuration and the policy;
- verifier identity (bundle hash of the running code) = record = the single verifier pin;
- on a runner, the modules that produced the evidence and the workflow are the ones that bundle pins (`producers.py`, doc 80);
- evidence files equal to their signed hashes; scans re-evaluated (Critical, KEV): a signature never overrides
  the policy;
- **stages (B1)**: for each of SG0-SG3 the record says `pass` with result hashes, or `not_applicable` with a
  justification. `pass`: the supplied records must be exactly those hashes (`stage_record_mismatch` on a missing,
  extra, replaced or altered record), each must be that stage, `pass` with no reason (`stage_not_passed`), under
  this policy (`stage_policy_mismatch`) and about this artifact (`stage_subject_mismatch`, A24A-SIGN.R R1, doc 55:
  SG0 the hash of a gated component, with coverage of every gated component; SG1 the exact set of component
  hashes, the compiled scan of its own compiled SBOM and the conventional scan of the signed SBOM or of the
  authorized config digest, each with the result hash of the signed scan file; SG2 the exact image name and
  Dockerfile hash of `artifact.build`, re-derived as a build authorization of the trusted policy; SG3 identity,
  manifest, config, platform and a well-formed ordered layer list). `not_applicable`: the code must be allowed for the
  kind by the trusted policy (`stage_requirements`) **and** re-derived true by the verifier from the record and
  the trusted policy (`stage_justification_invalid`); a policy without `stage_requirements` blocks;
- time (R1, R5): issuance not in the future, DB age at issuance and execution, expiry, pin and signer windows;
  clock read twice.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

from tools.security import scan_compare as SC
from tools.security.gate import authorization as A
from tools.security.gate import env_approval as EA
from tools.security.gate import producers as PR
from tools.security.gate import run_binding as RB
from tools.security.gate import clock as C
from tools.security.gate import strictjson as SJ
from tools.security.gate import trust as T
from tools.security.gate.contract import fail_closed, reason, result

EVIDENCE = {"sbom": "sbom_sha256", "conventional_scan": "conventional_scan_sha256", "compiled_scan": "compiled_scan_sha256",
            "provenance": "provenance_sha256"}
MAX_EVIDENCE = 16 << 20
PRODUCER_ROOT = Path(__file__).resolve().parents[3]


def _h(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def verifier_identity(root=None) -> str:
    from tools.security.gate import verifier as V
    return V.bundle_sha256(root)


def _condition(code: str, r: dict, p: dict) -> bool:
    """Re-derive a `not_applicable` justification from the record and the trusted policy only."""
    a = r["artifact"]
    if code == "no_gated_components":
        return not _sg0_subjects(a)
    if code == "prebuilt_image_pinned_in_policy":
        pinned = {x["digest"] for x in p.get("prebuilt_images", [])}
        return bool({a["manifest_digest"], a["index_digest"]} & pinned)
    if code == "build_precedes_image":
        return r["kind"] == "build"
    return False


def _scan_hash(files: dict, name: str) -> str | None:
    """Result hash of a signed scan file, computed as SG1 computes it (`contract.canonical` of the parsed JSON)."""
    from tools.security.gate.contract import canonical
    try:
        return hashlib.sha256(canonical(json.loads(files[name]))).hexdigest()
    except Exception:  # noqa: BLE001 - absent or unreadable: no hash, the binding fails
        return None


def _layers_ok(v, p: dict) -> bool:
    lim = (p.get("limits") or {}).get("max_layers", 128)
    return (isinstance(v, list) and 1 <= len(v) <= lim
            and all(isinstance(x, str) and A._DIGEST.match(x) for x in v))


def _sg1_subject(ev: dict, r: dict, files: dict) -> list[str]:
    a, sub = r["artifact"], ev.get("subject")
    if not isinstance(sub, dict):
        return ["subject absent"]
    if sub.get("artifacts_sha256") != sorted(set(a["components"].values())):
        return ["components"]
    scans = sub.get("scans") if isinstance(sub.get("scans"), dict) else {}
    comp, conv = scans.get("compiled") or {}, scans.get("conventional") or {}
    ct, vt = comp.get("target") or {}, conv.get("target") or {}
    if ct != {"type": "compiled_sbom", "sha256": ev.get("compiled_sbom_sha256")} or not isinstance(ev.get("compiled_sbom_sha256"), str):
        return ["compiled scan target"]
    if comp.get("result_sha256") is None or comp.get("result_sha256") != _scan_hash(files, "compiled_scan"):
        return ["compiled scan result"]
    if set(vt) != {"type", "sha256"}:
        return ["conventional scan target"]
    if vt["type"] == "sbom":
        if vt["sha256"] != r["evidence"]["sbom_sha256"]:
            return ["conventional scan target (sbom)"]
    elif vt["type"] == "image_config":
        if not isinstance(vt["sha256"], str) or "sha256:" + vt["sha256"] != a["config_digest"]:
            return ["conventional scan target (image_config)"]
    else:
        return ["conventional scan target type"]
    if conv.get("result_sha256") is None or conv.get("result_sha256") != _scan_hash(files, "conventional_scan"):
        return ["conventional scan result"]
    if sub.get("supplementary") != r["evidence"]["supplementary_sha256"]:
        return ["supplementary scans"]
    return []


def _sg2_subject(ev: dict, r: dict, p: dict) -> list[str]:
    b = r["artifact"]["build"]
    if b is None:
        return ["build absent from the authorization"]
    df = ev.get("dockerfile") if isinstance(ev.get("dockerfile"), dict) else {}
    if (ev.get("image"), df.get("sha256")) != (b["image"], b["dockerfile_sha256"]) or ev.get("authorization") is not True:
        return ["build"]
    hits = [x for x in p.get("build_authorizations", []) if (x.get("image"), x.get("dockerfile_sha256")) == (b["image"], b["dockerfile_sha256"])]
    if len(hits) != 1:
        return ["build not authorized by the trusted policy"]
    return []


def _sg0_subjects(a: dict) -> set:
    """1.3: SG0 judges build inputs and acquired components; built components never come from SG0."""
    return set(a["inputs"].values()) | {h for path, h in a["components"].items() if path not in a["built"]}


def _stage_subject(stage: str, res: dict, r: dict, files: dict, p: dict) -> list[str]:
    a, ev = r["artifact"], res.get("evidence") or {}
    if stage == "SG3":
        ident = ev.get("identity") or {}
        plat = ev.get("platform") or {}
        want_plat = {k: v for k, v in a["platform"].items() if v}
        if (ident.get("image_id"), ident.get("manifest_digest"), ident.get("config_digest")) != (a["image_id"], a["manifest_digest"], a["config_digest"]):
            return ["identity"]
        if {k: v for k, v in plat.items() if v} != want_plat:
            return ["platform"]
        if not _layers_ok(ev.get("diff_ids"), p):
            return ["layers"]
        if ev.get("binaries") != a["components"]:
            return ["components (SG3 must have hashed exactly the authorized components)"]
        return []
    if stage == "SG0":
        return [] if ev.get("sha256") in _sg0_subjects(a) else ["input or acquired component"]
    if stage == "SG1":
        return _sg1_subject(ev, r, files)
    if stage == "SG2":
        return _sg2_subject(ev, r, p)
    return ["unknown stage"]


def stages(r: dict, supplied: dict | None, pol: dict, files: dict | None = None) -> list[dict]:
    """B1: the exact stage records of the decision (see module docstring)."""
    p = pol["policy"]
    req = p.get("stage_requirements")
    if not req:
        return [reason("stage_requirements_absent", "the trusted policy does not define stage requirements")]
    rs: list[dict] = []
    supplied = supplied or {}
    if not isinstance(supplied, dict) or not set(supplied) <= set(A.STAGES):
        return [reason("stage_record_mismatch", "unexpected stage keys")]
    covered: set = set()
    for st in A.STAGES:
        want = r["evidence"]["stages"][st]
        got = supplied.get(st) or []
        if want["status"] == "not_applicable":
            if got:
                rs.append(reason("stage_record_mismatch", f"{st}: records supplied for a stage declared not applicable"))
            code = want["justification"]
            if code not in req[r["kind"]][st] or not _condition(code, r, p):
                rs.append(reason("stage_justification_invalid", f"{st}: {code}"))
            continue
        if not isinstance(got, list) or len(got) > A.MAX_STAGE_RESULTS or sorted(_h(b) for b in got) != want["results_sha256"]:
            rs.append(reason("stage_record_mismatch", f"{st}: records missing, extra, replaced or altered"))
            continue
        for b in got:
            try:
                res = SJ.loads(b, max_bytes=MAX_EVIDENCE)
            except SJ.StrictJSONError:
                rs.append(reason("stage_record_mismatch", f"{st}: not a stage result"))
                continue
            if not isinstance(res, dict) or res.get("stage") != st:
                rs.append(reason("stage_record_mismatch", f"{st}: record of another stage"))
                continue
            if res.get("status") != "pass" or res.get("reasons"):
                rs.append(reason("stage_not_passed", st))
            if (res.get("policy") or {}).get("sha256") != pol["sha256"]:
                rs.append(reason("stage_policy_mismatch", st))
            bad = _stage_subject(st, res, r, files or {}, p)
            if bad:
                rs.append(reason("stage_subject_mismatch", f"{st}: {bad[0]}"))
            if st == "SG0":
                covered.add((res.get("evidence") or {}).get("sha256"))
    if r["evidence"]["stages"]["SG0"]["status"] == "pass" and _sg0_subjects(r["artifact"]) - covered:
        rs.append(reason("stage_coverage_incomplete", "SG0: a build input or acquired component has no acquisition record"))
    if r["artifact"]["built"] and r["evidence"]["stages"]["SG2"]["status"] != "pass":
        rs.append(reason("stage_coverage_incomplete", "SG2: built components need the record of their authorized build"))
    return rs


def _evidence(r: dict, evidence: dict, pol: dict) -> list[dict]:
    rs = []
    ev = r["evidence"]
    for name, field in EVIDENCE.items():
        data = (evidence or {}).get(name)
        if data is None:
            rs.append(reason("evidence_missing", name))
        elif _h(data) != ev[field]:
            rs.append(reason("evidence_mismatch", name))
    sup = (evidence or {}).get("supplementary", [])
    if not isinstance(sup, list) or sorted(_h(b) for b in sup) != ev["supplementary_sha256"]:
        rs.append(reason("evidence_mismatch", "supplementary"))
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
    return rs


@fail_closed("SG4")
def verify(subject: str, *, kind: str, entry_point: str, record: bytes | None, signature: bytes | None, evidence: dict | None,
           pol: dict, trust: T.Trust | None, clock=None, runner=None, verifier_root=None, run: dict | None = None,
           approval: dict | None = None) -> dict:
    """`run` (SIGN.3-GH, doc 56): {"envelope": bytes, "context": dict, "nonce": str}. When given, the signature must be
    over the run envelope (namespace `run_binding.RUN_NAMESPACE`), which must bind this exact record to this run;
    a signature over the record alone is then refused. Without it, the record signature (SIGN.1/2) is verified.

    `approval` (B2, ADR 0019): {"approvals": list, "context": dict} for a trust of modality `github-environment`:
    no signature; the run's environment approval must bind this record's image, run and attempt
    (`env_approval.check`). Each modality accepts only its own evidence: no fallback between them."""
    clock = clock or C.SystemClock()
    now = C.read(clock)
    rs: list[dict] = []
    if kind not in A.KINDS:
        return result("SG4", subject, reasons=[reason("kind_not_authorizable", f"{kind}: security authorizations never cover it")])
    if trust is None:
        rs.append(reason("trust_root_not_configured"))
    elif not isinstance(trust, T.Trust) or not trust.rollback_checked:
        rs.append(reason("trust_not_loaded", "only a configuration accepted with its rollback state is used"))
    if not pol.get("trusted") or not (pol.get("commit") or pol.get("pinned")):
        rs.append(reason("untrusted_origin", "policy neither from the trusted commit nor pinned"))
    p = pol["policy"]
    if not p["approval"].get("enabled"):
        rs.append(reason("approvals_disabled"))
    elif p["approval"].get("contract") != A.CONTRACT:
        # the trusted policy names the one contract it approves; a policy written for 1.2 approves nothing under 1.3
        rs.append(reason("contract_not_in_policy", f"policy names {p['approval'].get('contract')!r}, verifier is {A.CONTRACT}"))
    if rs:
        return result("SG4", subject, reasons=rs, policy=p)
    env_mode = getattr(trust, "modality", "sshsig") == "github-environment"
    if env_mode and (signature is not None or run is not None or approval is None):
        return result("SG4", subject, reasons=[reason("modality_mismatch", "github-environment: environment approval only")], policy=p)
    if not env_mode and approval is not None:
        return result("SG4", subject, reasons=[reason("modality_mismatch", "sshsig: signature only")], policy=p)
    if record is None or (signature is None and not env_mode):
        return result("SG4", subject, reasons=[reason("approval_absent")], policy=p)
    try:
        r = A.parse(record)
    except A.AuthorizationError as e:
        return result("SG4", subject, reasons=[reason("record_malformed", str(e))], policy=p)
    cfg = trust.cfg
    if r["kind"] != kind:
        rs.append(reason("kind_mismatch", f"record {r['kind']}, requested {kind}"))
    if entry_point not in r["scope"]["entry_points"]:
        rs.append(reason("out_of_scope", entry_point))
    if not r["scope"]["reusable"] or r["scope"]["max_uses"] is not None:
        rs.append(reason("single_use_unsupported", "no trusted use-counter state; single-use authorizations stay blocked"))
    principal = r["signer"]["principal"]
    signers = [s for s in cfg["signers"] if s["principal"] == principal]
    live = [s for s in signers if s["public_key"] not in cfg["revoked"]["signer_keys"]]
    if env_mode:
        try:
            RB.validate_context(approval.get("context") or {})
        except RB.BindingError as e:
            rs.append(reason(e.code, str(e)))
        else:
            if principal != EA.PRINCIPAL:
                rs.append(reason("unknown_signer", "github-environment records name the environment principal"))
            for code, detail in EA.check(approval.get("approvals"), image_id=r["artifact"]["image_id"],
                                         context=approval["context"], approvers=list(trust.approvers),
                                         environment=trust.environment):
                rs.append(reason(code, detail))
    elif not signers:
        rs.append(reason("unknown_signer"))
    elif not live:
        rs.append(reason("signer_revoked"))
    else:
        if not any(C.parse_utc(s["valid_after"]) <= now < C.parse_utc(s["valid_before"]) for s in live):
            rs.append(reason("signer_not_valid_now"))
        signed, ns = (record, A.NAMESPACE) if run is None else (run.get("envelope") or b"", RB.RUN_NAMESPACE)
        try:
            if not T.verify_signature(signed, signature, principal=principal, trust=trust, namespace=ns, at=C.fmt_utc(now),
                                      **({"runner": runner} if runner else {})):
                rs.append(reason("bad_signature"))
        except T.TrustError as e:  # pinned ssh-keygen absent, unprotected or divergent; bad work root
            rs.append(reason(e.code, str(e)))
    revoked = set(cfg["revoked"]["authorizations"]) | set(p.get("revocations", {}).get("authorizations", []))
    if r["id"] in revoked:
        rs.append(reason("authorization_revoked"))
    if r["artifact"]["image_id"] in set(p.get("revocations", {}).get("images", [])) | set(cfg["revoked"]["images"]):
        rs.append(reason("image_revoked"))
    pin = cfg["policy_pin"]
    if r["policy"]["sha256"] != pol["sha256"] or r["policy"]["version"] != p["version"]:
        rs.append(reason("policy_mismatch"))
    if pin["sha256"] != pol["sha256"]:
        rs.append(reason("policy_not_pinned", "superseded" if pol["sha256"] in cfg["superseded_policies"] else ""))
    vsha = verifier_identity(verifier_root)
    if r["verifier"]["sha256"] != vsha or vsha != cfg["verifier_pin"]["sha256"]:
        rs.append(reason("verifier_divergent"))
    if trust.mode == "runner":  # elsewhere the installed verifier has no producers beside it (doc 80, limits)
        rs += [reason(c, n) for c, n in PR.check(verifier_root or PRODUCER_ROOT)]
    if run is not None:
        for code, detail in RB.check(run.get("envelope") or b"", record, run.get("context") or {}, policy_sha256=pol["sha256"],
                                     now=now, expected_nonce=run.get("nonce") or ""):
            rs.append(reason(code, detail))
    rs += _evidence(r, evidence or {}, pol)
    rs += stages(r, (evidence or {}).get("stages"), pol, evidence or {})
    if r["evidence"]["stages"]["SG2"]["status"] == "not_applicable" and r["artifact"]["build"] is not None:
        rs.append(reason("stage_subject_mismatch", "SG2: a build is named but SG2 is declared not applicable"))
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
    bounds = {"authorization": expires, "db": built + win_exec, "policy_pin": C.parse_utc(pin["valid_until"])}
    if live:
        bounds["signer"] = max(C.parse_utc(s["valid_before"]) for s in live)
    limit_name, limit = min(bounds.items(), key=lambda kv: kv[1])
    later = C.read(clock)
    if later < now or later - now > C.MAX_STEP:
        rs.append(reason("clock_inconsistent"))
    if max(now, later) >= limit:
        rs.append(reason("expired", f"bound: {limit_name}"))
    return result("SG4", subject, reasons=rs, policy=p,
                  evidence={"authorization_id": r["id"], "kind": r["kind"], "artifact": r["artifact"], "signer": principal,
                            "stages": {k: v["status"] for k, v in r["evidence"]["stages"].items()},
                            "effective_until": C.fmt_utc(limit), "effective_bound": limit_name, "verifier_sha256": vsha,
                            "trust": {"identity": cfg["identity"], "sequence": cfg["sequence"], "sha256": trust.sha256}},
                  limits=["host clock, daemon and the root-owned trust chain are trusted (doc 48 §2); single-use not supported"])

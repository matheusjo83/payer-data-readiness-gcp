"""Retrospective contract documents for G-08, S-01 and S-02 (A-14 §15).

Built only from preserved evidence in docs/evidence/ (read, never modified), the cost ledger and,
where a point exists only there, the owner-reviewed results documents (named as derived
sources). Rules applied:
- `collection_mode: retrospective`; the documents say they were not collected by the framework;
- every case keeps its recorded outcome: no consolidation and no reclassification (S-02 C03
  stays failed, C12 and C13 stay not measured; S-01 main run and supplement are listed apart);
- what the evidence does not hold is `not_collected` with the reason (S-02 Monitoring metrics
  and audit events);
- costs come from the ledger through eef.core.finance: definitive amounts stay pending;
- the 4.05 GiB/h of S-02 C10 is a measurement of that loop on that instance, not a property of
  Cloud SQL; the disk-fill time is kept as a hypothesis (extrapolation).
"""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from eef.core import assemble, finance
from eef.core.manifest import sha256_file
from eef.core.status import V, not_collected
from eef.providers.gcp import ADAPTER_VERSION
from eef.providers.gcp.collectors import outcome_of

REPO = Path(__file__).resolve().parents[3]
EVID = REPO / "docs" / "evidence"
APP = {"repository": "matheusjo83/payer-data-readiness-gcp",
       "upstream": {"tag": "v3.10.0", "commit": "659ffa0de138ac3d9293a1387317a6646c96acaa"}}
EEF17_NOTE = ("EEF-17 (A-19): read the redacted copies of the files listed in SANITIZATION.json (identifiers and caller IP replaced by "
              "placeholders); no measured field changed; originals stay in Git history at the recorded commit")
RETRO_NOTE = ("retrospective: rebuilt in A-14 from preserved evidence; not collected by the framework during the original run")


def _j(p: Path):
    return json.loads(p.read_text())


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _secs(a: str, b: str) -> float:
    return round((_ts(b) - _ts(a)).total_seconds(), 3)


def _cp(name, status, source, start=None, end=None, limitations=None, errors=None):
    c = {"name": name, "status": status, "source": source, "errors": errors or [], "limitations": limitations or []}
    if start:
        c["started_at"] = start
        c["ended_at"] = end or start
        c["duration"] = V(_secs(start, end or start), "observed", unit="s")
    return c


def _missing(names_present: set[str], reason: str) -> list[dict]:
    from eef.core.checkpoints import CHECKPOINTS
    return [_cp(n, "not_collected", "retrospective builder", limitations=[reason]) for n in CHECKPOINTS if n not in names_present]


def _ledger(match: str) -> dict:
    led = _j(REPO / "cost" / "ledger.json")
    for e in led["entries"]:
        if match in e.get("campaign", ""):
            return e
    raise KeyError(match)


def _costs(match: str, next_reading: str) -> dict:
    c = finance.from_ledger_entry(_ledger(match), "USD", "cost/ledger.json")
    for e in c["entries"]:
        if e.get("fx") and e["fx"]["pair"] == "USD/BRL":
            e["fx"]["pair"] = "USD per BRL"
    c["reconciliation"].setdefault("next_reading", next_reading)
    c["reconciliation"]["note"] = (c["reconciliation"].get("note", "") + " Definitive cost pending; never recorded as zero.").strip()
    return c


SANITIZATION = "SANITIZATION.json"   # EEF-17 record (doc 37 section 2; tools/evidence/sanitize_eef17.py)


def _sanitized(paths: list[Path]) -> dict[str, dict]:
    """Files redacted in the current tree under EEF-17, keyed by repository path."""
    out = {}
    for rec in sorted({p.parent / SANITIZATION for p in paths}):
        if rec.is_file():
            for e in json.loads(rec.read_text())["files"]:
                out[e["path"]] = {**e, "record": rec.relative_to(REPO).as_posix()}
    return out


def _source(p: Path, san: dict[str, dict]) -> dict:
    rel = p.relative_to(REPO).as_posix()
    s = {"path": rel, "sha256": sha256_file(p), "role": "original"}
    if rel in san:
        e = san[rel]
        s["role"] = "derived"
        s["note"] = (f"EEF-17 redacted copy of the preserved original (identifiers and caller IP replaced by placeholders; measured fields unchanged); "
                     f"original SHA-256 {e['original_sha256']} at commit {e['original_commit'][:12]}; record {e['record']}")
    elif p.name == SANITIZATION:
        s["role"] = "derived"
        s["note"] = "EEF-17 sanitization record: rules, counts and original/new SHA-256 of the redacted files"
    return s


def _sources(paths: list[Path], derived: list[Path] = ()) -> list[dict]:
    san = _sanitized(paths)
    out = [_source(p, san) for p in paths]
    out += [{"path": p.relative_to(REPO).as_posix(), "sha256": sha256_file(p), "role": "derived",
             "note": "owner-reviewed results document, used only for points absent from the original files"} for p in derived]
    return out


def _resource(rid, cat, ntype, layer, prov, after, src_prov, src_after, note_after=None, iac=None):
    ph = {"provisioned": V(prov, "observed", source=src_prov)}
    ph["after_cleanup"] = V(after, "observed", source=src_after, note=note_after) if after is not None else not_collected("not in the after-cleanup inventory")
    if iac is not None:
        ph["defined_in_iac"] = iac
    return {"id": rid, "category": cat, "native_type": ntype, "layer": layer, "phases": ph}


def _gen(commit: str | None) -> dict:
    g = {"name": "eef.providers.gcp.retro", "version": ADAPTER_VERSION}
    if commit:
        g["commit"] = commit
    return g


# ---------------------------------------------------------------------------------------- G-08
def build_g08(commit: str | None = None) -> dict:
    d = EVID / "v0.3.0" / "g08"
    tl = _j(d / "timeline.json")
    pre = _j(d / "preflight.json")
    inv = _j(d / "inventory-after-provision.json")
    after = _j(d / "inventory-after-cleanup.json")
    cases = _j(d / "cases-202715.json")
    smoke = _j(d / "cases-202645.json")
    audit = _j(d / "audit-summary.json")
    iam = _j(d / "iam-snapshot.json")
    exp = {"id": "G-08", "title": "Lease spike: Firestore and Cloud Storage conditional writes", "kind": "spike", "authorization": "A-08",
           "collection_mode": "retrospective",
           "classification": {"status": "observed", "summary": "concluded: 32 cases passed, 1 passed failing closed, 2 recorded; cleanup verified"},
           "window": {"start": tl["t0_watcher_started"], "end": "2026-12-11T20:41:09Z"}}
    doc = assemble.skeleton(exp, {"name": "gcp", "region": V("us-central1", "observed", source="bucket_config.location (iam-snapshot.json)")},
                            {**APP, "version": "v0.3.0", "commit": commit or "8f7a94e"})
    t_cases_start = "2026-12-11T20:26:45Z"
    cps = [
        _cp("preflight", "observed", "preflight.json", pre["at"], limitations=[f"{sum(c['ok'] for c in pre['checks'])}/{len(pre['checks'])} checks ok"]),
        _cp("provisioning", "observed", "timeline.json", tl["project_created"], tl["provisioned"],
            limitations=["three configuration failures were fixed during provisioning (see failures)"]),
        _cp("post_provision_inventory", "observed", "inventory-after-provision.json", inv["at"]),
        _cp("lease_acquisition", "not_applicable", "retrospective builder",
            limitations=["the lease protocol was the subject of the spike (cases); no campaign lease was held"]),
        _cp("functional_tests", "observed", "cases-202645.json, cases-202715.json", t_cases_start, cases["finished_at"]),
        _cp("evidence_export_before_cleanup", "observed", "timeline.json (audit_read)", tl["audit_read"],
            limitations=["audit logs read before cleanup; summarized in audit-summary.json"]),
        _cp("cleanup", "observed", "timeline.json, cleanup.log", tl["cleanup_started"], tl["cleanup_finished"]),
        _cp("post_cleanup_audit", "observed", "inventory-after-cleanup.json", after["at"],
            limitations=["project DELETE_REQUESTED (not final deletion), billing disabled, bucket 404"]),
        _cp("financial_reconciliation", "pending", "cost/ledger.json", limitations=["definitive billing pending"]),
    ]
    cps += _missing({c["name"] for c in cps}, "no separate record for this checkpoint in the G-08 evidence")
    doc["lifecycle"]["checkpoints"] = cps
    for k in ("t0_watcher_started", "project_created", "provisioned", "budget_created", "audit_read", "cleanup_intent", "cleanup_started",
              "service_accounts_deleted", "custom_roles_deleted", "firestore_deleted", "budget_deleted", "project_delete_requested",
              "cleanup_finished", "watcher_exited"):
        doc["lifecycle"]["events"].append({"at": tl[k], "name": k.replace("_", " "), "source": "timeline.json", "status": "observed"})
    for i, f in enumerate(tl["config_failures_during_provisioning"], 1):
        doc["failures"].append({"id": f"G08-P{i}", "description": f, "status": "observed", "recovery": "fixed and resumed", "evidence": "timeline.json"})
    for c in smoke["cases"]:
        o, s = outcome_of(_norm(c["classification"]))
        doc["tests"].append({"id": f"smoke-{c['case']}-{c['store']}", "title": c["objective"][:120], "outcome": o, "status": s,
                             "duration": V(c["duration_s"], "observed", unit="s"), "evidence": "cases-202645.json"})
    for c in cases["cases"]:
        o, s = outcome_of(_norm(c["classification"]))
        t = {"id": f"{c['case']}-{c['store']}", "title": c["objective"][:120], "outcome": o, "status": s,
             "duration": V(c["duration_s"], "observed", unit="s"), "evidence": "cases-202715.json"}
        if c["classification"] not in ("pass",):
            t["finding"] = f"recorded classification: {c['classification']}"
        doc["tests"].append(t)
    lat = cases["latency"]
    for store, v in sorted(lat.items()):
        for agg, key in (("p50", "p50_ms"), ("p95", "p95_ms"), ("max", "max_ms")):
            doc["metrics"].append({"name": f"lease.{store}.conditional_write_latency", "unit": "ms", "status": "observed",
                                   "source": "cases-202715.json latency", "aggregation": agg, "summary": V(v[key], "observed", unit="ms"),
                                   "context": f"{v['conditional_writes']} conditional writes from one client in us-central1 to a temporary project"})
        doc["metrics"].append({"name": f"lease.{store}.conditional_writes", "unit": "count", "status": "observed", "source": "cases-202715.json latency",
                               "aggregation": "sum", "summary": V(v["conditional_writes"], "observed", unit="count")})
    doc["metrics"].append({"name": "api.requests", "unit": "count", "status": "observed", "source": "cases-202715.json requests", "aggregation": "sum",
                           "summary": V(cases["requests"], "observed", unit="count")})
    for k, v in tl["durations_s"].items():
        doc["metrics"].append({"name": f"lifecycle.{k}", "unit": "s", "status": "observed", "source": "timeline.json durations_s",
                               "aggregation": "last", "summary": V(v, "observed", unit="s")})
    for k in ("cpu.utilization", "memory.utilization", "network.bytes"):
        doc["metrics"].append({"name": k, "unit": "percent" if "utilization" in k else "bytes", "status": "not_collected",
                               "source": "retrospective builder", "context": "serverless stores; no resource metrics were collected"})
    srcp = "inventory-after-provision.json"
    srca = "inventory-after-cleanup.json (project) and cleanup.log / timeline.json (deletions)"
    res = [_resource("campaign-project", "project_or_account", "cloudresourcemanager.Project", "campaign", True, False, srcp, srca,
                     "DELETE_REQUESTED, billing disabled; not final deletion"),
           _resource("lease-firestore", "document_store", "firestore.Database", "persistence", True, False, srcp, srca),
           _resource("lease-bucket", "object_store", "storage.Bucket", "persistence", True, False, srcp, srca, "bucket 404 after cleanup")]
    res += [_resource(f"service-account-{i + 1}", "identity", "iam.ServiceAccount", "identity_security", True, False, srcp, srca)
            for i in range(len(inv["service_accounts"]))]
    res += [_resource(f"custom-role-{i + 1}", "access_policy", "iam.Role", "identity_security", True, False, srcp, srca)
            for i in range(len(inv["custom_roles"]))]
    res.append(_resource("spike-budget", "budget", "billingbudgets.Budget", "lifecycle", True, False, "timeline.json budget_created",
                         "timeline.json budget_deleted"))
    doc["resources"] = res
    doc["configuration"] = [{"key": "apis.enabled", "value": V(len(inv["apis"]), "observed", unit="count", source=srcp)},
                            {"key": "firestore.concurrency_mode", "value": V(iam["database"].get("concurrencyMode"), "observed", source="iam-snapshot.json")},
                            {"key": "bucket.public_access_prevention", "value": V(iam["bucket_config"].get("public_access_prevention"), "observed", source="iam-snapshot.json")},
                            {"key": "limits.planned_max_active", "value": V(tl["limits"]["planned_max_active_s"], "observed", unit="s", source="timeline.json")},
                            {"key": "limits.used_fraction", "value": V(tl["limits"]["used_fraction"], "observed", unit="ratio", source="timeline.json")}]
    doc["dataset"] = {"generator": "synthetic lease documents", "synthetic": True}
    keys = sum(len(v) for v in iam["keys"].values())
    denied = sum(n for who in audit.values() if isinstance(who, dict) for k, n in who.get("by_method_status", {}).items() if "code=7" in k)
    doc["security"]["controls"] = [
        {"key": "user_managed_keys", "value": V(keys, "observed", unit="count", source="iam-snapshot.json keys", evidence="iam-snapshot.json")},
        {"key": "custom_roles", "value": V(len(iam["roles"]), "observed", unit="count", source="iam-snapshot.json")},
        {"key": "audit.permission_denied_calls", "value": V(denied, "observed", unit="count", source="audit-summary.json (code=7)",
                                                            note="denials expected by the negative cases")}]
    methods = []
    for who, v in sorted(audit.items()):
        if isinstance(v, dict):
            for k, n in sorted(v.get("by_method_status", {}).items()):
                m = re.match(r"(\S+) (\S+) code=(\d+)", k)
                if m:
                    methods.append({"method": f"{who}: {m.group(2)}", "status": f"code {m.group(3)}", "count": n})
    doc["platform"]["gcp"] = {"schema": "pdr.cec.platform.gcp/1.0", "project_ref": "<spike-project>", "organization": "none",
                              "apis_enabled": sorted(a["config"]["name"] for a in inv["apis"]), "labels": inv["project"]["labels"],
                              "audit_log_methods": methods}
    doc["cleanup"] = {"status": "observed", "verified_by": "inventory-after-cleanup.json: DELETE_REQUESTED, billing disabled, bucket 404",
                      "started_at": tl["cleanup_started"], "finished_at": tl["cleanup_finished"],
                      "residuals": [{"key": "project.delete_requested", "value": V(True, "observed", note="recoverable for about 30 days; not restored")}]}
    doc["costs"] = _costs("G-08", "not before 2026-12-15T23:13Z and after the billing period closes")
    files = sorted(p for p in d.iterdir() if p.is_file())
    doc["provenance"] = {"sources": _sources(files), "generator": _gen(commit),
                         "transformations": ["read the preserved G-08 files", "mapped timeline, cases, latency, inventories, IAM snapshot and audit summary to pdr.cec/1.0",
                                             "costs from cost/ledger.json through eef.core.finance", "no value changed; no case reclassified", EEF17_NOTE]}
    doc["limitations"] = [RETRO_NOTE, "per-request latencies are summarized (p50/p95/max) as recorded; raw requests stay in requests-*.jsonl",
                          "no CPU, memory or network metrics: serverless stores and no Monitoring collection",
                          "after-cleanup inventory lists the project only; deletion of inner resources comes from cleanup.log and timeline.json",
                          "definitive cost pending"]
    return doc


def _norm(classification: str) -> str:
    c = classification.lower()
    if c.startswith("pass"):
        return "passed"
    if c.startswith("fail"):
        return "failed"
    if c.startswith("recorded"):
        return "observed"
    if c.startswith("not provoked"):
        return "not measured"
    return c


# ---------------------------------------------------------------------------------------- S-01
def build_s01(commit: str | None = None) -> dict:
    d = EVID / "v0.3.0" / "s01"
    pre = _j(d / "preflight.json")
    inv = _j(d / "inventory-after-provision.json")
    after = _j(d / "inventory-after-cleanup.json")
    main = _j(d / "cases-215820.json")
    sup = _j(d / "cases-215820-supplement.json")
    doc28 = REPO / "docs" / "28-s01-authenticated.md"
    exp = {"id": "S-01", "title": "DuckDB/DuckLake on Cloud Storage with short-lived tokens", "kind": "spike", "authorization": "A-09",
           "collection_mode": "retrospective",
           "classification": {"status": "observed", "summary": "concluded; per-case consolidated results in doc 28 §9.2; findings on orphan multipart uploads, GCS bulk delete and HTTP debug logging"},
           "window": {"start": "2026-12-11T21:54:10Z", "end": after["at"]}}
    doc = assemble.skeleton(exp, {"name": "gcp", "region": V("us-central1", "observed", source="doc 28 §1 (bucket location)")},
                            {**APP, "version": "v0.3.0", "commit": commit or "8f7a94e"})
    cps = [
        _cp("preflight", "observed", "preflight.json", pre["at"], limitations=[f"{sum(c['ok'] for c in pre['checks'])}/{len(pre['checks'])} checks ok"]),
        _cp("provisioning", "observed", "doc 28 §9.1 (derived)", "2026-12-11T21:54:28Z", "2026-12-11T21:56:34Z",
            limitations=["times from the owner-reviewed results document; 17 commands, all rc 0"]),
        _cp("post_provision_inventory", "observed", "inventory-after-provision.json", inv["at"]),
        _cp("functional_tests", "partial", "cases-215820.json, cases-215820-supplement.json, doc 28 §9.1", "2026-12-11T21:58:20Z", sup["finished_at"],
            limitations=["main-run evidence was reconstructed from the console log after the program stopped in case 22 (truncated observations)",
                         "two earlier attempts stopped before any case (IAM propagation, DuckDB setting)"]),
        _cp("cleanup", "observed", "doc 28 §9.1 (derived)", "2026-12-11T22:40:46Z", "2026-12-11T22:41:45Z",
            limitations=["no cleanup log preserved in the evidence folder; times from the results document"]),
        _cp("post_cleanup_audit", "observed", "inventory-after-cleanup.json", after["at"],
            limitations=["project DELETE_REQUESTED (not final deletion), billing disabled"]),
        _cp("financial_reconciliation", "pending", "cost/ledger.json", limitations=["definitive billing pending"]),
    ]
    cps += _missing({c["name"] for c in cps}, "no separate record for this checkpoint in the S-01 evidence")
    doc["lifecycle"]["checkpoints"] = cps
    for i, a in enumerate(main["attempts"], 1):
        if i < len(main["attempts"]):
            doc["failures"].append({"id": f"S01-A{i}", "description": a["result"][:300], "status": "observed",
                                    "recovery": "runner fixed offline and the run restarted", "evidence": "cases-215820.json attempts"})
    for c in main["cases"]:
        o, s = outcome_of(_norm(c["classification"]))
        t = {"id": f"main-{c['case']}", "title": f"main run case {c['case']}", "outcome": o, "status": s, "evidence": "cases-215820.json"}
        if c["classification"] != "pass":
            t["finding"] = f"recorded classification: {c['classification']}"
        doc["tests"].append(t)
    for c in sup["cases"]:
        o, s = outcome_of(_norm(c["classification"]))
        t = {"id": f"supplement-{c['case']}", "title": c.get("objective", "")[:120] or f"supplement case {c['case']}", "outcome": o, "status": s,
             "evidence": "cases-215820-supplement.json"}
        if c["classification"] != "pass":
            t["finding"] = f"recorded classification: {c['classification']}"
        doc["tests"].append(t)
    probes = sup.get("expiry_probes", [])
    if probes:
        doc["metrics"].append({"name": "token.http_status_vs_expiry", "unit": "count", "status": "observed", "source": "cases-215820-supplement.json expiry_probes",
                               "aggregation": "sample", "interval_s": None,
                               "samples": [{"t": p["t_rel_exp_s"], "value": 1 if p["http"] == 200 else 0} for p in probes],
                               "context": "1 = request accepted (HTTP 200), 0 = refused; t is seconds relative to the token's exp (tokeninfo)"})
        ok = [p["t_rel_exp_s"] for p in probes if p["http"] == 200]
        ko = [p["t_rel_exp_s"] for p in probes if p["http"] != 200 and p["t_rel_exp_s"] > 0]
        if ok:
            doc["metrics"].append({"name": "token.accepted_after_expiry", "unit": "s", "status": "observed", "source": "expiry_probes",
                                   "aggregation": "max", "summary": V(max(ok), "observed", unit="s"),
                                   "context": "one token, one run; acceptance after expiry is not documented and varies"})
        if ko:
            doc["metrics"].append({"name": "token.first_refusal_after_expiry", "unit": "s", "status": "observed", "source": "expiry_probes",
                                   "aggregation": "min", "summary": V(min(ko), "observed", unit="s")})
    doc["configuration"] = [{"key": "token.lifetime", "value": V(main["short_token_lifetime_s"], "observed", unit="s", source="cases-215820.json")},
                            {"key": "client", "value": V("DuckDB 1.5.6 (local)", "observed", source="cases supplement class")}]
    doc["dataset"] = {"generator": "synthetic rows (doc 28 §3)", "synthetic": True}
    srcp, srca = "inventory-after-provision.json", "inventory-after-cleanup.json"
    res = [_resource("campaign-project", "project_or_account", "cloudresourcemanager.Project", "campaign", True, False, srcp, srca,
                     "DELETE_REQUESTED, billing disabled; not final deletion"),
           _resource("spike-bucket", "object_store", "storage.Bucket", "persistence", True, None, srcp, srca)]
    res += [_resource(f"service-account-{i + 1}", "identity", "iam.ServiceAccount", "identity_security", True, None, srcp, srca)
            for i in range(len(inv["service_accounts"]))]
    res += [_resource(f"custom-role-{i + 1}", "access_policy", "iam.Role", "identity_security", True, None, srcp, srca)
            for i in range(len(inv["custom_roles"]))]
    doc["resources"] = res
    keys = sum(len(v) for v in inv["keys_user_managed"].values())
    doc["security"]["controls"] = [{"key": "user_managed_keys", "value": V(keys, "observed", unit="count", source=srcp, evidence=srcp)}]
    doc["security"]["findings"] = [
        {"id": "S01-F21", "severity": "unknown", "status": "observed", "component": "DuckDB 1.5.6 HTTP logging",
         "note": "writes the Authorization header in clear; logs were summarized without tokens and deleted; HTTP logging must stay off"},
        {"id": "S01-F17", "severity": "unknown", "status": "observed", "component": "DuckDB multipart uploads",
         "note": "failed statements leave incomplete multipart uploads; abort by prefix and lifecycle backstop"},
        {"id": "S01-F18", "severity": "unknown", "status": "observed", "component": "ducklake_delete_orphaned_files on GCS",
         "note": "bulk-delete POST refused (HTTP 400); per-object deletion used"},
        {"id": "S01-F22", "severity": "unknown", "status": "observed", "component": "impersonated access tokens",
         "note": "the revoke endpoint returned 400; tokens stay valid until expiry"}]
    doc["platform"]["gcp"] = {"schema": "pdr.cec.platform.gcp/1.0", "project_ref": "<s01-project>", "organization": "none",
                              "labels": inv["project"]["labels"]}
    doc["cleanup"] = {"status": "observed", "verified_by": "inventory-after-cleanup.json: DELETE_REQUESTED, billing disabled",
                      "started_at": "2026-12-11T22:40:46Z", "finished_at": "2026-12-11T22:41:45Z",
                      "residuals": [{"key": "project.delete_requested", "value": V(True, "observed", note="recoverable for about 30 days; not restored")},
                                    {"key": "multipart.incomplete_uploads_aborted", "value": V(48, "observed", unit="count", source="doc 28 §9.2 case 17",
                                                                                              note="aborted in cleanup")}]}
    doc["costs"] = _costs("S-01", "not before 2026-12-15T23:13Z and after the billing period closes")
    files = sorted(p for p in d.iterdir() if p.is_file())
    doc["provenance"] = {"sources": _sources(files, [doc28]), "generator": _gen(commit),
                         "transformations": ["read the preserved S-01 files", "timeline points absent from the files taken from doc 28 §9.1 (derived source)",
                                             "main run and supplement listed separately; no consolidation, no reclassification",
                                             "costs from cost/ledger.json through eef.core.finance"]}
    doc["limitations"] = [RETRO_NOTE, "finding severities are unknown: the original evidence assigns none, and the builder does not invent one",
                          "main-run cases were reconstructed from the console log (observations truncated to 200 characters)",
                          "the consolidated per-case result is in doc 28 §9.2; this document lists each run's recorded outcome",
                          "the after-cleanup inventory lists the project only; inner resources are not_collected there",
                          "no resource metrics were collected", "definitive cost pending"]
    return doc


# ---------------------------------------------------------------------------------------- S-02
S02_OFFICIAL = {"C12": ("not_measured", "partial", "partly measured: NOREPLICATION took effect; revocation time not measured (method artifact)"),
                "C13": ("not_measured", "not_collected", "not verified: the case treated every database error as unreachable"),
}


def build_s02(commit: str | None = None) -> dict:
    d = EVID / "v0.4.0" / "s02"
    tl = _j(d / "timeline.json")["timeline"]
    pre = _j(d / "preflight.json")
    inv = _j(d / "inventory-provisioned.json")
    after = _j(d / "inventory-after-cleanup.json")
    sett = _j(d / "instance-settings.json")
    desc = _j(d / "instance-describe-before-cleanup.json")
    cases = _j(d / "cases.json")
    budget = _j(d / "budget-confirmation.json")
    doc33 = REPO / "docs" / "33-a11-reviews-and-plans.md"
    exp = {"id": "S-02", "title": "Cloud SQL PostgreSQL 16 logical decoding (wal2json) spike", "kind": "spike", "authorization": "A-11",
           "collection_mode": "retrospective",
           "classification": {"status": "partial", "summary": "operationally concluded, with partial technical validation (owner, A-12): 7 passed, 3 observed, 1 failed (C03), 2 not measured (C12 revocation time, C13)"},
           "window": {"start": tl["t0"], "end": tl["inventory_after_cleanup"]}}
    doc = assemble.skeleton(exp, {"name": "gcp", "region": V(desc["region"], "observed", source="instance-describe-before-cleanup.json"),
                                  "zone": V(desc["gceZone"], "observed", source="instance-describe-before-cleanup.json")},
                            {**APP, "version": "v0.4.0", "commit": commit or "024d9ee"})
    cps = [
        _cp("preflight", "observed", "preflight.json", pre["at"], limitations=[f"{sum(c['ok'] for c in pre['checks'])}/{len(pre['checks'])} checks ok"]),
        _cp("provisioning", "observed", "timeline.json", tl["project_created_at"], tl["provisioned_at"],
            limitations=["budget creation failed once (USER_PROJECT_DENIED, propagation) and succeeded on retry (doc 33 §8.7)"]),
        _cp("post_provision_inventory", "observed", "inventory-provisioned.json", inv["at"]),
        _cp("effective_configuration", "observed", "instance-settings.json, instance-describe-before-cleanup.json", inv["at"],
            limitations=["settings read once; no change history"]),
        _cp("execution_sampling", "partial", "cases.json C10 samples",
            limitations=["only the C10 retained-WAL samples exist; no CPU, memory, storage, I/O or network metrics (Monitoring API not enabled)"]),
        _cp("functional_tests", "partial", "cases.json", "2026-12-12T23:30:08Z", tl["cases_done"],
            limitations=["C03 failed; C12 revocation time and C13 not measured; not repeated (a new provisioning is an owner decision)"]),
        _cp("failure_recovery_tests", "observed", "cases.json C07, C09, C11", "2026-12-12T23:30:25Z", "2026-12-12T23:50:48Z"),
        _cp("evidence_export_before_cleanup", "partial", "instance-describe-before-cleanup.json, cases.json",
            limitations=["instance description and cases kept; audit events not collected (Logging API not enabled)"]),
        _cp("cleanup", "observed", "timeline.json, cleanup.log, cleanup-intents.jsonl", tl["cleanup_started"], tl["cleanup_finished"],
            limitations=["backup listing after instance deletion returned 403 (rc 1); no backups were configured"]),
        _cp("post_cleanup_audit", "observed", "inventory-after-cleanup.json, budget-confirmation.json", tl["inventory_after_cleanup"],
            limitations=["project DELETE_REQUESTED (not final deletion); budget absence confirmed manually by the owner"]),
        _cp("financial_reconciliation", "pending", "cost/ledger.json", limitations=["billing for S-02 not yet read"]),
    ]
    cps += _missing({c["name"] for c in cps}, "no separate record for this checkpoint in the S-02 evidence")
    doc["lifecycle"]["checkpoints"] = cps
    for k, v in sorted(tl.items(), key=lambda kv: str(kv[1])):
        if isinstance(v, str):
            doc["lifecycle"]["events"].append({"at": v, "name": k.replace("_", " "), "source": "timeline.json", "status": "observed"})
    minute_only = budget["at"].count(":") == 1
    doc["lifecycle"]["events"].append({"at": budget["at"].replace("Z", ":00Z") if minute_only else budget["at"],
                                       "name": "budget absence confirmed by the owner" + (" (recorded to the minute; seconds not in the source)" if minute_only else ""),
                                       "source": "budget-confirmation.json", "status": "observed"})
    doc["lifecycle"]["events"].sort(key=lambda e: e["at"])
    sub = {c["id"]: c for c in cases["cases"]}.get("C13b")
    for c in cases["cases"]:
        if c["id"] == "C13b":
            continue  # folded into C13 (the owner's classification counts them as one case)
        if c["id"] in S02_OFFICIAL:
            o, s, finding = S02_OFFICIAL[c["id"]]
        else:
            o, s = outcome_of(c.get("status", ""))
            finding = None
        t = {"id": c["id"], "title": c["title"], "outcome": o, "status": s, "evidence": "docs/evidence/v0.4.0/s02/cases.json"}
        if c.get("s") is not None:
            t["duration"] = V(c["s"], "observed", unit="s")
        if finding:
            t["finding"] = finding + f" (raw case status: {c.get('status')}; classification per doc 33 §8.7)"
            if c["id"] == "C13" and sub:
                t["finding"] += f"; sub-step C13b (best effort): {sub.get('status')}"
        elif c["id"] == "C03":
            t["finding"] = "an Admin-API user could CREATE ROLE (cloudsqlsuperuser membership); the three other operations were denied (42501)"
        doc["tests"].append(t)
    c10 = next(c for c in cases["cases"] if c["id"] == "C10")["observed"]
    doc["metrics"].append({"name": "wal.retained", "unit": "bytes", "status": "observed", "source": "cases.json C10 (pg_replication_slots)",
                           "interval_s": None, "aggregation": "sample", "samples": [{"t": s["t_s"], "value": s["retained_bytes"]} for s in c10["samples"]],
                           "context": "one unconsumed logical slot under the case's bounded write loop on db-custom-1-3840, 10 GiB SSD; wal_status reserved throughout"})
    doc["metrics"].append({"name": "wal.retained_growth", "unit": "GiB/h", "status": "observed", "source": "cases.json C10", "aggregation": "rate",
                           "summary": V(c10["retained_growth_gib_per_h"], "observed", unit="GiB/h"),
                           "context": "measured for this write loop over 604 s; not a property of Cloud SQL and not upstream's workload"})
    doc["metrics"].append({"name": "wal.retained_after_sync", "unit": "bytes", "status": "observed", "source": "cases.json C10", "aggregation": "last",
                           "summary": V(c10["retained_after_sync"], "observed", unit="bytes")})
    doc["metrics"].append({"name": "wal.disk_fill_time", "unit": "h", "status": "hypothesis", "source": "doc 33 §8.8 extrapolation", "aggregation": "last",
                           "summary": V("2-2.5", "hypothesis", unit="h", note="extrapolation at the same rate on a 10 GiB disk without auto-resize; not measured"),
                           "extrapolation": True})
    c09 = next(c for c in cases["cases"] if c["id"] == "C09")["observed"]
    c11 = next(c for c in cases["cases"] if c["id"] == "C11")["observed"]
    for name, val, src in (("recovery.restart_operation", c09["operation_s"], "C09"), ("recovery.reachable_after_restart", c09["reachable_after_s"], "C09"),
                           ("recovery.stop", c11["stop_s"], "C11"), ("recovery.start", c11["start_s"], "C11"),
                           ("recovery.reachable_after_start", c11["reachable_after_start_s"], "C11")):
        doc["metrics"].append({"name": name, "unit": "s", "status": "observed", "source": f"cases.json {src}", "aggregation": "last",
                               "summary": V(val, "observed", unit="s")})
    doc["metrics"].append({"name": "lifecycle.instance_creation", "unit": "s", "status": "observed", "source": "timeline.json", "aggregation": "last",
                           "summary": V(_secs(tl["instance_requested_at"], tl["instance_runnable_at"]), "observed", unit="s")})
    doc["metrics"].append({"name": "lifecycle.cleanup", "unit": "s", "status": "observed", "source": "timeline.json", "aggregation": "last",
                           "summary": V(_secs(tl["cleanup_started"], tl["cleanup_finished"]), "observed", unit="s")})
    doc["metrics"].append({"name": "lifecycle.iam_propagation", "unit": "s", "status": "observed", "source": "timeline.json", "aggregation": "last",
                           "summary": V(tl["iam_propagated_s"], "observed", unit="s")})
    for k, u in (("db.cpu.utilization", "percent"), ("db.memory.utilization", "percent"), ("db.disk.bytes_used", "bytes"),
                 ("db.disk.io_ops", "count"), ("db.network.bytes", "bytes")):
        doc["metrics"].append({"name": k, "unit": u, "status": "not_collected", "source": "retrospective builder",
                               "context": "Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs)"})
    doc["failures"] = [
        {"id": "S02-P1", "description": "gcloud sql instances create has no --labels flag", "status": "observed",
         "recovery": "labels applied through the Admin API once RUNNABLE (fixed in the run)", "evidence": "doc 33 §8.7"},
        {"id": "S02-P2", "description": "proxy --gcloud-auth needed the isolated gcloud on PATH", "status": "observed",
         "recovery": "PATH fixed before any case", "evidence": "doc 33 §8.7"},
        {"id": "S02-P3", "description": "budget creation USER_PROJECT_DENIED right after enabling the Budgets API", "status": "observed",
         "recovery": "retry about 90 s later succeeded; fail-closed order stopped provisioning before the instance", "evidence": "doc 33 §8.7"},
        {"id": "S02-C09", "description": "instance restart", "status": "observed", "recovery": "slot and confirmed_flush_lsn kept; sync rc 0",
         "recovery_time": V(c09["total_s"], "observed", unit="s"), "evidence": "cases.json C09"},
        {"id": "S02-C11", "description": "instance stop and start", "status": "observed", "recovery": "reachable after start; slot kept",
         "recovery_time": V(c11["start_s"], "observed", unit="s"), "evidence": "cases.json C11"}]
    s = sett
    ip = s.get("ipConfiguration") or {}
    eff = [("engine.version", desc.get("databaseInstalledVersion"), None), ("tier", s["tier"], None),
           ("storage.size", float(s["dataDiskSizeGb"]), "GiB"), ("storage.type", s["dataDiskType"], None),
           ("storage.auto_resize", s["storageAutoResize"], None), ("availability", s["availabilityType"], None),
           ("backups.enabled", s["backupConfiguration"]["enabled"], None), ("deletion_protection", s["deletionProtectionEnabled"], None),
           ("network.public_ip", ip.get("ipv4Enabled"), None), ("network.tls_mode", ip.get("sslMode"), None),
           ("network.authorized_networks", len(ip.get("authorizedNetworks") or []), "count"),
           ("connector_enforcement", s["connectorEnforcement"], None), ("edition", s["edition"], None)]
    eff += [(f"flag.{f['name']}", f["value"], None) for f in s.get("databaseFlags", [])]
    c01 = next(c for c in cases["cases"] if c["id"] == "C01")["observed"]
    eff += [(f"pg.{k}", v, None) for k, v in sorted(c01.items()) if k in ("wal_level", "max_replication_slots", "max_wal_senders", "max_slot_wal_keep_size", "server_version")]
    db = _resource(inv["sql_instances"][0]["name"], "database", "sqladmin.Instance", "persistence", True, False,
                   "inventory-provisioned.json (RUNNABLE)", "cleanup.log (deleted, rc 0; instances left: none)")
    db["effective_config"] = [{"key": k, "value": V(v, "observed", unit=u, source="instance-settings.json / cases.json C01")} for k, v, u in eff if v is not None]
    res = [_resource("campaign-project", "project_or_account", "cloudresourcemanager.Project", "campaign", True, False,
                     "inventory-provisioned.json", "inventory-after-cleanup.json", "DELETE_REQUESTED, billing disabled; not final deletion"), db]
    res += [_resource(f"service-account-{i + 1}", "identity", "iam.ServiceAccount", "identity_security", True, False,
                      "inventory-provisioned.json", "cleanup.log (deleted, rc 0)") for i in range(len(inv["service_accounts"]))]
    res.append(_resource("spike-budget", "budget", "billingbudgets.Budget", "lifecycle", True, False, "inventory-provisioned.json (budgets: 1)",
                         "cleanup.log rc 0 and budget-confirmation.json (owner, console)"))
    doc["resources"] = res
    doc["configuration"] = [{"key": "window", "value": V(pre["deadlines_s_from_t0"]["window"], "observed", unit="s", source="preflight.json")},
                            {"key": "cleanup_start_deadline", "value": V(pre["deadlines_s_from_t0"]["cleanup_start"], "observed", unit="s", source="preflight.json")},
                            {"key": "emergency_end_deadline", "value": V(pre["deadlines_s_from_t0"]["emergency_end"], "observed", unit="s", source="preflight.json")}]
    c08 = next(c for c in cases["cases"] if c["id"] == "C08")
    doc["dataset"] = {"generator": "upstream legacy_db/seed/generate_legacy_data.py (unchanged)", "synthetic": True,
                      "volume": [{"key": "cdc.changes", "value": V(200, "observed", unit="count", source="doc 33 §8.7 C08")},
                                 {"key": "c08.duration", "value": V(c08["s"], "observed", unit="s", source="cases.json C08")}]}
    keys = sum(len(v) for v in inv["keys_user_managed"].values())
    doc["security"]["controls"] = [
        {"key": "user_managed_keys", "value": V(keys, "observed", unit="count", source="inventory-provisioned.json", evidence="inventory-provisioned.json")},
        {"key": "network.authorized_networks", "value": V(len(ip.get("authorizedNetworks") or []), "observed", unit="count", source="instance-settings.json")},
        {"key": "postgres.superuser", "value": V(c01["postgres_rolsuper"], "observed", source="cases.json C01")},
        {"key": "audit.events", "value": not_collected("Cloud Logging API not enabled in S-02")}]
    doc["security"]["findings"] = [
        {"id": "S02-C03", "severity": "unknown", "status": "observed", "component": "Cloud SQL Admin API users",
         "note": "Admin-API users are members of cloudsqlsuperuser (CREATEROLE, CREATEDB); upstream's CDC user should be a plain SQL role"}]
    doc["platform"]["gcp"] = {"schema": "pdr.cec.platform.gcp/1.0", "project_ref": "<s02-project>", "organization": "none",
                              "labels": inv["project"]["labels"],
                              "cloud_sql": {"edition": s["edition"], "maintenance_version": desc.get("maintenanceVersion"),
                                            "operations": [o["operationType"] for o in inv["sql_operations"]]}}
    doc["cleanup"] = {"status": "observed", "verified_by": "inventory-after-cleanup.json (DELETE_REQUESTED, billing disabled); owner console check of the budget",
                      "started_at": tl["cleanup_started"], "finished_at": tl["cleanup_finished"],
                      "residuals": [{"key": "project.delete_requested", "value": V(True, "observed", note="recoverable for about 30 days; not restored")},
                                    {"key": "budget.listable_after_deletion", "value": V(after["budgets"], "observed")}]}
    doc["costs"] = _costs("S-02", "after the billing delay; with G-08/S-01 not before 2026-12-15T23:13Z and after the period closes")
    files = sorted(p for p in d.iterdir() if p.is_file())
    doc["provenance"] = {"sources": _sources(files, [doc33]), "generator": _gen(commit),
                         "transformations": ["read the preserved S-02 files", "case outcomes as classified by the owner in A-12 (doc 33 §8.7): C03 failed, C12 and C13 not measured; raw statuses kept in findings; C13b folded into C13",
                                             "C10 samples copied unchanged; growth rate copied; extrapolation marked hypothesis",
                                             "costs from cost/ledger.json through eef.core.finance", EEF17_NOTE]}
    doc["limitations"] = [RETRO_NOTE, "finding severities are unknown: the original evidence assigns none, and the builder does not invent one",
                          "Monitoring metrics and audit events were not collected (APIs not enabled; not authorized)",
                          "4.05 GiB/h describes the C10 write loop on that instance only; it is not a Cloud SQL property",
                          "C12 revocation time and C13 slot removal were not measured and were not repeated",
                          "the budget's absence after project deletion was confirmed manually in the console",
                          "definitive cost pending"]
    return doc


BUILDERS = {"g08": build_g08, "s01": build_s01, "s02": build_s02}

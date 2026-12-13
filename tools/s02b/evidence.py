"""S-02B evidence document in the Common Evidence Contract pdr.cec/1.0 (A-17 §5; doc 36 §5).

Uses the published kit 1.0.0 parts as they are (`eef.core.assemble`, `eef.core.status`,
`eef.core.contract`) and the GCP reference adapter (`eef.providers.gcp.collectors`: Cloud SQL,
Monitoring, Logging audit, IAM). Nothing in `eef/` is changed. Input: the run record that S-02B's
battery would write (see `tools/s02b/synthetic.py` for its shape), plus optional raw API
responses for the adapters. A record with `mode: "simulated"` produces a document with
`collection_mode: simulated` and status `simulated` throughout, so a rehearsal can never pass
for a measurement.
"""

from __future__ import annotations

from eef.core import assemble
from eef.core.checkpoints import CHECKPOINTS
from eef.core.status import V, not_collected, pending
from eef.providers.gcp import collectors as G

APP = {"repository": "matheusjo83/payer-data-readiness-gcp", "version": "v0.4.0",
       "upstream": {"tag": "v3.10.0", "commit": "659ffa0de138ac3d9293a1387317a6646c96acaa"}}
CASE_TITLES = {
    "C03": "least privilege of the CDC user (variants A Admin API, B SQL CREATE ROLE, C IAM database authentication)",
    "C03-neg": "operations denied to the CDC user and to the negative control",
    "C10b": "retained WAL rate under upstream's own write workload (stalled slot)",
    "C13": "replication slot removal verified before access is revoked",
    "C12-sql": "revocation of the REPLICATION attribute (new and existing sessions)",
    "C12-connector": "revocation of the connector role: time until new connections are refused",
}


def _st(run: dict) -> str:
    return "simulated" if run["mode"] == "simulated" else "observed"


def _test(tid: str, outcome: str, status: str, finding: str, evidence: str, duration=None) -> dict:
    t = {"id": tid, "title": CASE_TITLES[tid], "outcome": outcome, "status": status, "finding": finding, "evidence": evidence}
    if duration is not None:
        t["duration"] = duration
    return t


def _outcome(raw_outcome: str, st: str) -> tuple[str, str]:
    """Outcome and status for a case; never upgrades (failed stays failed, not_measured stays)."""
    if raw_outcome in ("passed", "observed"):
        return raw_outcome, st
    if raw_outcome == "failed":
        return "failed", "failed"
    if raw_outcome == "partial":
        return "partial", "partial"
    return "not_measured", "not_collected"


def build(run: dict, raw: dict | None = None, collection: dict | None = None) -> dict:
    """collection: EEF-19 collector results (tools/s02b/collectors.py, campaign_sim.py); optional."""
    raw = raw or {}
    col = collection or {}
    res = col.get("results", {})
    st = _st(run)
    exp = {"id": run["experiment"]["id"], "title": "S-02B Cloud SQL least privilege, revocation, slot removal and WAL guard",
           "kind": "campaign", "authorization": run["experiment"].get("authorization", "not authorized (A-17 preparation)"),
           "collection_mode": "simulated" if st == "simulated" else "live",
           "classification": {"status": st if st == "simulated" else run["experiment"].get("classification_status", "partial"),
                              "summary": run["experiment"]["summary"]},
           "window": run["experiment"]["window"]}
    doc = assemble.skeleton(exp, {"name": "gcp", "region": V("us-central1", st, source="campaign plan")},
                            {**APP, "commit": run["commit"]})
    for name, fn in (("cloud_sql", G.n_cloud_sql), ("monitoring", G.n_monitoring), ("iam", G.n_iam), ("logging_audit", G.n_logging_audit)):
        if name in raw:
            assemble.merge(doc, fn(raw[name], st, "provisioned"))
    cps = []
    for name in CHECKPOINTS:
        c = run["checkpoints"].get(name)
        if c is None:
            cps.append({"name": name, "status": "not_collected", "source": "S-02B run record", "errors": [],
                        "limitations": ["no record for this checkpoint in the run"]})
            continue
        cp = {"name": name, "status": c["status"] if c["status"] != "observed" else st, "source": c.get("source", "S-02B run record"),
              "errors": c.get("errors", []), "limitations": c.get("limitations", [])}
        if c.get("started_at"):
            cp.update(started_at=c["started_at"], ended_at=c.get("ended_at", c["started_at"]))
            if c.get("duration_s") is not None:
                cp["duration"] = V(c["duration_s"], st, unit="s")
        cps.append(cp)
    doc["lifecycle"]["checkpoints"] = cps
    doc["lifecycle"]["events"] += [{"at": e["at"], "name": e["name"], "source": e.get("source", "S-02B journal"), "status": st}
                                   for e in run.get("events", [])]
    doc["lifecycle"]["events"].sort(key=lambda e: e["at"])

    # C03 privileges
    pv = run.get("privileges")
    if pv:
        o, s = _outcome(pv["comparison"]["c03"], st)
        doc["tests"].append(_test("C03", o, s, f"recommended variant {pv['comparison']['recommended']}; " +
                                  "; ".join(f"{v}: {r['status']}" for v, r in sorted(pv["comparison"]["variants"].items())),
                                  "S-02B privileges.json"))
        for v, r in sorted(pv["variants"].items()):
            for k in ("rolsuper", "rolcreaterole", "rolcreatedb", "rolreplication", "rolbypassrls"):
                if k in r.get("attributes", {}):
                    doc["security"]["controls"].append({"key": f"pg.cdc_role.variant_{v.lower()}.{k[3:]}",
                                                        "value": V(bool(r["attributes"][k]), st, source="pg_roles")})
            doc["security"]["controls"].append({"key": f"pg.cdc_role.variant_{v.lower()}.forbidden_memberships",
                                                "value": V(sum("forbidden membership" in f for f in r["findings"]), st, unit="count",
                                                           source="pg_auth_members (recursive)")})
        for v, r in sorted(pv["variants"].items()):
            for f in r["findings"]:
                doc["security"]["findings"].append({"id": f"S02B-C03-{v}-{len(doc['security']['findings']) + 1}", "severity": "unknown",
                                                    "status": st, "component": f"CDC role, variant {v}", "note": f})
    else:
        doc["tests"].append(_test("C03", "not_measured", "not_collected", "no privilege record", "S-02B run record"))

    # C10b WAL
    wal = run.get("wal")
    if wal and wal.get("samples"):
        doc["metrics"].append({"name": "wal.retained", "unit": "bytes", "status": st, "source": "pg_replication_slots (read-only query)",
                               "interval_s": wal.get("interval_s"), "aggregation": "sample",
                               "samples": [{"t": x["t"], "value": x["retained_bytes"]} for x in wal["samples"]],
                               "context": wal.get("context", "one unconsumed logical slot under upstream's write workload")})
        rate = wal.get("rate") or {}
        if rate.get("value") is not None:
            doc["metrics"].append({"name": "wal.retained_growth", "unit": "GiB/h", "status": st, "source": "least-squares slope over the samples",
                                   "aggregation": "rate", "summary": V(rate["value"], st, unit="GiB/h"),
                                   "context": f"window {rate.get('window_s')} s, this workload only"})
        est = (wal.get("last_assessment") or {}).get("estimate") or {}
        if est.get("minutes_to_cleanup_line") is not None:
            doc["metrics"].append({"name": "wal.minutes_to_cleanup_line", "unit": "min", "status": "hypothesis",
                                   "source": "tools/s02b/wal_guard.py estimate", "aggregation": "last", "extrapolation": True,
                                   "summary": V(est["minutes_to_cleanup_line"], "hypothesis", unit="min", note="constant-rate extrapolation; not a measurement")})
        o, s = _outcome("observed", st)
        doc["tests"].append(_test("C10b", o, s, f"guard level {((wal.get('last_assessment') or {}).get('level'))}; guard mode observe/simulate, nothing executed",
                                  "S-02B wal.json"))
    else:
        doc["tests"].append(_test("C10b", "not_measured", "not_collected", "no WAL samples", "S-02B run record"))
        doc["metrics"].append({"name": "wal.retained", "unit": "bytes", "status": "not_collected", "source": "S-02B run record"})
    disk = [s for s in (col.get("wal") or {}).get("samples", []) if s.get("disk_used_bytes") is not None]
    if disk:
        t0 = col["wal"]["samples"][0]["t"]
        doc["metrics"].append({"name": "db.disk.bytes_used", "unit": "bytes", "status": st, "aggregation": "sample", "interval_s": 30,
                               "source": "Google API: Cloud Monitoring cloudsql.googleapis.com/database/disk/bytes_used (M08)",
                               "samples": [{"t": s["t"] - t0, "value": s["disk_used_bytes"]} for s in disk],
                               "context": "newest point of each read; stale or missing points are left out (unknown, never zero)"})
    opt = res.get("M09")
    if opt:
        for s in (opt.get("data") or {}).get("series", []):
            name = "db." + s["metric"].split("database/", 1)[1].replace("/", ".")
            doc["metrics"].append({"name": name, "unit": "percent" if "utilization" in name else "count",
                                   "status": st if s["status"] == st else "not_collected",
                                   "source": "Google API: Cloud Monitoring (M09, optional)",
                                   "context": s.get("reason") or "optional metric"})
    if "monitoring" not in raw and not disk:
        for k, u in (("db.disk.bytes_used", "bytes"), ("db.cpu.utilization", "percent")):
            doc["metrics"].append({"name": k, "unit": u, "status": "not_collected", "source": "S-02B run record",
                                   "context": "Cloud Monitoring not collected in this run"})

    # C13 slots, then C12 revocation (order kept in the document)
    c13 = run.get("c13")
    if c13:
        o, s = _outcome(c13["outcome"], st)
        doc["tests"].append(_test("C13", o, s, f"{c13['result']}: " + c13.get("reason", f"left {c13.get('left')}"), "S-02B slots.json"))
        if "left" in c13:
            doc["security"]["controls"].append({"key": "replication_slots.left", "value": V(len(c13["left"]), st, unit="count",
                                                                                            source="pg_replication_slots after removal")})
    else:
        doc["tests"].append(_test("C13", "not_measured", "not_collected", "no slot-removal record", "S-02B run record"))
    c12 = run.get("c12") or {}
    sql = c12.get("sql_attribute")
    if sql:
        o, s = _outcome(sql["outcome"], st)
        doc["tests"].append(_test("C12-sql", o, s, sql["finding"], "S-02B revocation.json"))
    else:
        doc["tests"].append(_test("C12-sql", "not_measured", "not_collected", "no record", "S-02B run record"))
    reps = c12.get("connector") or []
    if reps:
        dist = c12["distribution"]
        measured = [r for r in reps if r["result"] == "measured"]
        outcome = "observed" if measured or any(r["result"] == "not_observed_within_timeout" for r in reps) else "not_measured"
        o, s = _outcome(outcome, st)
        doc["tests"].append(_test("C12-connector", o, s, f"results {dist['results']}" +
                                  (f"; denial after {dist['min']}-{dist['max']} s (median {dist['median']})" if measured else ""),
                                  "S-02B revocation.json"))
        if measured:
            doc["metrics"].append({"name": "revocation.connector_denial", "unit": "s", "status": st, "source": "fresh-proxy probes, confirmed denials",
                                   "aggregation": "sample", "interval_s": reps[0]["params"]["interval_s"],
                                   "samples": [{"t": i, "value": r["denial_after_s"]} for i, r in enumerate(measured)],
                                   "context": "t is the repetition index; values are seconds from the role removal to a confirmed refusal"})
    else:
        doc["tests"].append(_test("C12-connector", "not_measured", "not_collected", "no record", "S-02B run record"))

    doc["failures"] = [dict(f, status=st if f.get("status") == "observed" else f.get("status", st)) for f in run.get("failures", [])]
    cl = run.get("cleanup")
    doc["cleanup"] = ({"status": st, "verified_by": cl["verified_by"], "started_at": cl["started_at"], "finished_at": cl["finished_at"],
                       "residuals": [{"key": k, "value": V(v, st)} for k, v in sorted(cl.get("residuals", {}).items())]}
                      if cl else {"status": "not_collected"})
    audit = (res.get("M10-after-deletion") or res.get("M10-before-cleanup") or {}).get("data") or {}
    if audit.get("events") is not None:
        ev = audit["events"]
        doc["security"]["controls"].append({"key": "audit.events", "value": V(len(ev), st, unit="count",
                                            source="Google API: Cloud Logging Admin Activity (M10), summarized; raw entries not kept")})
        doc["security"]["controls"].append({"key": "audit.denied_or_failed_calls", "value": V(sum(1 for e in ev if e["status"]), st, unit="count",
                                            source="M10 summary")})
    elif "logging_audit" not in raw:
        doc["security"]["controls"].append({"key": "audit.events", "value": not_collected("Cloud Logging audit not collected in this run")})
    ids = (res.get("M12-provisioned") or res.get("M12") or {}).get("data") or {}
    if "user_managed_keys_total" in ids:
        total = ids["user_managed_keys_total"]
        doc["security"]["controls"].append({"key": "user_managed_keys", "value": V(total, st, unit="count", source="Google API: IAM keys.list USER_MANAGED (M12)")
                                            if total is not None else not_collected("a key listing failed: not zero")})
    post = ((res.get("M13") or {}).get("data") or {}).get("checks")
    if post and doc["cleanup"].get("residuals") is not None:
        for k, v in sorted(post.items()):
            val = V(v["verdict"], st, source="M13 independent post-cleanup audit (owner identity)") \
                if v["verdict"] not in ("unverified", "unverifiable", "unavailable", "implied_by_project_deletion") else \
                not_collected(f"post-cleanup check {v['verdict']} ({v.get('reason') or v.get('detail') or 'no answer'}): not proof of deletion")
            doc["cleanup"]["residuals"].append({"key": f"post_cleanup.{k}", "value": val})
    if col:
        doc["extensions"]["pdr.gcp.s02b.collection/1.0"] = {
            "collectors": [{"id": k, "source_kind": r["source_kind"], "status": r["status"], "methods": sorted(set(r["methods"])),
                            "errors": [e["kind"] for e in r["errors"]], "limitations": r.get("limitations", [])}
                           for k, r in sorted(res.items())],
            "independent_verification": col.get("verification", []),
            "wal_guard": {"mode": "simulate", "executed": False,
                          "levels": [a["level"] for a in (col.get("wal") or {}).get("assessments", [])]},
            "safety_budget": {k: (col.get("budget") or {}).get(k) for k in ("lead_time_min", "time_threshold_covers_lead", "findings", "status")},
            "sanitization": "EEF-20 (tools/security/evidence_sanitizer.py) before persistence; reports published through "
                            "tools/security/safe_publish.py (A201-F1)",
            "stop_confirmation": {k: (col.get("stop") or {}).get(k) for k in ("status", "action", "criteria", "residual_retained_bytes",
                                                                               "executed")} if col.get("stop") else None,
            "post_cleanup_audit": {"identity": (res.get("M13") or {}).get("identity"),
                                   "audit_status": ((res.get("M13") or {}).get("data") or {}).get("audit_status"),
                                   "open": ((res.get("M13") or {}).get("data") or {}).get("open"),
                                   "cleanup_claim": ((res.get("M13") or {}).get("data") or {}).get("cleanup_claim")} if res.get("M13") else None,
            "isolation": col.get("isolation")}
    est = (run.get("costs") or {}).get("estimate_usd")
    doc["costs"] = {"original_currency": "USD", "reconciliation": {"status": "pending"}, "entries": [
        {"kind": "authorized_envelope", "currency": "USD", "value": pending("proposed USD 0.50 for S-02B; not authorized", unit="USD"),
         "source": "doc 36 §7"},
        {"kind": "estimate", "currency": "USD", "value": V(est, "estimated", unit="USD", note="gross list prices, doc 36 §7") if est is not None
         else pending("no estimate", unit="USD"), "source": "doc 36 §7"}] +
        [{"kind": k, "currency": "USD", "value": pending("read by the owner after the billing delay; never zero", unit="USD"),
          "source": "Cloud Billing Reports (owner)"} for k in ("billed_gross", "credits", "discounts", "net")]}
    doc["provenance"] = {"sources": [dict(x, role=x.get("role", "original")) for x in run.get("sources", [])],
                         "generator": {"name": "tools.s02b.evidence", "version": "0.3.0"},
                         "transformations": ["run record mapped to pdr.cec/1.0 with eef kit 1.0.0 (unchanged)",
                                             "Cloud SQL, Monitoring, IAM and audit fragments through eef.providers.gcp.collectors",
                                             "EEF-19 collector summaries (tools/s02b/collectors.py) when given: Google API and PostgreSQL sources kept apart",
                                             "case outcomes copied; failed and not measured never upgraded"]}
    doc["limitations"] = list(run.get("limitations", []))
    if st == "simulated":
        doc["limitations"].insert(0, "simulated: offline rehearsal data, not a measurement; Cloud SQL behaviour is not shown by this document")
    doc["platform"]["gcp"] = {"schema": "pdr.cec.platform.gcp/1.0", "project_ref": "<s02b-project>", "organization": "none",
                              **(doc["platform"].get("gcp") or {})}
    return doc

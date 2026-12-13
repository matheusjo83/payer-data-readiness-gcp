"""EEF-19: S-02B evidence collectors M01-M14 (doc 36 §6 matrix; doc 38). Offline in A-20.

Each collector returns a `Result` (a dict) with:
- `id` (matrix entry), `source_kind`: `gcp_api` (a Google API answered), `postgresql` (a
  read-only query through the connector) or `manual` (the owner reads it; nothing collected);
- `status`: the run's evidence level on success (`simulated` in rehearsals, `observed` in a live
  run), `partial` when part failed or a listing is incomplete, `not_collected` when nothing could
  be read, `pending` for manual items;
- `methods`: the API methods or SQL statements used (for the permission audit, doc 38 §5);
- `data`: a summary built for the evidence, never a raw response (raw audit entries, headers and
  tokens are not kept; EEF-20 sanitizes again before anything is written);
- `errors`: classified failures (`tools/s02b/api.py` kinds), with no response body.

Rules: missing data is `null`/`not_collected`, never zero; a failed call never means "absent";
a collector never raises into the runner except for programming errors, so cleanup is never
blocked by collection. Collectors are read-only: the API client refuses non-GET methods and the
SQL statements are SELECTs (tested).
"""

from __future__ import annotations

import datetime as dt
from typing import Callable

from tools.s02b import api as A
from tools.s02b import errors as E
from tools.s02b import privileges as P
from tools.s02b import wal_guard as W

CRM = "https://cloudresourcemanager.googleapis.com/v3"
BILLING = "https://cloudbilling.googleapis.com/v1"
BUDGETS = "https://billingbudgets.googleapis.com/v1"
USAGE = "https://serviceusage.googleapis.com/v1"
SQLADMIN = "https://sqladmin.googleapis.com/v1"
MONITORING = "https://monitoring.googleapis.com/v3"
LOGGING = "https://logging.googleapis.com/v2"
IAM = "https://iam.googleapis.com/v1"

# API method -> (permission, service, identity, sensitivity). The permission names are from the
# public IAM reference [D]; the ones marked "verify" must be confirmed in the G-14 dry run.
METHODS = {
    "cloudresourcemanager.projects.get": ("resourcemanager.projects.get", "cloudresourcemanager.googleapis.com", "evidence_sa", "low"),
    "cloudbilling.projects.getBillingInfo": ("resourcemanager.projects.get (verify: billing.resourceAssociations.list on the account)",
                                             "cloudbilling.googleapis.com", "owner", "moderate: names the billing account (sanitized)"),
    "serviceusage.services.list": ("serviceusage.services.list", "serviceusage.googleapis.com", "evidence_sa", "low"),
    "billingbudgets.budgets.list": ("billing.budgets.list (on the billing account)", "billingbudgets.googleapis.com", "owner",
                                    "moderate: budget ids and amounts (ids pseudonymized)"),
    "sqladmin.instances.get": ("cloudsql.instances.get", "sqladmin.googleapis.com", "evidence_sa", "low"),
    "sqladmin.instances.list": ("cloudsql.instances.list", "sqladmin.googleapis.com", "evidence_sa", "low"),
    "sqladmin.operations.list": ("cloudsql.instances.get (verify)", "sqladmin.googleapis.com", "evidence_sa", "low: operation ids pseudonymized"),
    "sqladmin.users.list": ("cloudsql.users.list", "sqladmin.googleapis.com", "evidence_sa", "low: user names only, no passwords returned"),
    "monitoring.timeSeries.list": ("monitoring.timeSeries.list", "monitoring.googleapis.com", "evidence_sa", "low"),
    "logging.entries.list": ("logging.logEntries.list", "logging.googleapis.com", "evidence_sa",
                             "high in raw form (caller IP, principals): only summaries are kept, sanitized by EEF-20"),
    "iam.serviceAccounts.list": ("iam.serviceAccounts.list", "iam.googleapis.com", "evidence_sa", "moderate: e-mails pseudonymized"),
    "iam.serviceAccounts.keys.list": ("iam.serviceAccountKeys.list", "iam.googleapis.com", "evidence_sa", "low: key ids not kept, counts only"),
}
SQL_STATEMENTS = {"role_attributes": P.ROLE_ATTRIBUTES_SQL, "memberships": P.MEMBERSHIPS_SQL, **W.READ_ONLY_QUERIES, "health": "SELECT 1"}

DISK_METRICS = ("cloudsql.googleapis.com/database/disk/bytes_used", "cloudsql.googleapis.com/database/disk/quota")
OPTIONAL_METRICS = ("cloudsql.googleapis.com/database/cpu/utilization", "cloudsql.googleapis.com/database/memory/utilization",
                    "cloudsql.googleapis.com/database/postgresql/num_backends")
METRIC_MAX_AGE_S = 300.0   # Cloud SQL samples every 60 s and may show them up to ~210 s later [D]; older = stale
AUDIT_LOG = "cloudaudit.googleapis.com%2Factivity"


def _iso(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _epoch(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


class Ctx:
    """What a collector needs: the client factory, the evidence level, identifiers (placeholders in
    rehearsals) and a wall clock for metric ages."""

    def __init__(self, client: Callable[[], A.ApiClient], level: str = "simulated", project: str = "<s02b-project>",
                 instance: str = "<instance>", billing_account: str = "<billing-account>", now: Callable[[], float] | None = None,
                 pg: Callable[[str, str], tuple[str, list]] | None = None):
        self.client, self.level, self.project, self.instance, self.billing = client, level, project, instance, billing_account
        self.now = now or (lambda: dt.datetime.now(dt.UTC).timestamp())
        self.pg = pg


def _result(cid: str, kind: str, ctx: Ctx) -> dict:
    return {"id": cid, "source_kind": kind, "status": ctx.level, "methods": [], "data": {}, "errors": [], "limitations": []}


def _finish(r: dict, ctx: Ctx, parts_ok: int, parts: int, incomplete: bool = False) -> dict:
    if parts_ok == 0 and parts:
        r["status"] = "not_collected"
    elif parts_ok < parts or incomplete:
        r["status"] = "partial"
    else:
        r["status"] = ctx.level
    return r


def _call(r: dict, fn: Callable[[], object], method: str):
    """Run one API read; record the method and any classified error. Returns (ok, value)."""
    r["methods"].append(method)
    try:
        return True, fn()
    except A.ApiError as e:
        r["errors"].append(e.as_dict())
        return False, None


# ------------------------------------------------------------------------------------- GCP APIs
def m01_preflight(ctx: Ctx) -> dict:
    r = _result("M01", "gcp_api", ctx)
    c = ctx.client()
    ok1, proj = _call(r, lambda: c.get(f"{CRM}/projects/{ctx.project}", api_method="cloudresourcemanager.projects.get"),
                      "cloudresourcemanager.projects.get")
    ok2, bill = _call(r, lambda: c.get(f"{BILLING}/projects/{ctx.project}/billingInfo", api_method="cloudbilling.projects.getBillingInfo"),
                      "cloudbilling.projects.getBillingInfo")
    ok3, svc = _call(r, lambda: c.list(f"{USAGE}/projects/{ctx.project}/services", "services", {"filter": "state:ENABLED"},
                                       "serviceusage.services.list"), "serviceusage.services.list")
    if ok1:
        r["data"]["project"] = {"state": proj.get("state"), "labels": proj.get("labels", {}), "parent_kind": (proj.get("parent") or "").split("/")[0] or None}
    if ok2:
        r["data"]["billing"] = {"enabled": bill.get("billingEnabled"), "account": bill.get("billingAccountName")}
    if ok3:
        items, meta = svc
        r["data"]["enabled_apis"] = sorted(s.get("config", {}).get("name") or s.get("name", "").rsplit("/", 1)[-1] for s in items)
        r["data"]["enabled_apis_complete"] = meta["complete"]
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, sum((ok1, ok2, ok3)), 3, ok3 and not svc[1]["complete"])


def m02_budget(ctx: Ctx) -> dict:
    r = _result("M02", "gcp_api", ctx)
    c = ctx.client()
    ok, got = _call(r, lambda: c.list(f"{BUDGETS}/billingAccounts/{ctx.billing}/budgets", "budgets", api_method="billingbudgets.budgets.list"),
                    "billingbudgets.budgets.list")
    if ok:
        items, meta = got
        mine = [b for b in items if ctx.project in str((b.get("budgetFilter") or {}).get("projects", []))]
        r["data"] = {"budgets_for_project": len(mine), "listing_complete": meta["complete"],
                     "thresholds": sorted({t.get("thresholdPercent") for b in mine for t in b.get("thresholdRules", [])} - {None})}
        if not mine:
            r["limitations"].append("no budget scoped to the campaign project was listed" + ("" if meta["complete"] else " (listing incomplete)"))
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, int(ok), 1, ok and not got[1]["complete"])


def m03_sql_config(ctx: Ctx) -> dict:
    """Effective configuration (instances.get, kept for the eef cloud_sql normalizer) and the
    operations log (operational events)."""
    r = _result("M03", "gcp_api", ctx)
    c = ctx.client()
    base = f"{SQLADMIN}/projects/{ctx.project}/instances/{ctx.instance}"
    ok1, inst = _call(r, lambda: c.get(base, api_method="sqladmin.instances.get"), "sqladmin.instances.get")
    ok2, ops = _call(r, lambda: c.list(f"{SQLADMIN}/projects/{ctx.project}/operations", "items", {"instance": ctx.instance},
                                       "sqladmin.operations.list"), "sqladmin.operations.list")
    if ok1:
        keep = {k: inst.get(k) for k in ("name", "databaseVersion", "state", "gceZone", "region", "instanceType")}
        s = inst.get("settings") or {}
        keep["settings"] = {k: s.get(k) for k in ("tier", "edition", "dataDiskSizeGb", "dataDiskType", "storageAutoResize", "availabilityType",
                                                   "connectorEnforcement", "databaseFlags", "backupConfiguration", "activationPolicy")}
        ipc = s.get("ipConfiguration") or {}
        keep["settings"]["ipConfiguration"] = {"ipv4Enabled": ipc.get("ipv4Enabled"), "sslMode": ipc.get("sslMode"),
                                               "authorizedNetworks": [{"name": "<network>"} for _ in ipc.get("authorizedNetworks") or []]}
        r["data"]["instance"] = keep
    if ok2:
        items, meta = ops
        r["data"]["operations"] = sorted(({"type": o.get("operationType"), "status": o.get("status"), "insert": o.get("insertTime"),
                                           "start": o.get("startTime"), "end": o.get("endTime"),
                                           "error": bool((o.get("error") or {}).get("errors"))} for o in items),
                                         key=lambda o: o["insert"] or "")
        r["data"]["operations_complete"] = meta["complete"]
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, ok1 + ok2, 2, ok2 and not ops[1]["complete"])


def m04_sql_users(ctx: Ctx) -> dict:
    r = _result("M04", "gcp_api", ctx)
    c = ctx.client()
    ok, got = _call(r, lambda: c.list(f"{SQLADMIN}/projects/{ctx.project}/instances/{ctx.instance}/users", "items",
                                      api_method="sqladmin.users.list"), "sqladmin.users.list")
    if ok:
        items, meta = got
        users = [{"name": u.get("name"), "type": u.get("type", "BUILT_IN")} for u in items]
        r["data"] = {"users": sorted(users, key=lambda u: u["name"] or ""), "complete": meta["complete"]}
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, int(ok), 1, ok and not got[1]["complete"])


def _series(c: A.ApiClient, r: dict, ctx: Ctx, metric: str, start: float, end: float) -> dict:
    ok, got = _call(r, lambda: c.list(f"{MONITORING}/projects/{ctx.project}/timeSeries", "timeSeries",
                                      {"filter": f'metric.type="{metric}" AND resource.labels.database_id="{ctx.project}:{ctx.instance}"',
                                       "interval.startTime": _iso(start), "interval.endTime": _iso(end), "view": "FULL"},
                                      "monitoring.timeSeries.list"), "monitoring.timeSeries.list")
    out = {"metric": metric, "status": "not_collected", "points": [], "duplicates": 0, "out_of_order": 0, "newest_age_s": None,
           "fresh": None, "complete": None}
    if not ok:
        out["reason"] = "collection failed (" + r["errors"][-1]["kind"] + "); not zero, not absent"
        return out
    items, meta = got
    out["complete"] = meta["complete"]
    raw = []
    for ts in items:
        for p in ts.get("points", []):
            v = p.get("value", {})
            num = v.get("doubleValue", v.get("int64Value"))
            end_t = (p.get("interval") or {}).get("endTime")
            if num is None or end_t is None:
                continue
            raw.append((_epoch(end_t), float(num)))
    out["out_of_order"] = sum(1 for a, b in zip(raw, raw[1:]) if b[0] < a[0])
    dedup: dict[float, float] = {}
    for t, v in raw:
        if t in dedup:
            out["duplicates"] += 1
        dedup[t] = v
    pts = sorted(dedup.items())
    if not pts:
        out["reason"] = "no data points in the window (metric delayed or not yet written); recorded as not collected, never zero"
        return out
    out["points"] = [{"t": _iso(t), "value": v} for t, v in pts]
    out["newest_age_s"] = round(ctx.now() - pts[-1][0], 1)
    out["fresh"] = out["newest_age_s"] <= METRIC_MAX_AGE_S
    out["status"] = ctx.level if meta["complete"] else "partial"
    return out


def m08_disk(ctx: Ctx, start: float, end: float) -> dict:
    r = _result("M08", "gcp_api", ctx)
    c = ctx.client()
    series = [_series(c, r, ctx, m, start, end) for m in DISK_METRICS]
    r["data"] = {"series": series}
    ok = sum(s["status"] not in ("not_collected",) for s in series)
    stale = [s["metric"].rsplit("/", 1)[-1] for s in series if s["fresh"] is False]
    if stale:
        r["limitations"].append(f"stale metric(s) {stale}: older than {METRIC_MAX_AGE_S:.0f} s; the WAL guard treats them as unknown")
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, ok, len(series), any(s["status"] == "partial" for s in series) or bool(stale))


def m09_optional(ctx: Ctx, start: float, end: float) -> dict:
    r = _result("M09", "gcp_api", ctx)
    c = ctx.client()
    series = [_series(c, r, ctx, m, start, end) for m in OPTIONAL_METRICS]
    r["data"] = {"series": series}
    ok = sum(s["status"] != "not_collected" for s in series)
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, ok, len(series), any(s["status"] == "partial" for s in series))


def m10_audit(ctx: Ctx, start: float, end: float) -> dict:
    """Admin Activity entries, summarized. Raw entries are never kept (INC-2026-12-13-02)."""
    r = _result("M10", "gcp_api", ctx)
    c = ctx.client()
    flt = f'logName="projects/{ctx.project}/logs/{AUDIT_LOG}" AND timestamp>="{_iso(start)}" AND timestamp<="{_iso(end)}"'
    ok, got = _call(r, lambda: c.list(f"{LOGGING}/entries:list", "entries",
                                      {"resourceNames": f"projects/{ctx.project}", "filter": flt, "orderBy": "timestamp asc", "pageSize": 1000},
                                      "logging.entries.list"), "logging.entries.list")
    if not ok:
        r["data"] = {"events": None, "reason": "audit not collected; not zero"}
        r["api_attempts"] = c.attempts
        return _finish(r, ctx, 0, 1)
    items, meta = got
    seen, dup, events = set(), 0, []
    for e in items:
        iid = e.get("insertId")
        if iid in seen:
            dup += 1
            continue
        seen.add(iid)
        pp = e.get("protoPayload") or {}
        events.append({"at": e.get("timestamp"), "method": pp.get("methodName"), "service": pp.get("serviceName"),
                       "resource_type": (e.get("resource") or {}).get("type"), "resource": pp.get("resourceName"),
                       "status": (pp.get("status") or {}).get("code", 0), "principal": (pp.get("authenticationInfo") or {}).get("principalEmail"),
                       "phase": "first" if (e.get("operation") or {}).get("first") else "last" if (e.get("operation") or {}).get("last") else None})
    ooo = sum(1 for a, b in zip(events, events[1:]) if (b["at"] or "") < (a["at"] or ""))
    events.sort(key=lambda x: x["at"] or "")
    r["data"] = {"events": events, "duplicates_dropped": dup, "out_of_order": ooo, "complete": meta["complete"],
                 "note": "Admin Activity only; Data Access logs are not enabled (M11). Entries can appear late: read before cleanup and after deletion"}
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, 1, 1, not meta["complete"])


def m11_data_access(ctx: Ctx) -> dict:
    r = _result("M11", "none", ctx)
    r["status"] = "not_collected"
    r["limitations"].append("Data Access audit logs are not enabled: not recommended and not authorized (A-20 §5)")
    return r


def m12_identities(ctx: Ctx) -> dict:
    r = _result("M12", "gcp_api", ctx)
    c = ctx.client()
    ok, got = _call(r, lambda: c.list(f"{IAM}/projects/{ctx.project}/serviceAccounts", "accounts", api_method="iam.serviceAccounts.list"),
                    "iam.serviceAccounts.list")
    if not ok:
        r["api_attempts"] = c.attempts
        return _finish(r, ctx, 0, 1)
    items, meta = got
    accounts, key_ok = [], 0
    for sa in items:
        email = sa.get("email", "")
        ok_k, keys = _call(r, lambda email=email: c.get(f"{IAM}/projects/{ctx.project}/serviceAccounts/{email}/keys",
                                                        {"keyTypes": "USER_MANAGED"}, "iam.serviceAccounts.keys.list"),
                           "iam.serviceAccounts.keys.list")
        key_ok += ok_k
        accounts.append({"account": email, "display": sa.get("displayName"), "disabled": sa.get("disabled", False),
                         "user_managed_keys": len((keys or {}).get("keys", [])) if ok_k else None})
    r["data"] = {"accounts": accounts, "complete": meta["complete"],
                 "user_managed_keys_total": sum(a["user_managed_keys"] for a in accounts) if all(a["user_managed_keys"] is not None for a in accounts) else None}
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, 1 + key_ok, 1 + len(items), not meta["complete"])


def m13_post_cleanup(ctx: Ctx) -> dict:
    """Inventory after cleanup. Only positive evidence counts: a 403/404 is `unverified`, never
    `absent` (a failed read does not prove deletion)."""
    r = _result("M13", "gcp_api", ctx)
    c = ctx.client()
    checks = {}
    ok1, proj = _call(r, lambda: c.get(f"{CRM}/projects/{ctx.project}", api_method="cloudresourcemanager.projects.get"),
                      "cloudresourcemanager.projects.get")
    checks["project"] = {"state": proj.get("state"), "verdict": "delete_requested" if proj.get("state") == "DELETE_REQUESTED" else "still_active"} \
        if ok1 else {"state": None, "verdict": "unverified", "reason": r["errors"][-1]["kind"]}
    ok2, bill = _call(r, lambda: c.get(f"{BILLING}/projects/{ctx.project}/billingInfo", api_method="cloudbilling.projects.getBillingInfo"),
                      "cloudbilling.projects.getBillingInfo")
    checks["billing"] = {"enabled": bill.get("billingEnabled"), "verdict": "disabled" if bill.get("billingEnabled") is False else "enabled"} \
        if ok2 else {"enabled": None, "verdict": "unverified", "reason": r["errors"][-1]["kind"]}
    ok3, inst = _call(r, lambda: c.list(f"{SQLADMIN}/projects/{ctx.project}/instances", "items", api_method="sqladmin.instances.list"),
                      "sqladmin.instances.list")
    checks["instances"] = {"count": len(inst[0]), "verdict": "none_listed" if not inst[0] and inst[1]["complete"] else "present"} \
        if ok3 else {"count": None, "verdict": "unverified", "reason": r["errors"][-1]["kind"]}
    ok4, sas = _call(r, lambda: c.list(f"{IAM}/projects/{ctx.project}/serviceAccounts", "accounts", api_method="iam.serviceAccounts.list"),
                     "iam.serviceAccounts.list")
    checks["service_accounts"] = {"count": len(sas[0]), "verdict": "none_listed" if not sas[0] else "present"} \
        if ok4 else {"count": None, "verdict": "unverified", "reason": r["errors"][-1]["kind"]}
    r["data"] = {"checks": checks}
    unverified = [k for k, v in checks.items() if v["verdict"] == "unverified"]
    if unverified:
        r["limitations"].append(f"unverified after cleanup: {unverified} (a failed read is not proof of deletion)")
    r["api_attempts"] = c.attempts
    return _finish(r, ctx, sum((ok1, ok2, ok3, ok4)), 4)


def m14_cost(ctx: Ctx) -> dict:
    r = _result("M14", "manual", ctx)
    r["status"] = "pending"
    r["data"] = {"billed_gross": None, "note": "read by the owner in Cloud Billing Reports after the billing delay; no API, no export; never zero"}
    return r


# ----------------------------------------------------------------------------------- PostgreSQL
def _pg(ctx: Ctx, r: dict, name: str):
    sql = SQL_STATEMENTS[name]
    r["methods"].append(f"sql:{name}")
    if ctx.pg is None:
        r["errors"].append({"kind": "not_configured", "status": None, "method": f"sql:{name}", "attempts": 0})
        return False, None
    try:
        cls, rows = ctx.pg(name, sql)
    except Exception as exc:  # noqa: BLE001 - classified, never raised into the runner
        r["errors"].append({"kind": E.OTHER, "status": None, "method": f"sql:{name}", "attempts": 1, "class": type(exc).__name__})
        return False, None
    if cls != E.OK:
        r["errors"].append({"kind": cls, "status": None, "method": f"sql:{name}", "attempts": 1,
                            "infrastructure": E.is_infrastructure(cls)})
        return False, None
    return True, rows


def m05_privileges(ctx: Ctx) -> dict:
    r = _result("M05", "postgresql", ctx)
    ok1, attrs = _pg(ctx, r, "role_attributes")
    ok2, mem = _pg(ctx, r, "memberships")
    r["data"] = {"roles": attrs if ok1 else None, "memberships": mem if ok2 else None}
    return _finish(r, ctx, ok1 + ok2, 2)


def m06_slots_wal(ctx: Ctx) -> dict:
    r = _result("M06", "postgresql", ctx)
    ok1, slots = _pg(ctx, r, "slots")
    ok2, sizes = _pg(ctx, r, "database_sizes")
    ok3, sett = _pg(ctx, r, "settings")
    r["data"] = {"t": ctx.now(), "slots": slots if ok1 else None,
                 "database_bytes": int(sizes[0][0]) if ok2 and sizes and sizes[0] and sizes[0][0] is not None else None,
                 "settings": sett if ok3 else None}
    return _finish(r, ctx, ok1 + ok2 + ok3, 3)


def m07_health(ctx: Ctx) -> dict:
    r = _result("M07", "postgresql", ctx)
    ok, _rows = _pg(ctx, r, "health")
    r["data"] = {"reachable": True if ok else None}
    return _finish(r, ctx, int(ok), 1)


# ------------------------------------------------------------------------- independent checks
def verify_actions(expected: list[dict], audit: dict | None, tolerance_s: float = 300.0) -> list[dict]:
    """Cross-check actions recorded by the campaign journal against Admin Activity events (an
    independent source). `confirmed` needs a matching method within the tolerance and status 0."""
    out = []
    events = (audit or {}).get("events")
    for x in expected:
        if events is None:
            out.append({**x, "verdict": "unverifiable", "reason": "audit not collected"})
            continue
        t = _epoch(x["at"])
        hits = [e for e in events if e["method"] == x["method"] and e["at"] and abs(_epoch(e["at"]) - t) <= tolerance_s]
        if not hits:
            out.append({**x, "verdict": "not_confirmed", "reason": "no matching audit event within the tolerance (entries may be late)"})
        else:
            h = min(hits, key=lambda e: abs(_epoch(e["at"]) - t))
            out.append({**x, "verdict": "confirmed" if h["status"] == 0 else "audit_shows_failure", "audit_at": h["at"],
                        "offset_s": round(_epoch(h["at"]) - t, 1)})
    return out


REGISTRY = {"M01": m01_preflight, "M02": m02_budget, "M03": m03_sql_config, "M04": m04_sql_users, "M05": m05_privileges,
            "M06": m06_slots_wal, "M07": m07_health, "M08": m08_disk, "M09": m09_optional, "M10": m10_audit, "M11": m11_data_access,
            "M12": m12_identities, "M13": m13_post_cleanup, "M14": m14_cost}

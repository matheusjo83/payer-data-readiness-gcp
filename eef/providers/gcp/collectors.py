"""GCP collectors: interface plus offline adapters (A-14 §6).

`GcpCollector(spec).collect(ctx)` returns a contract fragment (eef.core.assemble). In kit 1.0
the only mode is offline: the adapter reads a sanitized fixture (or a preserved evidence file
given in ctx["raw"]) and normalizes it. `mode="live"` raises LiveCollectionNotAuthorized: no
code path in this package calls a Google API, enables one, or uses credentials.

Normalizers keep the evidence level of their input: an offline fixture yields `simulated`
values; preserved evidence passed by the retrospective builders yields `observed`.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Callable

from eef.core.checkpoints import Collector
from eef.core.status import V
from eef.providers.gcp.catalog import by_id

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "gcp"


class LiveCollectionNotAuthorized(RuntimeError):
    pass


def _iso_to_epoch(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _cat(asset_type: str) -> tuple[str, str]:
    t = asset_type.lower()
    table = [("sqladmin", ("database", "persistence")), ("storage.googleapis.com/bucket", ("object_store", "persistence")),
             ("firestore", ("document_store", "control_plane")), ("run.googleapis.com/job", ("batch_job", "processing")),
             ("run.googleapis.com/service", ("container_service", "processing")), ("workflows", ("workflow", "orchestration")),
             ("artifactregistry", ("container_registry", "control_plane")), ("compute.googleapis.com/instance", ("virtual_machine", "processing")),
             ("serviceaccount", ("identity", "identity_security")), ("cloudresourcemanager", ("project_or_account", "campaign")),
             ("billingbudgets", ("budget", "lifecycle")), ("secretmanager", ("secret", "identity_security")),
             ("compute.googleapis.com/network", ("network", "identity_security"))]
    for frag, out in table:
        if frag in t:
            return out
    return ("other", "processing")


def n_asset_inventory(raw: dict, st: str, phase: str) -> dict:
    res = []
    for a in raw.get("results", []):
        cat, layer = _cat(a["assetType"])
        rid = a["name"].rsplit("/", 1)[-1]
        res.append({"id": rid, "category": cat, "native_type": a["assetType"], "layer": layer,
                    "phases": {phase: V(True, st, source="Cloud Asset Inventory")}})
    return {"resources": res, "platform": {"gcp": {"asset_types": sorted({a["assetType"] for a in raw.get("results", [])})}}}


def n_resource_manager(raw: dict, st: str, phase: str) -> dict:
    p = raw["project"]
    alive = p["lifecycleState"] == "ACTIVE"
    out = {"resources": [{"id": "campaign-project", "category": "project_or_account", "native_type": "cloudresourcemanager.Project",
                          "layer": "campaign", "phases": {phase: V(alive, st, source="projects.get",
                                                                    note=f"lifecycleState {p['lifecycleState']}")}}],
           "platform": {"gcp": {"labels": p.get("labels", {})}}}
    roles = sorted({b["role"] for b in (raw.get("iamPolicy") or {}).get("bindings", [])})
    if roles:
        out["security"] = {"controls": [{"key": "iam.project_roles", "value": V(", ".join(roles), st, source="getIamPolicy")}]}
    return out


def n_cloud_sql(raw: dict, st: str, phase: str) -> dict:
    i = raw["instance"]
    s = i["settings"]
    cfg = [("engine.version", i["databaseVersion"], None), ("tier", s.get("tier"), None),
           ("storage.size", float(s["dataDiskSizeGb"]) if s.get("dataDiskSizeGb") else None, "GiB"),
           ("storage.type", s.get("dataDiskType"), None), ("storage.auto_resize", s.get("storageAutoResize"), None),
           ("availability", s.get("availabilityType"), None), ("backups.enabled", (s.get("backupConfiguration") or {}).get("enabled"), None),
           ("network.public_ip", (s.get("ipConfiguration") or {}).get("ipv4Enabled"), None),
           ("network.tls_mode", (s.get("ipConfiguration") or {}).get("sslMode"), None),
           ("network.authorized_networks", len((s.get("ipConfiguration") or {}).get("authorizedNetworks") or []), "count"),
           ("connector_enforcement", s.get("connectorEnforcement"), None)]
    cfg += [(f"flag.{f['name']}", f["value"], None) for f in s.get("databaseFlags", [])]
    eff = [{"key": k, "value": V(v, st, unit=u, source="sqladmin instances.get")} for k, v, u in cfg if v is not None]
    out = {"resources": [{"id": i["name"], "category": "database", "native_type": "sqladmin.Instance", "layer": "persistence",
                          "phases": {phase: V(i.get("state") == "RUNNABLE", st, source="sqladmin instances.get", note=f"state {i.get('state')}")},
                          "effective_config": eff}],
           "platform": {"gcp": {"cloud_sql": {"zone": i.get("gceZone"), "edition": s.get("edition")}}}}
    slots = raw.get("replication_slots")
    if slots and slots.get("samples"):
        out["metrics"] = [{"name": "wal.retained", "unit": "bytes", "status": st, "source": "pg_replication_slots via the connector",
                           "interval_s": slots.get("interval_s"), "aggregation": "sample",
                           "samples": [{"t": x["t_s"], "value": x["retained_bytes"]} for x in slots["samples"]],
                           "context": "retained WAL of one logical slot; specific to the workload and instance that produced it"}]
    return out


def n_gcs(raw: dict, st: str, phase: str) -> dict:
    res = []
    for b in raw.get("buckets", []):
        iam = b.get("iamConfiguration") or {}
        eff = [{"key": "location", "value": V(b.get("location"), st)}, {"key": "storage_class", "value": V(b.get("storageClass"), st)},
               {"key": "uniform_access", "value": V((iam.get("uniformBucketLevelAccess") or {}).get("enabled"), st)},
               {"key": "public_access_prevention", "value": V(iam.get("publicAccessPrevention"), st)},
               {"key": "versioning", "value": V((b.get("versioning") or {}).get("enabled"), st)}]
        if b.get("objects"):
            eff += [{"key": "objects.count", "value": V(b["objects"]["count"], st, unit="count")},
                    {"key": "objects.bytes", "value": V(b["objects"]["bytes"], st, unit="bytes")}]
        res.append({"id": b["name"], "category": "object_store", "native_type": "storage.Bucket", "layer": "persistence",
                    "phases": {phase: V(True, st, source="buckets.get")}, "effective_config": [e for e in eff if e["value"]["value"] is not None]})
    return {"resources": res}


def n_firestore(raw: dict, st: str, phase: str) -> dict:
    d = raw["database"]
    out = {"resources": [{"id": "firestore-" + d["name"].strip("()"), "category": "document_store", "native_type": "firestore.Database",
                          "layer": "control_plane", "phases": {phase: V(True, st, source="databases.get")},
                          "effective_config": [{"key": "type", "value": V(d.get("type"), st)}, {"key": "location", "value": V(d.get("locationId"), st)}]}]}
    lease = raw.get("lease")
    if lease:
        out["configuration"] = [{"key": "lease.fencing_token", "value": V(lease["fencing_token"], st, unit="count", source="lease document")}]
    return out


def n_cloud_run(raw: dict, st: str, phase: str) -> dict:
    j = raw["job"]
    c = j["template"]["template"]["containers"][0]
    lim = (c.get("resources") or {}).get("limits", {})
    eff = [{"key": "task_count", "value": V(j["template"].get("taskCount"), st, unit="count")},
           {"key": "cpu", "value": V(float(lim["cpu"]), st, unit="vCPU")} if "cpu" in lim else None,
           {"key": "memory", "value": V(lim["memory"], st)} if "memory" in lim else None,
           {"key": "timeout", "value": V(j["template"]["template"].get("timeout"), st)},
           {"key": "image_pinned_by_digest", "value": V("@sha256:" in c["image"], st)}]
    tests, metrics = [], []
    for e in raw.get("executions", []):
        if e.get("startTime") and e.get("completionTime"):
            metrics.append({"name": "job.duration", "unit": "s", "status": st, "source": "run executions.get", "aggregation": "sample",
                            "samples": [{"t": e["startTime"], "value": _iso_to_epoch(e["completionTime"]) - _iso_to_epoch(e["startTime"])}]})
        ok = e.get("failedCount", 0) == 0 and e.get("succeededCount", 0) > 0
        tests.append({"id": e["name"], "title": "Cloud Run job execution", "outcome": "passed" if ok else "failed",
                      "status": st if ok else "failed"})
    return {"resources": [{"id": j["name"], "category": "batch_job", "native_type": "run.Job", "layer": "processing",
                           "phases": {phase: V(True, st, source="run jobs.get")}, "effective_config": [x for x in eff if x and x["value"]["value"] is not None]}],
            "tests": tests, "metrics": metrics}


def n_workflows(raw: dict, st: str, phase: str) -> dict:
    tests, events = [], []
    for e in raw.get("executions", []):
        ok = e["state"] == "SUCCEEDED"
        t = {"id": e["name"], "title": "workflow execution", "outcome": "passed" if ok else "failed", "status": st if ok else "failed"}
        if not ok:
            t["finding"] = str((e.get("error") or {}).get("payload", "failed"))[:200]
        if e.get("startTime") and e.get("endTime"):
            t["duration"] = V(_iso_to_epoch(e["endTime"]) - _iso_to_epoch(e["startTime"]), st, unit="s")
        tests.append(t)
        events.append({"at": e["startTime"], "name": f"workflow {e['name']} started", "source": "workflow executions", "status": st})
    return {"tests": tests, "events": events}


def n_artifact_registry(raw: dict, st: str, phase: str) -> dict:
    r = raw["repository"]
    imgs = raw.get("images", [])
    return {"resources": [{"id": "registry-" + r["name"], "category": "container_registry", "native_type": "artifactregistry.Repository",
                           "layer": "control_plane", "phases": {phase: V(True, st, source="repositories.get")},
                           "effective_config": [{"key": "format", "value": V(r.get("format"), st)},
                                                {"key": "images", "value": V(len(imgs), st, unit="count")},
                                                {"key": "images_by_digest", "value": V(sum("@sha256:" in i["uri"] for i in imgs), st, unit="count")}]}]}


def n_compute(raw: dict, st: str, phase: str) -> dict:
    res = [{"id": i["name"], "category": "virtual_machine", "native_type": "compute.Instance", "layer": "processing",
            "phases": {phase: V(True, st, source="instances.get")}} for i in raw.get("instances", [])]
    return {"resources": res, "configuration": [{"key": "compute.instances", "value": V(len(res), st, unit="count", source="instances.list")}]}


METRIC_UNITS = {"utilization": ("percent", 100.0), "bytes_used": ("bytes", 1.0), "bytes_count": ("bytes", 1.0), "ops_count": ("count", 1.0)}


def n_monitoring(raw: dict, st: str, phase: str) -> dict:
    out = []
    for ts in raw.get("timeSeries", []):
        mtype = ts["metric"]["type"]
        unit, scale = next(((u, s) for k, (u, s) in METRIC_UNITS.items() if mtype.endswith(k)), ("count", 1.0))
        pts = sorted(ts.get("points", []), key=lambda p: p["interval"]["endTime"])
        if not pts:
            continue
        t0 = _iso_to_epoch(pts[0]["interval"]["endTime"])
        samples = []
        for p in pts:
            v = p["value"]
            num = v.get("doubleValue", v.get("int64Value"))
            samples.append({"t": _iso_to_epoch(p["interval"]["endTime"]) - t0, "value": float(num) * scale})
        interval = samples[1]["t"] - samples[0]["t"] if len(samples) > 1 else None
        name = mtype.split("/", 1)[1].replace("/", ".").replace("database.", "db.")
        out.append({"name": name, "unit": unit, "status": st, "source": f"Cloud Monitoring {mtype}", "interval_s": interval,
                    "aggregation": "sample", "samples": samples, "context": "Monitoring samples are aligned and delayed by the service"})
    return {"metrics": out}


def n_logging_audit(raw: dict, st: str, phase: str) -> dict:
    counts: dict[tuple[str, str], int] = {}
    for e in raw.get("entries", []):
        pp = e["protoPayload"]
        status = "OK" if not pp.get("status") else f"code {pp['status'].get('code')}"
        counts[(pp["methodName"], status)] = counts.get((pp["methodName"], status), 0) + 1
    methods = [{"method": m, "status": s, "count": n} for (m, s), n in sorted(counts.items())]
    denied = sum(n for (m, s), n in counts.items() if s != "OK")
    return {"platform": {"gcp": {"audit_log_methods": methods}},
            "security": {"controls": [{"key": "audit.denied_or_failed_calls", "value": V(denied, st, unit="count", source="Admin Activity audit log")}]}}


def n_iam(raw: dict, st: str, phase: str) -> dict:
    sas = raw.get("serviceAccounts", [])
    keys = sum(len(v) for v in (raw.get("userManagedKeys") or {}).values())
    res = [{"id": f"service-account-{i + 1}", "category": "identity", "native_type": "iam.ServiceAccount", "layer": "identity_security",
            "phases": {phase: V(True, st, source="serviceAccounts.list")}} for i, _ in enumerate(sas)]
    return {"resources": res,
            "security": {"identities": [{"key": f"service_account.{i + 1}", "value": V(s.get("displayName") or "service account", st)} for i, s in enumerate(sas)],
                         "controls": [{"key": "user_managed_keys", "value": V(keys, st, unit="count", source="serviceAccounts.keys.list USER_MANAGED",
                                                                           evidence="key listing")}]}}


def n_terraform(raw: dict, st: str, phase: str) -> dict:
    res = []
    for r in raw["planned_values"]["root_module"].get("resources", []):
        t = r["type"]
        cat = {"google_sql_database_instance": "database", "google_storage_bucket": "object_store", "google_service_account": "identity",
               "google_cloud_run_v2_job": "batch_job", "google_workflows_workflow": "workflow", "google_firestore_database": "document_store",
               "google_artifact_registry_repository": "container_registry", "google_billing_budget": "budget"}.get(t, "other")
        layer = {"database": "persistence", "object_store": "persistence", "identity": "identity_security", "batch_job": "processing",
                 "workflow": "orchestration", "document_store": "control_plane", "container_registry": "control_plane", "budget": "lifecycle"}.get(cat, "processing")
        res.append({"id": r["address"], "category": cat, "native_type": t, "layer": layer,
                    "phases": {"defined_in_iac": V(True, st, source="terraform show -json (planned values)")}})
    return {"resources": res}


def n_github_actions(raw: dict, st: str, phase: str) -> dict:
    tests = []
    for r in raw.get("workflow_runs", []):
        ok = r["conclusion"] == "success"
        t = {"id": f"gha-{r['name']}", "title": f"GitHub Actions {r['name']} at {r['head_sha'][:7]}", "outcome": "passed" if ok else "failed",
             "status": st if ok else "failed"}
        if r.get("run_started_at") and r.get("updated_at"):
            t["duration"] = V(_iso_to_epoch(r["updated_at"]) - _iso_to_epoch(r["run_started_at"]), st, unit="s")
        tests.append(t)
    return {"tests": tests}


def outcome_of(status: str) -> tuple[str, str]:
    """Map a recorded case status to (outcome, contract status) without reclassifying it."""
    s = (status or "").lower()
    if s == "passed":
        return "passed", "observed"
    if s == "failed":
        return "failed", "failed"
    if s == "observed":
        return "observed", "observed"
    if s.startswith("partly") or s == "partial":
        return "partial", "partial"
    if s.startswith("not verifiable") or s.startswith("not verified") or s.startswith("not measured"):
        return "not_measured", "not_collected"
    if s in ("error",):
        return "error", "failed"
    return "not_run", "not_collected"


def n_app_tests(raw: dict, st: str, phase: str) -> dict:
    tests = []
    for c in raw.get("cases", []):
        outcome, cst = outcome_of(c.get("status", ""))
        if st == "simulated" and cst == "observed":
            cst = "simulated"
        t = {"id": c["id"], "title": c.get("title", ""), "outcome": outcome, "status": cst}
        if c.get("s") is not None:
            t["duration"] = V(c["s"], st if st != "observed" else "observed", unit="s")
        if c.get("status") not in ("passed", "failed", "observed"):
            t["finding"] = c.get("status", "")
        tests.append(t)
    return {"tests": tests}


def n_security_scanners(raw: dict, st: str, phase: str) -> dict:
    sev = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    return {"security": {"findings": [{"id": f["id"], "severity": sev.get(f["severity"].upper(), "info"), "status": st,
                                       "component": f.get("component", ""), "note": f"fixed in {f['fixed']}" if f.get("fixed") else "no fix recorded"}
                                      for f in raw.get("findings", [])]},
            "limitations": [f"scanner {raw.get('scanner')} database date {raw.get('db_date')}: findings change as the database is updated"]}


def n_billing(raw: str, st: str, phase: str) -> dict:
    from eef.core.finance import import_billing_csv
    entries = import_billing_csv(raw, "manual billing CSV import (synthetic fixture)" if st == "simulated" else "manual billing CSV import",
                                 complete=False)
    if st == "simulated":
        for e in entries:
            if e["value"]["value"] is not None:
                e["value"]["status"] = "simulated"
    return {"cost_entries": entries}


NORMALIZERS: dict[str, Callable] = {
    "asset_inventory": n_asset_inventory, "resource_manager": n_resource_manager, "cloud_sql": n_cloud_sql, "gcs": n_gcs,
    "firestore": n_firestore, "cloud_run": n_cloud_run, "workflows": n_workflows, "artifact_registry": n_artifact_registry,
    "compute": n_compute, "monitoring": n_monitoring, "logging_audit": n_logging_audit, "iam": n_iam, "billing": n_billing,
    "terraform": n_terraform, "github_actions": n_github_actions, "app_tests": n_app_tests, "security_scanners": n_security_scanners,
}


class GcpCollector:
    def __init__(self, collector_id: str):
        self.spec = by_id()[collector_id]
        self.normalize = NORMALIZERS[collector_id]

    def load_fixture(self):
        p = FIXTURES / self.spec["fixture"]
        return p.read_text() if p.suffix == ".csv" else json.loads(p.read_text())

    def collect(self, ctx: dict | None = None, mode: str = "offline") -> dict:
        ctx = ctx or {}
        if mode != "offline":
            raise LiveCollectionNotAuthorized(f"{self.spec['id']}: live collection needs: {self.spec['authorization']}")
        raw = ctx["raw"] if "raw" in ctx else self.load_fixture()
        status = ctx.get("status", "simulated")
        return self.normalize(raw, status, ctx.get("phase", "provisioned"))

    def as_runner_collector(self, ctx: dict | None = None, timeout_s: float = 30.0, max_attempts: int = 2) -> Collector:
        return Collector(self.spec["id"], lambda c: self.collect({**(ctx or {}), **c}), timeout_s=timeout_s, max_attempts=max_attempts,
                         status_on_success=(ctx or {}).get("status", "simulated"))


def all_collectors() -> list[GcpCollector]:
    return [GcpCollector(i) for i in NORMALIZERS]

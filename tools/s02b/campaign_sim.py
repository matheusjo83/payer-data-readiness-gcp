"""A fully simulated S-02B campaign through the EEF-19 collectors (A-20 §9). Offline only.

A synthetic "world" answers the collectors through `api.ScriptedTransport` and a fake PostgreSQL
callable, on a fake clock. Failures are injected on purpose (429 with Retry-After, 503, a slow
answer past the attempt timeout, a 403 on optional metrics, a delayed metric window, duplicate and
out-of-order points and audit entries, a repeated page token, 404 after deletion). The lifecycle
runs on the kit's `eef.core.checkpoints.Runner` (13 checkpoints, cleanup reserve, cleanup always
runs). Every collected summary is written only through EEF-20 `EvidenceSanitizer.persist()`.

Every value is invented, labelled `simulated`, and says nothing about Cloud SQL. Sensitive-looking
values (a public caller IP, principals, operation and budget ids, a token) are generated at run
time precisely to prove they never reach the written files.

    python3 tools/s02b/campaign_sim.py --out docs/evidence/s02b-offline/simulated-campaign
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from eef.core import checkpoints as CK  # noqa: E402
from tools.s02b import api as A  # noqa: E402
from tools.s02b import collectors as C  # noqa: E402
from tools.s02b import errors as E  # noqa: E402
from tools.s02b import evidence, synthetic  # noqa: E402
from tools.s02b import stop_confirm as SC  # noqa: E402
from tools.s02b import wal_metrics as WM  # noqa: E402
from tools.security import safe_publish as SP  # noqa: E402
from tools.security.evidence_sanitizer import EvidenceSanitizer  # noqa: E402

GIB = 1 << 30
T0 = dt.datetime(2026, 1, 1, tzinfo=dt.UTC).timestamp()
PROJECT, INSTANCE, BILLING = "pdr-s02b-0f0f0f", "pdr-s02b-pg", "<billing-account>"
QUOTA = 10 * GIB
WRITER = (12 * 60, 22 * 60)          # simulated write loop window (s after T0)
RATE = 7.0 * GIB / 3600              # invented rate for the rehearsal (reaches the guard ALERT level)
DELETED_AT = 55 * 60


def _iso(t: float) -> str:
    return dt.datetime.fromtimestamp(T0 + t, dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sensitive() -> dict:
    """Run-time synthetic values that look sensitive; never written unsanitized."""
    return {"ip": ".".join(["8", "8", "4", "4"]), "owner": "campaign-owner" + "@" + "corp-mail.net",
            "sa": "pdr-evidence" + "@" + PROJECT + ".iam.gserviceaccount.com",
            "budget": "1b2c3d4e-0000-4000-8000-00000000c0de", "op": "4d1f" * 6 + "_simulated",
            "token": "ya29." + "c.SimulatedTokenNeverReal_" + "Zx" * 20}


class World:
    def __init__(self, clock: A.FakeClock):
        self.clock = clock
        self.s = _sensitive()
        self.calls: dict[str, int] = {}
        self.by_identity: dict[str, int] = {}
        self.deleted = False

    def t(self) -> float:
        return self.clock.t

    def written(self, t: float) -> float:
        lo, hi = WRITER
        return max(0.0, min(t, hi) - lo) * RATE

    def _n(self, key: str) -> int:
        self.calls[key] = self.calls.get(key, 0) + 1
        return self.calls[key]

    # -- Google APIs ------------------------------------------------------------------------------
    def transport(self, method: str, url: str, params: dict, timeout_s: float, identity: str = "evidence"):
        t = self.t()
        s = self.s
        self.by_identity[identity] = self.by_identity.get(identity, 0) + 1
        if identity == "evidence" and self.deleted:
            return A.Response(401, {"error": {"code": 401}})          # the evidence identity is gone with the project
        if self.deleted and "sqladmin" in url:
            return A.Response(403, {"error": {"code": 403}})          # Cloud SQL Admin refuses reads on a project pending deletion [H]
        if url.endswith(f"/projects/{PROJECT}") and "cloudresourcemanager" in url:
            return A.Response(200, {"name": f"projects/{PROJECT}", "state": "DELETE_REQUESTED" if self.deleted else "ACTIVE",
                                    "labels": {"campaign": "s02b", "ttl": "2h"}, "parent": ""})
        if url.endswith("/billingInfo"):
            if self._n("billing") == 1:
                return A.Response(503, {"error": {"code": 503}})            # transient; retried
            return A.Response(200, {"billingEnabled": not self.deleted, "billingAccountName": f"billingAccounts/{BILLING}"})
        if "serviceusage" in url:
            page = params.get("pageToken")
            if not page:
                return A.Response(200, {"services": [{"config": {"name": "sqladmin.googleapis.com"}},
                                                     {"config": {"name": "monitoring.googleapis.com"}}], "nextPageToken": "p2"})
            return A.Response(200, {"services": [{"config": {"name": "logging.googleapis.com"}}, {"config": {"name": "iam.googleapis.com"}}]})
        if "billingbudgets" in url:
            if self.deleted:
                return A.Response(200, {})                                   # campaign budget deleted in cleanup
            return A.Response(200, {"budgets": [{"name": f"billingAccounts/{BILLING}/budgets/{s['budget']}",
                                                 "budgetFilter": {"projects": [f"projects/{PROJECT}"]},
                                                 "thresholdRules": [{"thresholdPercent": 0.5}, {"thresholdPercent": 1.0}]}]})
        if url.endswith(f"/instances/{INSTANCE}"):
            return A.Response(200, {"name": INSTANCE, "databaseVersion": "POSTGRES_16", "state": "RUNNABLE", "gceZone": "us-central1-a",
                                    "region": "us-central1", "instanceType": "CLOUD_SQL_INSTANCE",
                                    "settings": {"tier": "db-custom-1-3840", "edition": "ENTERPRISE", "dataDiskSizeGb": "10",
                                                 "dataDiskType": "PD_SSD", "storageAutoResize": False, "availabilityType": "ZONAL",
                                                 "connectorEnforcement": "REQUIRED", "activationPolicy": "ALWAYS",
                                                 "databaseFlags": [{"name": "cloudsql.logical_decoding", "value": "on"}],
                                                 "backupConfiguration": {"enabled": False},
                                                 "ipConfiguration": {"ipv4Enabled": True, "sslMode": "ENCRYPTED_ONLY", "authorizedNetworks": []}},
                                    "serviceAccountEmailAddress": s["sa"]})
        if url.endswith("/operations"):
            return A.Response(200, {"items": [
                {"name": s["op"], "operationType": "CREATE", "status": "DONE", "insertTime": _iso(70), "startTime": _iso(71), "endTime": _iso(530)},
                {"name": s["op"][::-1], "operationType": "CREATE_USER", "status": "DONE", "insertTime": _iso(560), "startTime": _iso(560),
                 "endTime": _iso(562), "selfLink": f"https://sqladmin.googleapis.com/v1/projects/{PROJECT}/operations/{s['op']}"}]})
        if url.endswith("/users"):
            return A.Response(200, {"items": [{"name": "postgres", "type": "BUILT_IN"}, {"name": "cdc_b", "type": "BUILT_IN"},
                                              {"name": s["sa"].replace(".gserviceaccount.com", ""), "type": "CLOUD_IAM_SERVICE_ACCOUNT"}]})
        if url.endswith("/instances"):
            return A.Response(200, {} if self.deleted else {"items": [{"name": INSTANCE}]})
        if "timeSeries" in url:
            return self._timeseries(params, timeout_s)
        if "entries:list" in url:
            return self._audit(params)
        if url.endswith("/serviceAccounts"):
            if self.deleted:
                return A.Response(403, {"error": {"code": 403}})          # IAM refuses listings on a project pending deletion [H]
            return A.Response(200, {"accounts": [{"email": s["sa"], "displayName": "S-02B evidence reader (keyless)"}]})
        if url.endswith("/keys"):
            return A.Response(200, {"keys": [{"name": "k1", "keyType": "SYSTEM_MANAGED"}][:0]})
        return A.Response(404, {"error": {"code": 404}})

    def _timeseries(self, params: dict, timeout_s: float):
        f = params["filter"]
        t = self.t()
        n = self._n("ts")
        if "cpu" in f or "memory" in f or "num_backends" in f:                             # M09 (A-21 §7): same permission as M08
            v = {"cpu": 0.42, "memory": 0.61}.get(next((k for k in ("cpu", "memory") if k in f), ""), 7.0)
            pts = [{"interval": {"endTime": _iso(i * 60)}, "value": {"doubleValue": v}} for i in range(int((t - 150) // 60), int((t - 150) // 60) - 3, -1)]
            return A.Response(200, {"timeSeries": [{"metric": {"type": "x"}, "points": pts}]})
        if n == 3:
            return A.Response(429, {"error": {"code": 429}}, {"Retry-After": "2"})
        if n == 7:
            return ("sleep", timeout_s + 1, A.Response(200, {}))                               # slower than the attempt timeout
        if 18 * 60 <= t < 19 * 60:
            return A.Response(200, {})                                                         # window not yet written: no data
        newest = t - 150
        pts = []
        k = int(newest // 60)
        for i in range(max(0, k - 4), k + 1):
            pt = i * 60
            v = QUOTA if f.endswith('quota" AND resource.labels.database_id="' + f"{PROJECT}:{INSTANCE}" + '"') or "disk/quota" in f \
                else 2.2 * GIB + self.written(pt)
            pts.append({"interval": {"endTime": _iso(pt)}, "value": {"doubleValue": float(v)}})
        pts.reverse()                                       # the API returns newest first
        if n == 5 and pts:
            pts.append(dict(pts[0]))                        # a duplicate point
        return A.Response(200, {"timeSeries": [{"metric": {"type": "x"}, "points": pts}]})

    def _audit(self, params: dict):
        s = self.s
        n = self._n("audit")

        def e(iid, at, method, code=0, op=None):
            return {"insertId": iid, "timestamp": _iso(at), "resource": {"type": "cloudsql_database"},
                    "protoPayload": {"methodName": method, "serviceName": method.split(".")[0] + ".googleapis.com",
                                     "resourceName": f"projects/{PROJECT}/instances/{INSTANCE}", "status": {"code": code} if code else {},
                                     "authenticationInfo": {"principalEmail": s["owner"]},
                                     "requestMetadata": {"callerIp": s["ip"], "callerSuppliedUserAgent": "google-api-python-client"},
                                     "request": {"headers": {"Authorization": "Bearer " + s["token"]}}},
                    "operation": op or {}}
        entries = [e("a1", 72, "cloudsql.instances.create", op={"first": True}), e("a2", 531, "cloudsql.instances.create", op={"last": True}),
                   e("a4", 2700, "SetIamPolicy"), e("a3", 561, "cloudsql.users.create"), e("a3", 561, "cloudsql.users.create")]
        if self.deleted:
            entries.append(e("a5", 53 * 60 + 5, "cloudsql.instances.delete"))
        if n == 1:
            return A.Response(200, {"entries": entries[:2], "nextPageToken": "t1"})
        if params.get("pageToken") == "t1":
            return A.Response(200, {"entries": entries[2:], "nextPageToken": "t1" if not self.deleted else None})
        return A.Response(200, {"entries": entries, "nextPageToken": None})

    # -- PostgreSQL (read-only statements only) ----------------------------------------------------
    def pg(self, name: str, sql: str):
        assert sql.lstrip().upper().startswith(("SELECT", "WITH")), "collectors only send read-only statements"
        t = self.t()
        if self.deleted:
            return E.NETWORK_UNREACHABLE, []
        if name == "health":
            return E.OK, [(1,)]
        if name == "slots":
            if self._n("pg-slots") == 4:
                return E.TIMEOUT, []                        # one infrastructure failure
            return E.OK, [{"slot_name": "lakehouse_cdc", "active": False, "wal_status": "reserved", "retained_bytes": int(self.written(t)),
                           "lag_bytes": int(self.written(t))}]
        if name == "database_sizes":
            return E.OK, [(int(0.3 * GIB),)]
        if name == "settings":
            return E.OK, [("max_slot_wal_keep_size", "-1", "MB"), ("max_wal_size", "1024", "MB")]
        if name == "role_attributes":
            return E.OK, [{"rolname": "cdc_b", "rolsuper": False, "rolcreaterole": False, "rolcreatedb": False, "rolcanlogin": True,
                           "rolreplication": True, "rolbypassrls": False}]
        if name == "memberships":
            return E.OK, []
        return E.OTHER, []


WRITER_APP = SC.WRITER_APP_PREFIX + "sim0001"
WRITER_PID = 4242


def _stop_drill(world: World) -> dict:
    """Stop confirmation for the planned end of the write loop (WRITER[1]); offline, executed False.
    One pg_stat_activity read fails on purpose; samples come from the world's retained WAL."""
    stop_at = WRITER[1]
    obs = []
    for i in range(7):                                       # every 30 s for 3 min after the stop request
        t = stop_at + 30 * i
        writer_row = {"pid": WRITER_PID, "application_name": WRITER_APP, "state": "active", "backend_type": "client backend"}
        other = {"pid": 5150, "application_name": "pdr-s02b-probe", "state": "idle", "backend_type": "client backend"}
        rows = ([writer_row] if i < 1 else []) + [other]
        obs.append(SC.Observation(t=30.0 * i, client_exited=i >= 1, activity_ok=(i != 2), activity=rows if i != 2 else [],
                                  retained_bytes=int(world.written(t - 150)) if i != 3 else None, sample_age_s=150.0 if i != 3 else None))
    return SC.assess(obs, WRITER_APP, WRITER_PID)


def _isolated_ok(arg, cancel):
    return {"answer": arg["n"] * 2}


def _isolated_blocked(arg, cancel):
    import time
    time.sleep(60)
    return {"late": True}


def _isolated_cooperative(arg, cancel):
    import time
    while not cancel.is_set():
        time.sleep(0.01)
    return {"late": True}


def isolation_drill() -> dict:
    """Real child processes (not simulated): a normal read, a blocked one past its window and one
    that stops cooperatively. Statuses only; timings are not recorded (they vary by machine)."""
    from tools.s02b import isolation as ISO
    out = {}
    for name, fn in (("completes", _isolated_ok), ("blocked", _isolated_blocked), ("cooperative", _isolated_cooperative)):
        r = ISO.run_isolated(fn, {"n": 21}, timeout_s=0.3, grace_s=0.5)
        out[name] = {k: r[k] for k in ("status", "late_result", "survivors")}
        out[name]["stopped_by"] = None if r["status"] == "ok" else ("SIGKILL after grace" if r["sigkill"] else "SIGTERM (cooperative)")
    return {"kind": "real local processes (no cloud call)", "runs": out}


def run(out: Path | None = None, isolation: bool = True) -> dict:
    clock = A.FakeClock(0.0)
    world = World(clock)
    ckclock = CK.Clock(monotonic=clock.monotonic, sleep=clock.sleep, now=lambda: dt.datetime.fromtimestamp(T0 + clock.t, dt.UTC))
    runner = CK.Runner(deadline_s=120 * 60, cleanup_reserve_s=15 * 60, clock=ckclock, source="S-02B simulated campaign (A-20)")
    transport = A.ScriptedTransport(world.transport, clock=clock)
    audit_transport = A.ScriptedTransport(lambda m, u, p, to: world.transport(m, u, p, to, identity="audit"), clock=clock)
    policy = A.Policy(timeout_s=10, max_attempts=4, backoff_base_s=0.5, backoff_max_s=8)
    local = {"watcher": {"verdict": "stopped", "detail": "simulated: watcher status file final, exit code 0"},
             "credentials": {"verdict": "revoked", "detail": "simulated: impersonation configuration and token cache removed; identity deleted"}}
    ctx = C.Ctx(client=lambda: A.ApiClient(transport, deadline_s=60, policy=policy, clock=clock),
                level="simulated", project=PROJECT, instance=INSTANCE, billing_account=BILLING, now=lambda: T0 + clock.t, pg=world.pg,
                audit_client=lambda: A.ApiClient(audit_transport, deadline_s=60, policy=policy, clock=clock), local_audit=lambda: local)
    results: dict[str, dict] = {}

    def col(cid: str, *args, key: str | None = None, timeout_s: float = 90) -> CK.Collector:
        def fn(_c):
            r = C.REGISTRY[cid](ctx, *args)
            results[key or cid] = r
            if r["status"] == "not_collected":
                raise CK.CollectorError(f"{cid}: nothing collected ({[e['kind'] for e in r['errors']]})")
            return {"status": r["status"]}
        return CK.Collector(f"{key or cid}", fn, timeout_s=timeout_s, max_attempts=1, status_on_success="simulated")

    def advance_to(minute: float):
        clock.t = max(clock.t, minute * 60)

    runner.run("preflight", [col("M01"), col("M02")])
    advance_to(1)
    runner.records.append({"name": "provisioning", "status": "simulated", "started_at": _iso(60), "ended_at": _iso(540),
                           "duration": {"value": 480, "status": "simulated", "unit": "s"}, "source": "simulated journal",
                           "errors": [], "limitations": ["provisioning is a journal entry in the rehearsal; no collector"], "attempts": 0})
    advance_to(9)
    runner.run("post_provision_inventory", [col("M12", key="M12-provisioned"), col("M04")])
    runner.run("effective_configuration", [col("M03", key="M03-configuration")])
    advance_to(10)
    runner.run("execution_start", [col("M07")])
    pairs = []
    for i in range(21):                                        # one sample per 30 s from 12:00 to 22:00
        advance_to(12 + i * 0.5)
        k = f"{12 + i * 0.5:05.1f}"
        rec = runner.run("execution_sampling", [col("M06", key=f"M06@{k}"),
                                                col("M08", T0 + clock.t - 600, T0 + clock.t, key=f"M08@{k}")])
        runner.records.remove(rec)
        pairs.append((clock.t, results.get(f"M06@{k}", {"status": "not_collected", "data": {}}), results.get(f"M08@{k}")))
    runner.records.append(_merge_sampling(runner, pairs))
    stop = _stop_drill(world)                                  # planned stop of the writer at 22:00, confirmed offline
    advance_to(23)
    m09_ok, m09_why = C.m09_allowed(runner.remaining() - runner.reserve_s, guard_level=None, security_ok=True)
    runner.run("functional_tests", [col("M05")] + ([col("M09", T0 + clock.t - 600, T0 + clock.t)] if m09_ok else []))
    if not m09_ok:
        results["M09"] = {"id": "M09", "source_kind": "gcp_api", "status": "not_collected", "methods": [], "errors": [],
                          "data": {"series": None, "reason": m09_why}, "limitations": [f"skipped: {m09_why}"]}
    advance_to(48)

    def cleanup():
        advance_to(53)
        world.deleted = True
        advance_to(DELETED_AT / 60)
        return {"verified": False}     # verified only by the post-cleanup inventory below
    runner.run_cleanup(cleanup, export=[col("M10", T0, T0 + clock.t, key="M10-before-cleanup"),
                                        col("M03", key="M03-before-cleanup")])
    advance_to(57)
    runner.run("post_cleanup_audit", [col("M13"), col("M10", T0, T0 + clock.t, True, key="M10-after-deletion")])
    results["M11"] = C.m11_data_access(ctx)            # deliberately not collected: not a failure of the run
    results["M14"] = C.m14_cost(ctx)
    expected = [{"action": "instance created", "method": "cloudsql.instances.create", "at": _iso(530)},
                {"action": "C12 connector role removed", "method": "SetIamPolicy", "at": _iso(2690)},
                {"action": "instance deleted", "method": "cloudsql.instances.delete", "at": _iso(53 * 60)}]
    verification = C.verify_actions(expected, results.get("M10-after-deletion", {}).get("data"))
    wal = WM.assess_series(pairs, configured_disk_bytes=QUOTA)
    budget = WM.safety_budget()
    record = _run_record(runner, wal, results, verification)
    collection = {"results": results, "verification": verification, "wal": wal, "budget": budget,
                  "api_attempts": len(transport.calls) + len(audit_transport.calls), "stop": stop,
                  "stop_budget": SC.stop_budget(), "audit": {"identity_calls": dict(sorted(world.by_identity.items())),
                                                              "evidence_identity_after_cleanup": "refused (401): never relied on"},
                  "isolation": isolation_drill() if isolation else None}
    doc = evidence.build(record, None, collection)
    if out is not None:
        _write(out, world, doc, collection)
    return {"doc": doc, "collection": collection, "record": record, "world": world}


def _merge_sampling(runner: CK.Runner, pairs: list) -> dict:
    st = [p[1].get("status") for p in pairs] + [(p[2] or {}).get("status", "not_collected") for p in pairs]
    status = "simulated" if set(st) <= {"simulated"} else "partial"
    missing = sum(1 for p in pairs if p[1].get("status") == "not_collected") + sum(1 for p in pairs if (p[2] or {}).get("status") != "simulated")
    return {"name": "execution_sampling", "status": status, "started_at": _iso(pairs[0][0]), "ended_at": _iso(pairs[-1][0]),
            "duration": {"value": pairs[-1][0] - pairs[0][0], "status": "simulated", "unit": "s"}, "source": "M06 and M08, every 30 s",
            "errors": [], "limitations": [f"{missing} of {2 * len(pairs)} sample reads incomplete, stale or failed (recorded as unknown, never zero)"]
            if missing else [], "attempts": 2 * len(pairs)}


def _run_record(runner: CK.Runner, wal: dict, results: dict, verification: list) -> dict:
    base = synthetic.run_record()
    cps = {}
    for r in runner.records:
        cps[r["name"]] = {"status": r["status"], "started_at": r.get("started_at"), "ended_at": r.get("ended_at"),
                          "duration_s": (r.get("duration") or {}).get("value"), "source": r.get("source"),
                          "errors": r.get("errors", []), "limitations": r.get("limitations", [])}
    for name in ("lease_acquisition", "failure_recovery_tests", "financial_reconciliation"):
        cps[name] = base["checkpoints"][name]
    last = wal["assessments"][-1] if wal["assessments"] else None
    rec = dict(base)
    rec.update({
        "experiment": {"id": "S-02B-SIM-CAMPAIGN", "authorization": "not authorized (A-20 offline rehearsal; G-14 pending)",
                       "summary": "simulated S-02B campaign through the EEF-19 collectors with injected failures (simulated)",
                       "window": {"start": _iso(0), "end": _iso(58 * 60)}},
        "checkpoints": cps,
        "events": [{"at": _iso(0), "name": "watcher started (T0)"}, {"at": _iso(53 * 60), "name": "cleanup started"},
                   {"at": _iso(DELETED_AT), "name": "instance deletion requested"}],
        "wal": {"interval_s": 30, "samples": [{"t": s["t"] - wal["samples"][0]["t"], "retained_bytes": s["retained_bytes"]} for s in wal["samples"]],
                "rate": wal["rate"], "last_assessment": last,
                "context": "simulated: invented rate; M06 slot rows and M08 disk series through tools/s02b/wal_metrics.py"},
        "failures": [{"id": f"S02B-SIMC-{cid}-{i + 1}", "description": f"simulated collection error in {cid}: {e['kind']} on {e['method']}"
                      + (f" after {e['attempts']} attempt(s)" if e.get("attempts") else ""),
                      "status": "simulated", "recovery": "recorded; collection continued; cleanup not affected", "evidence": f"collection/{cid.replace('@', '_at_')}.json"}
                     for cid, r in sorted(results.items()) for i, e in enumerate(r.get("errors", []))],
        "cleanup": {"verified_by": "M13 post-cleanup inventory (simulated): project DELETE_REQUESTED, billing disabled, no instance listed",
                    "started_at": _iso(48 * 60), "finished_at": _iso(DELETED_AT),
                    "residuals": {"instances_left": 0, "service_accounts_left": 0}},
        "commit": "94ffa0b",
        "sources": [{"path": "tools/s02b/campaign_sim.py", "sha256": "0" * 64, "note": "simulated campaign generator; digest not meaningful"}],
        "limitations": ["every value is simulated: invented for the rehearsal and not a prediction of Cloud SQL behaviour",
                        "C03, C12 and C13 outcomes come from the A-17 synthetic decision code (tools/s02b/synthetic.py)",
                        "independent verification of actions: " + ", ".join(f"{v['action']} {v['verdict']}" for v in verification)],
    })
    return rec


def _write(out: Path, world: World, doc: dict, collection: dict, cancel=None, staging_root=None) -> dict:
    """Everything is produced in private staging (A201-F1): summaries through EEF-20 `persist()`,
    the kit report from the sanitized `cec.json`; the whole tree is then verified and published at
    once by `tools/security/safe_publish.py`, or not at all."""
    from tools.eef import eef as cli
    s = world.s
    san = EvidenceSanitizer(secrets=[s["token"]])

    def gen(stage: Path) -> None:
        (stage / "collection").mkdir(parents=True)
        for cid, r in sorted(collection["results"].items()):
            san.persist(r, stage / "collection" / f"{cid.replace('@', '_at_')}.json")
        san.persist({"verification": collection["verification"], "wal": collection["wal"], "budget": collection["budget"],
                     "api_attempts": collection["api_attempts"], "stop": collection.get("stop"),
                     "audit": collection.get("audit"), "isolation": collection.get("isolation")},
                    stage / "collection" / "summary.json")
        san.persist(doc, stage / "cec.json")
        clean = json.loads((stage / "cec.json").read_text())
        errs = cli.write_report(clean, stage / "report", "gcp", ["tools/s02b/campaign_sim.py"])
        if errs:
            raise SP.PublishRefused(f"report generation refused by the kit ({len(errs)} contract error(s))")
        san.persist({"sanitization": san.report(), "note": "counts per kind only; the pseudonym map is never written"},
                    stage / "SANITIZATION-REPORT.json")

    return SP.publish(gen, out, san, cancel=cancel, staging_root=staging_root, manifest_dirs=("report",))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    os.environ.setdefault("SOURCE_DATE_EPOCH", str(int(T0 + 58 * 60)))
    run(Path(a.out))
    print(a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

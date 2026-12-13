"""EEF-19 collectors, API client robustness, PG-WAL-01 inputs, identity and the simulated campaign (A-20).

Offline: scripted transports, fake PostgreSQL callables and a fake clock. Process-isolation tests
use real time with sub-second budgets.
"""

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core import checkpoints as CK  # noqa: E402
from eef.core import contract  # noqa: E402
from tools.s02b import api as A  # noqa: E402
from tools.s02b import collectors as C  # noqa: E402
from tools.s02b import errors as E  # noqa: E402
from tools.s02b import identity as I  # noqa: E402
from tools.s02b import wal_guard as W  # noqa: E402
from tools.s02b import wal_metrics as WM  # noqa: E402

U = "https://example.googleapis.com/v1/things"


def client(script, deadline=60.0, policy=A.Policy(), clock=None, cancel=None):
    clock = clock or A.FakeClock()
    tr = A.ScriptedTransport(script, clock=clock)
    return A.ApiClient(tr, deadline, policy, clock, cancel), tr, clock


def ok(body):
    return A.Response(200, body)


class Client(unittest.TestCase):
    def test_pagination(self):
        c, tr, _ = client({("GET", U): [ok({"items": [1, 2], "nextPageToken": "a"}), ok({"items": [3], "nextPageToken": "b"}), ok({"items": [4]})]})
        items, meta = c.list(U, "items")
        self.assertEqual(items, [1, 2, 3, 4])
        self.assertEqual((meta["pages"], meta["complete"]), (3, True))
        self.assertEqual([x[2] for x in tr.calls], [False, True, True])

    def test_repeated_token_is_incomplete(self):
        c, _, _ = client({("GET", U): [ok({"items": [1], "nextPageToken": "a"}), ok({"items": [2], "nextPageToken": "a"})]})
        items, meta = c.list(U, "items")
        self.assertEqual(items, [1, 2])
        self.assertFalse(meta["complete"])
        self.assertIn("repeated", meta["reason"])

    def test_page_and_item_limits(self):
        c, _, _ = client(lambda m, u, p, t: ok({"items": [0] * 3, "nextPageToken": str(int(p.get("pageToken", 0)) + 1)}),
                         policy=A.Policy(max_pages=4))
        items, meta = c.list(U, "items")
        self.assertEqual((len(items), meta["truncated"], meta["complete"]), (12, True, False))
        c, _, _ = client(lambda m, u, p, t: ok({"items": [0] * 3, "nextPageToken": "x" + p.get("pageToken", "")}),
                         policy=A.Policy(max_items=5))
        items, meta = c.list(U, "items")
        self.assertEqual((len(items), meta["truncated"]), (5, True))

    def test_absent_list_key_is_an_empty_page_not_an_error(self):
        c, _, _ = client({("GET", U): ok({})})
        self.assertEqual(c.list(U, "items")[0], [])

    def test_no_retry_for_401_403_404_and_kinds_kept(self):
        for status, kind in ((401, A.AUTH), (403, A.AUTHZ), (404, A.NOT_FOUND), (400, A.CLIENT)):
            c, tr, _ = client({("GET", U): A.Response(status, {})})
            with self.assertRaises(A.ApiError) as cm:
                c.get(U)
            self.assertEqual((cm.exception.kind, cm.exception.status, len(tr.calls)), (kind, status, 1))

    def test_bounded_retries_for_429_and_5xx(self):
        for status, kind in ((429, A.RATE_LIMITED), (500, A.SERVER), (503, A.SERVER)):
            c, tr, _ = client({("GET", U): A.Response(status, {})}, policy=A.Policy(max_attempts=3))
            with self.assertRaises(A.ApiError) as cm:
                c.get(U)
            self.assertEqual((cm.exception.kind, cm.exception.attempts, len(tr.calls)), (kind, 3, 3))

    def test_retry_then_success_and_retry_after_honoured_with_cap(self):
        c, tr, clock = client({("GET", U): [A.Response(429, {}, {"Retry-After": "3"}), ok({"x": 1})]},
                              policy=A.Policy(jitter_fraction=0.0, backoff_max_s=8))
        self.assertEqual(c.get(U), {"x": 1})
        self.assertAlmostEqual(clock.t, 3.0)
        c, _, clock = client({("GET", U): [A.Response(503, {}, {"Retry-After": "600"}), ok({})]},
                             policy=A.Policy(jitter_fraction=0.0, backoff_max_s=8))
        c.get(U)
        self.assertAlmostEqual(clock.t, 8.0)

    def test_backoff_exponential_capped_and_jitter_bounded(self):
        c, _, _ = client({}, policy=A.Policy(backoff_base_s=0.5, backoff_max_s=4, jitter_fraction=0.2))
        for n, base in ((1, 0.5), (2, 1.0), (3, 2.0), (4, 4.0), (6, 4.0)):
            for _ in range(20):
                b = c._backoff(n, None)
                self.assertTrue(base * 0.8 - 1e-9 <= b <= base * 1.2 + 1e-9, (n, b))

    def test_timeouts_and_infrastructure_errors_retried(self):
        c, tr, _ = client({("GET", U): [TimeoutError(), ConnectionError(), ok({"y": 2})]})
        self.assertEqual(c.get(U), {"y": 2})
        self.assertEqual(len(tr.calls), 3)
        c, _, _ = client({("GET", U): ConnectionResetError()}, policy=A.Policy(max_attempts=2))
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertEqual(cm.exception.kind, A.INFRA)

    def test_slow_server_bounded_by_attempt_timeout(self):
        clock = A.FakeClock()
        seen = []

        def script(m, u, p, t):
            seen.append(t)
            return ("sleep", 30.0, ok({}))
        c, _, _ = client(script, deadline=25.0, policy=A.Policy(timeout_s=10, max_attempts=5, jitter_fraction=0), clock=clock)
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertIn(cm.exception.kind, (A.INFRA, A.DEADLINE))
        self.assertTrue(all(t <= 10.0 for t in seen))
        self.assertLessEqual(clock.t, 25.0 + 1e-6)

    def test_incomplete_bodies(self):
        c, _, _ = client({("GET", U): A.Response(200, "not json object")}, policy=A.Policy(max_attempts=2))
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertEqual(cm.exception.kind, A.INCOMPLETE)
        c, _, _ = client({("GET", U): ok({"items": "oops"})})
        with self.assertRaises(A.ApiError) as cm:
            c.list(U, "items")
        self.assertEqual(cm.exception.kind, A.INCOMPLETE)

    def test_cancellation_before_and_during_backoff(self):
        ev = threading.Event()
        ev.set()
        c, tr, _ = client({("GET", U): ok({})}, cancel=ev)
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertEqual((cm.exception.kind, len(tr.calls)), (A.CANCELLED, 0))
        ev2 = threading.Event()
        clock = A.FakeClock()
        orig = clock.sleep

        def sleep(s):
            orig(s)
            ev2.set()
        clock.sleep = sleep
        c, tr, _ = client({("GET", U): A.Response(503, {})}, clock=clock, cancel=ev2)
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertEqual((cm.exception.kind, len(tr.calls)), (A.CANCELLED, 1))

    def test_deadline_stops_calls(self):
        c, tr, clock = client({("GET", U): A.Response(503, {})}, deadline=3.0, policy=A.Policy(max_attempts=50, backoff_base_s=1, jitter_fraction=0))
        with self.assertRaises(A.ApiError) as cm:
            c.get(U)
        self.assertEqual(cm.exception.kind, A.DEADLINE)
        self.assertLessEqual(clock.t, 3.0 + 1e-6)

    def test_read_only_and_no_live_transport(self):
        c, tr, _ = client({})
        with self.assertRaises(A.ApiError) as cm:
            c.get(U, http_method="POST")
        self.assertEqual((cm.exception.kind, len(tr.calls)), (A.CLIENT, 0))
        with self.assertRaises(A.LiveCollectionNotAuthorized):
            A.LiveTransport()
        self.assertEqual(A.READ_METHODS, frozenset({"GET"}))

    def test_error_dict_has_no_body(self):
        e = A.ApiError(A.AUTHZ, 403, "x.y", 1, "detail")
        self.assertEqual(set(e.as_dict()), {"kind", "status", "method", "attempts"})


def ctx_for(script, pg=None, now=1_000_000.0):
    clock = A.FakeClock()
    tr = A.ScriptedTransport(script, clock=clock)
    return C.Ctx(client=lambda: A.ApiClient(tr, 60, A.Policy(max_attempts=2), clock), level="simulated", project="<p>",
                 instance="<i>", now=lambda: now, pg=pg), tr


def ts(points):
    return ok({"timeSeries": [{"points": [{"interval": {"endTime": C._iso(t)}, "value": {"doubleValue": v}} for t, v in points]}]})


class Collectors(unittest.TestCase):
    def test_every_matrix_entry_has_a_collector_and_methods_are_mapped(self):
        matrix = json.loads((ROOT / "tools/s02b/collection_matrix.json").read_text())
        self.assertEqual(sorted(e["id"] for e in matrix["entries"]), sorted(C.REGISTRY))
        for e in matrix["entries"]:
            self.assertIn(C.REGISTRY[e["id"]].__name__, e["implemented_by"], e["id"])
        for name, sql in C.SQL_STATEMENTS.items():
            self.assertTrue(sql.lstrip().upper().startswith(("SELECT", "WITH")), name)

    def test_metric_absence_delay_duplicates_and_order(self):
        now = 1_000_000.0
        ctx, _ = ctx_for(lambda m, u, p, t: ok({}), now=now)
        r = C.m08_disk(ctx, now - 600, now)
        self.assertEqual(r["status"], "not_collected")
        self.assertTrue(all(s["points"] == [] and "never zero" in s["reason"] for s in r["data"]["series"]))
        pts = [(now - 150, 3.0), (now - 270, 1.0), (now - 210, 2.0), (now - 150, 3.0)]
        ctx, _ = ctx_for(lambda m, u, p, t: ts(pts), now=now)
        s = C.m08_disk(ctx, now - 600, now)["data"]["series"][0]
        self.assertEqual([p["value"] for p in s["points"]], [1.0, 2.0, 3.0])
        self.assertEqual((s["duplicates"], s["out_of_order"], s["newest_age_s"], s["fresh"]), (1, 1, 150.0, True))

    def test_stale_metric_flagged(self):
        now = 1_000_000.0
        ctx, _ = ctx_for(lambda m, u, p, t: ts([(now - 900, 5.0)]), now=now)
        r = C.m08_disk(ctx, now - 1200, now)
        self.assertFalse(r["data"]["series"][0]["fresh"])
        self.assertEqual(r["status"], "partial")
        self.assertTrue(any("stale" in x for x in r["limitations"]))

    def test_collection_failure_is_not_absence_or_zero(self):
        ctx, _ = ctx_for(lambda m, u, p, t: A.Response(403, {}))
        m10 = C.m10_audit(ctx, 0, 10)
        self.assertEqual((m10["status"], m10["data"]["events"]), ("not_collected", None))
        m12 = C.m12_identities(ctx)
        self.assertEqual(m12["status"], "not_collected")
        m13 = C.m13_post_cleanup(ctx)   # A-21: verdicts from tools/s02b/post_cleanup.py; 403 is never "absent"
        self.assertTrue(all(v["verdict"] == "unverifiable" for v in m13["data"]["checks"].values()))
        self.assertEqual(m13["status"], "not_collected")
        self.assertEqual(m13["data"]["audit_status"], "audit-incomplete")

    def test_key_listing_failure_gives_null_total(self):
        def script(m, u, p, t):
            if u.endswith("/serviceAccounts"):
                return ok({"accounts": [{"email": "a"}, {"email": "b"}]})
            return A.Response(503, {}) if "/a/" in u else ok({})
        ctx, _ = ctx_for(script)
        r = C.m12_identities(ctx)
        self.assertIsNone(r["data"]["user_managed_keys_total"])
        self.assertEqual(r["status"], "partial")

    def test_audit_summary_dedupes_sorts_and_drops_raw_fields(self):
        def e(i, t, m):
            return {"insertId": i, "timestamp": C._iso(t), "protoPayload": {"methodName": m, "requestMetadata": {"callerIp": "x"},
                                                                            "request": {"secret": "y"}}}
        ctx, _ = ctx_for(lambda m, u, p, t: ok({"entries": [e("1", 20, "b"), e("2", 10, "a"), e("1", 20, "b")]}))
        r = C.m10_audit(ctx, 0, 30)
        ev = r["data"]["events"]
        self.assertEqual([x["method"] for x in ev], ["a", "b"])
        self.assertEqual((r["data"]["duplicates_dropped"], r["data"]["out_of_order"]), (1, 1))
        self.assertNotIn("callerIp", json.dumps(r))
        self.assertNotIn("secret", json.dumps(r))

    def test_postgresql_collectors_classify_errors(self):
        ctx, _ = ctx_for({}, pg=lambda n, s: (E.TIMEOUT, []))
        r = C.m06_slots_wal(ctx)
        self.assertEqual(r["status"], "not_collected")
        self.assertTrue(all(x["infrastructure"] for x in r["errors"]))
        ctx, _ = ctx_for({}, pg=lambda n, s: (_ for _ in ()).throw(RuntimeError("driver")))
        self.assertEqual(C.m07_health(ctx)["status"], "not_collected")
        ctx, _ = ctx_for({}, pg=None)
        self.assertEqual(C.m05_privileges(ctx)["errors"][0]["kind"], "not_configured")
        self.assertEqual(C.m05_privileges(ctx)["source_kind"], "postgresql")

    def test_manual_and_disabled_items(self):
        ctx, _ = ctx_for({})
        self.assertEqual(C.m14_cost(ctx)["status"], "pending")
        self.assertIsNone(C.m14_cost(ctx)["data"]["billed_gross"])
        self.assertEqual(C.m11_data_access(ctx)["status"], "not_collected")

    def test_independent_verification(self):
        audit = {"events": [{"method": "x.delete", "at": C._iso(100), "status": 0}, {"method": "x.set", "at": C._iso(500), "status": 7}]}
        out = C.verify_actions([{"action": "a", "method": "x.delete", "at": C._iso(90)}, {"action": "b", "method": "x.set", "at": C._iso(495)},
                                {"action": "c", "method": "x.create", "at": C._iso(10)}], audit)
        self.assertEqual([o["verdict"] for o in out], ["confirmed", "audit_shows_failure", "not_confirmed"])
        self.assertEqual(C.verify_actions([{"action": "a", "method": "m", "at": C._iso(1)}], None)[0]["verdict"], "unverifiable")


class RunnerIntegration(unittest.TestCase):
    def test_cleanup_runs_even_when_every_collector_fails(self):
        r = CK.Runner(deadline_s=60, cleanup_reserve_s=10)

        def boom(_):
            raise RuntimeError("collector broke")
        ran = []
        rec = r.run_cleanup(lambda: ran.append(1) or {"verified": True}, export=[CK.Collector("x", boom, timeout_s=1, max_attempts=2, backoff_s=0)])
        self.assertEqual(ran, [1])
        self.assertEqual(rec["status"], "observed")
        self.assertEqual(r.records[0]["status"], "failed")

    def test_process_isolation_terminates_a_hung_collector_within_the_deadline(self):
        if sys.platform == "win32":
            self.skipTest("fork start method needed")
        r = CK.Runner(deadline_s=5, cleanup_reserve_s=1)

        def hang(_):
            time.sleep(60)
        t0 = time.monotonic()
        rec = r.run("execution_sampling", [CK.Collector("hang", hang, timeout_s=0.4, max_attempts=1, isolation="process")])
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(rec["status"], "failed")
        self.assertIn("process terminated", rec["errors"][0])

    def test_reserve_stops_collection(self):
        clock = A.FakeClock()
        ck = CK.Clock(monotonic=clock.monotonic, sleep=clock.sleep)
        r = CK.Runner(deadline_s=100, cleanup_reserve_s=30, clock=ck)
        clock.t = 75
        rec = r.run("execution_sampling", [CK.Collector("m", lambda c: {}, timeout_s=5)])
        self.assertEqual(rec["status"], "not_collected")
        self.assertIn("cleanup reserve", rec["limitations"][0])


class WalMetrics(unittest.TestCase):
    def m06(self, t, retained, active=False):
        return {"status": "simulated", "data": {"t": t, "slots": [{"slot_name": "s", "active": active, "wal_status": "reserved",
                                                                  "retained_bytes": retained, "lag_bytes": retained}], "database_bytes": 10}}

    def m08(self, used, quota, fresh=True):
        def s(name, v):
            return {"metric": f"cloudsql.googleapis.com/database/disk/{name}", "status": "simulated" if v is not None else "not_collected",
                    "points": [{"t": "x", "value": v}] if v is not None else [], "fresh": fresh if v is not None else None,
                    "newest_age_s": 100 if fresh else 900}
        return {"data": {"series": [s("bytes_used", used), s("quota", quota)]}}

    def test_fresh_stale_and_missing(self):
        s, q = WM.sample_from(0, self.m06(0, 5), self.m08(3 * W.GIB, 10 * W.GIB))
        self.assertEqual((s.disk_used_bytes, s.disk_quota_bytes, q["max_lag_bytes"]), (3 * W.GIB, 10 * W.GIB, 5))
        s, q = WM.sample_from(0, self.m06(0, 5), self.m08(3 * W.GIB, 10 * W.GIB, fresh=False))
        self.assertIsNone(s.disk_used_bytes)
        self.assertIn("stale", q["disk_used"]["basis"])
        s, q = WM.sample_from(0, self.m06(0, 5), self.m08(None, None), configured_disk_bytes=10 * W.GIB)
        self.assertEqual(s.disk_quota_bytes, 10 * W.GIB)
        self.assertIsNone(s.disk_used_bytes)
        self.assertIn("configured", q["disk_quota"]["basis"])

    def test_unknown_capacity_is_conservative_and_never_executes(self):
        out = WM.assess_series([(0, {"status": "not_collected", "data": {}}, None)])
        a = out["assessments"][-1]
        self.assertEqual((a["level"], a["executed"], a["mode"], out["executed"]), (W.STOP_NEW, False, "simulate", False))

    def test_safety_budget(self):
        b = WM.safety_budget()
        self.assertEqual(b["status"], "hypothesis")
        self.assertGreater(b["lead_time_s"], 0)
        self.assertTrue(b["time_threshold_covers_lead"])
        planning = [x for x in b["rates"] if x["rate_gib_h"] == 8.1][0]
        self.assertFalse(planning["triggered_at_cleanup_fraction"]["fits"])
        self.assertTrue(planning["triggered_at_stop_fraction"]["fits"])
        self.assertTrue(any("stop the writer" in f for f in b["findings"]))


class Identity(unittest.TestCase):
    def test_custom_role_covers_evidence_methods_and_nothing_writes(self):
        self.assertEqual(I.evidence_sa_permissions(), set(I.CUSTOM_ROLE["permissions"]))
        self.assertFalse([p for p in I.CUSTOM_ROLE["permissions"] if I.write_capable(p)])
        self.assertTrue(I.write_capable("cloudsql.instances.delete"))
        owner = {m for m, (_p, _s, who, _x) in C.METHODS.items() if who == "owner"}
        self.assertEqual(owner, set(I.OWNER_METHODS))
        self.assertIn("roles/logging.privateLogViewer (Data Access logs)", I.IDENTITY["never"])


class SimulatedCampaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.s02b import campaign_sim
        cls.S = campaign_sim
        cls.result = campaign_sim.run(None)

    def test_document_valid_with_13_checkpoints_and_simulated(self):
        d = self.result["doc"]
        self.assertEqual(contract.validate(d), [])
        self.assertEqual(sorted(c["name"] for c in d["lifecycle"]["checkpoints"]), sorted(CK.CHECKPOINTS))
        self.assertEqual(d["experiment"]["collection_mode"], "simulated")
        statuses = {c["name"]: c["status"] for c in d["lifecycle"]["checkpoints"]}
        self.assertEqual(statuses["financial_reconciliation"], "pending")
        self.assertIn(statuses["execution_sampling"], ("partial",))
        self.assertFalse([m for m in d["metrics"] if m["status"] == "observed"])

    def test_injected_failures_recorded_and_cleanup_ran(self):
        res = self.result["collection"]["results"]
        self.assertEqual(res["M09"]["status"], "simulated")          # A-21 §7: M09 in scope, same permission as M08
        checks = res["M13"]["data"]["checks"]                          # A-21: child reads refused after deletion
        self.assertEqual(checks["instances"]["verdict"], "implied_by_project_deletion")
        self.assertEqual(res["M13"]["data"]["audit_status"], "audit-incomplete")
        self.assertFalse(res["M10-before-cleanup"]["data"]["complete"])
        self.assertTrue(self.result["world"].deleted)
        ext = self.result["doc"]["extensions"]["pdr.gcp.s02b.collection/1.0"]
        self.assertEqual({c["source_kind"] for c in ext["collectors"]}, {"gcp_api", "postgresql", "manual", "none"})
        self.assertFalse(ext["wal_guard"]["executed"])

    def test_committed_outputs_match_a_fresh_build_and_hold_no_synthetic_secret(self):
        out = ROOT / "docs" / "evidence" / "s02b-offline" / "simulated-campaign"
        with tempfile.TemporaryDirectory() as t:
            old = os.environ.get("SOURCE_DATE_EPOCH")
            os.environ["SOURCE_DATE_EPOCH"] = str(int(self.S.T0 + 58 * 60))
            try:
                self.S.run(Path(t) / "x")
            finally:
                if old is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = old
            fresh = sorted(p.relative_to(Path(t) / "x") for p in (Path(t) / "x").rglob("*") if p.is_file())
            self.assertEqual(fresh, sorted(p.relative_to(out) for p in out.rglob("*") if p.is_file()))
            for rel in fresh:
                self.assertEqual((Path(t) / "x" / rel).read_bytes(), (out / rel).read_bytes(), str(rel))
        secrets = self.S._sensitive()
        blob = "".join(p.read_text() for p in out.rglob("*") if p.is_file())
        for k, v in secrets.items():
            self.assertNotIn(v, blob, k)

    def test_report_conforms_k1_to_k9(self):
        import subprocess
        rep = ROOT / "docs" / "evidence" / "s02b-offline" / "simulated-campaign" / "report"
        r = subprocess.run([sys.executable, str(ROOT / "eef/conformance/run.py"), str(rep)], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for k in range(1, 10):
            self.assertIn(f"K{k} pass", r.stdout)


if __name__ == "__main__":
    unittest.main()

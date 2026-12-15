"""A-17: offline tests of the S-02B preparation (C03, C12, C13, PG-WAL-01, EEF integration,
collection matrix, estimate). No cloud, no database: the decision code runs on fakes."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.s02b import errors as E  # noqa: E402
from tools.s02b import privileges as P  # noqa: E402
from tools.s02b import revocation as R  # noqa: E402
from tools.s02b import slots as SL  # noqa: E402
from tools.s02b import wal_guard as W  # noqa: E402

G = W.GIB


class Classification(unittest.TestCase):
    def c(self, **kw):
        return E.classify(E.Attempt(ok=False, **kw))

    def test_classes(self):
        self.assertEqual(E.classify(E.Attempt(ok=True)), E.OK)
        self.assertEqual(self.c(listener_up=False, proxy_authz_marker=True), E.PROXY_NOT_LISTENING)  # listener first
        self.assertEqual(self.c(listener_up=True, proxy_authz_marker=True, message="Connection refused"), E.CONNECTOR_AUTHZ_DENIED)
        self.assertEqual(self.c(sqlstate="57P03"), E.INSTANCE_UNAVAILABLE)
        self.assertEqual(self.c(message="the database system is starting up"), E.INSTANCE_UNAVAILABLE)
        self.assertEqual(self.c(sqlstate="28P01"), E.AUTHENTICATION_FAILED)
        self.assertEqual(self.c(message='password authentication failed for user "x"'), E.AUTHENTICATION_FAILED)
        self.assertEqual(self.c(sqlstate="42501"), E.SQL_PERMISSION_DENIED)
        self.assertEqual(self.c(sqlstate="42704"), E.OBJECT_MISSING)
        self.assertEqual(self.c(sqlstate="55006"), E.OBJECT_IN_USE)
        self.assertEqual(self.c(timed_out=True), E.TIMEOUT)
        self.assertEqual(self.c(message="could not connect to server: Connection refused"), E.NETWORK_UNREACHABLE)
        self.assertEqual(self.c(sqlstate="08006"), E.NETWORK_UNREACHABLE)
        self.assertEqual(self.c(sqlstate="XX000"), E.OTHER)

    def test_s02_c13_defect_cannot_recur(self):
        # S-02 treated every database error as "unreachable"; a privilege error is never infrastructure
        self.assertFalse(E.is_infrastructure(self.c(sqlstate="42501")))
        self.assertFalse(E.is_infrastructure(self.c(sqlstate="42704")))

    def test_s02_c12_defect_cannot_recur(self):
        # S-02 counted a query issued before the new proxy listened as a denial
        self.assertEqual(self.c(listener_up=False), E.PROXY_NOT_LISTENING)
        self.assertTrue(E.is_infrastructure(E.PROXY_NOT_LISTENING))


class Privileges(unittest.TestCase):
    PLAIN = {"rolname": "legacy", "rolsuper": False, "rolcreaterole": False, "rolcreatedb": False, "rolcanlogin": True,
             "rolreplication": True, "rolbypassrls": False}
    DENIED = {k: {"ok": False, "sqlstate": "42501"} for k in P.DENIED_OPERATIONS}

    def test_plain_sql_role_passes(self):
        self.assertEqual(P.evaluate_role(self.PLAIN, [], self.DENIED)["status"], "passed")

    def test_admin_api_user_fails_on_attributes_membership_and_allowed_operation(self):
        r = P.evaluate_role(dict(self.PLAIN, rolcreaterole=True, rolcreatedb=True), [("cloudsqlsuperuser", 1)],
                            dict(self.DENIED, create_role={"ok": True}))
        self.assertEqual(r["status"], "failed")
        self.assertIn("forbidden attribute rolcreaterole", r["findings"])
        self.assertIn("forbidden membership cloudsqlsuperuser (direct)", r["findings"])
        self.assertIn("operation allowed: create_role", r["findings"])

    def test_inherited_membership_is_found(self):
        r = P.evaluate_role(self.PLAIN, [("some_group", 1), ("cloudsqlsuperuser", 2)])
        self.assertIn("forbidden membership cloudsqlsuperuser (inherited (depth 2))", r["findings"])
        self.assertIn("unexpected membership some_group (direct): review", r["notes"])

    def test_missing_required_and_wrong_denial_reason(self):
        r = P.evaluate_role(dict(self.PLAIN, rolreplication=False), [], {"create_role": {"ok": False, "sqlstate": "08006"}})
        self.assertIn("missing required attribute rolreplication", r["findings"])
        self.assertTrue(any("not proof of a privilege denial" in f for f in r["findings"]))
        self.assertEqual(P.evaluate_role({}, [])["status"], "failed")

    def test_create_role_statement(self):
        s = P.create_role_sql("legacy")
        for kw in ("NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOBYPASSRLS", "REPLICATION", "LOGIN"):
            self.assertIn(kw, s)
        self.assertNotIn("PASSWORD", s)
        for bad in ("Legacy", "x; DROP", "1abc", "a-b", 'x"'):
            with self.assertRaises(ValueError):
                P.create_role_sql(bad)

    def test_comparison_prefers_sql_role(self):
        a = P.evaluate_role(dict(self.PLAIN, rolcreaterole=True), [])
        b = P.evaluate_role(self.PLAIN, [])
        self.assertEqual(P.compare_variants({"A": a, "B": b})["recommended"], "B")
        self.assertEqual(P.compare_variants({"A": a})["c03"], "failed")

    def test_queries_are_read_only(self):
        for q in (P.ROLE_ATTRIBUTES_SQL, P.MEMBERSHIPS_SQL):
            self.assertRegex(q.lstrip(), r"^(SELECT|WITH)")


class Revocation(unittest.TestCase):
    def drive(self, behaviour, params=R.Params(interval_s=5, timeout_s=60), revoke_ok=True, deadline=None):
        clock = {"t": 0.0}
        calls = {"revoke": 0}

        def probe(name):
            return behaviour(name, clock["t"])

        def revoke():
            calls["revoke"] += 1
            return revoke_ok
        tr = R.run(probe, revoke, lambda: clock["t"], lambda s: clock.__setitem__("t", clock["t"] + s), params,
                   deadline_ok=(lambda: clock["t"] < deadline) if deadline else (lambda: True))
        return R.evaluate(tr, params), calls

    def test_measured_with_confirmation(self):
        res, _ = self.drive(lambda n, t: E.CONNECTOR_AUTHZ_DENIED if n == "fresh_proxy_new_connection" and t >= 20 else E.OK)
        self.assertEqual(res["result"], "measured")
        self.assertEqual(res["denial_after_s"], 20)

    def test_single_flaky_denial_is_not_confirmed(self):
        res, _ = self.drive(lambda n, t: E.CONNECTOR_AUTHZ_DENIED if n == "fresh_proxy_new_connection" and t == 10 else E.OK)
        self.assertNotEqual(res["result"], "measured")
        # an unconfirmed denial also forbids the claim "no denial within the timeout"
        self.assertEqual(res["result"], "inconclusive")

    def test_gate_failure_never_revokes(self):
        res, calls = self.drive(lambda n, t: E.PROXY_NOT_LISTENING if n == "fresh_proxy_new_connection" else E.OK)
        self.assertEqual(calls["revoke"], 0)
        self.assertEqual(res["result"], "not_measured")
        self.assertEqual(res["outcome"], "not_measured")

    def test_failed_revoke_call(self):
        res, _ = self.drive(lambda n, t: E.OK, revoke_ok=False)
        self.assertEqual(res["result"], "not_measured")

    def test_infrastructure_is_never_a_denial(self):
        def b(n, t):
            if t < 1:
                return E.OK  # gate passes
            return E.TIMEOUT if n == "fresh_proxy_new_connection" else E.OK
        res, _ = self.drive(b)
        self.assertEqual(res["result"], "inconclusive_infrastructure")
        self.assertNotIn("denial_after_s", res if res["result"] != "measured" else {})

    def test_control_failure_makes_denials_unusable(self):
        def b(n, t):
            if t < 1:
                return E.OK
            return E.NETWORK_UNREACHABLE if n == "control" else (E.CONNECTOR_AUTHZ_DENIED if n == "fresh_proxy_new_connection" else E.OK)
        res, _ = self.drive(b)
        self.assertNotEqual(res["result"], "measured")

    def test_deadline_stops_without_claiming(self):
        res, _ = self.drive(lambda n, t: E.OK, deadline=20)
        self.assertEqual(res["outcome"], "not_measured")

    def test_distribution_keeps_every_result(self):
        d = R.distribution([{"result": "measured", "denial_after_s": 30}, {"result": "measured", "denial_after_s": 50},
                            {"result": "inconclusive_infrastructure"}])
        self.assertEqual(d["results"], {"measured": 2, "inconclusive_infrastructure": 1})
        self.assertEqual((d["min"], d["median"], d["max"]), (30, 40.0, 50))


class SlotRemoval(unittest.TestCase):
    def make(self, rows, drop_result=lambda s, u: E.OK, connect=(E.OK, E.OK), list_fail=False, walsenders=0):
        state = {"rows": [dict(r) for r in rows], "connect": list(connect), "calls": []}

        def connect_check():
            state["calls"].append("connect")
            return state["connect"].pop(0) if state["connect"] else E.OK

        def list_slots():
            state["calls"].append("list")
            return (E.TIMEOUT, []) if list_fail else (E.OK, [dict(r) for r in state["rows"]])

        def drop(s, u):
            state["calls"].append(f"drop {s} as {u}")
            res = drop_result(s, u)
            if res == E.OK:
                state["rows"] = [r for r in state["rows"] if r["slot_name"] != s]
            return res
        return state, (connect_check, list_slots, drop, lambda: (E.OK, walsenders))

    def slot(self, name, active=False):
        return {"slot_name": name, "active": active}

    def test_passes_and_order(self):
        st, f = self.make([self.slot("lakehouse_cdc")])
        r = SL.run(*f, expected=["lakehouse_cdc"])
        self.assertEqual(r["result"], "passed")
        self.assertEqual(st["calls"][:3], ["connect", "list", "drop lakehouse_cdc as cdc"])

    def test_owner_refused_falls_back_to_postgres(self):
        st, f = self.make([self.slot("s")], drop_result=lambda s, u: E.SQL_PERMISSION_DENIED if u == "cdc" else E.OK)
        r = SL.run(*f, expected=["s"])
        self.assertEqual(r["result"], "passed")
        self.assertTrue(r["drops"][0]["owner_refused"])

    def test_active_slot_is_not_forced(self):
        st, f = self.make([self.slot("s", active=True)])
        r = SL.run(*f, expected=["s"])
        self.assertEqual(r["result"], "failed")
        self.assertNotIn("drop s as cdc", st["calls"])

    def test_infrastructure_before_is_not_verifiable(self):
        st, f = self.make([self.slot("s")], connect=(E.TIMEOUT,))
        r = SL.run(*f, expected=["s"])
        self.assertEqual(r["result"], "not_verifiable")
        self.assertNotIn("list", st["calls"])

    def test_missing_expected_is_partial_not_passed(self):
        st, f = self.make([])
        self.assertEqual(SL.run(*f, expected=["lakehouse_cdc"])["result"], "partial")
        st, f = self.make([])
        self.assertEqual(SL.run(*f, expected=[])["result"], "not_measured")

    def test_left_or_privilege_failure_fails(self):
        st, f = self.make([self.slot("s")], drop_result=lambda s, u: E.SQL_PERMISSION_DENIED)
        r = SL.run(*f, expected=["s"])
        self.assertEqual(r["result"], "failed")
        self.assertEqual(r["left"], ["s"])

    def test_verification_connectivity_loss(self):
        st, f = self.make([self.slot("s")], connect=(E.OK, E.INSTANCE_UNAVAILABLE))
        self.assertEqual(SL.run(*f, expected=["s"])["result"], "not_verifiable")

    def test_walsender_left_is_partial(self):
        st, f = self.make([self.slot("s")], walsenders=1)
        self.assertEqual(SL.run(*f, expected=["s"])["result"], "partial")

    def test_drop_infrastructure_is_unproven(self):
        state = {"n": 0}

        def flaky(s, u):
            state["n"] += 1
            return E.TIMEOUT
        st, f = self.make([self.slot("s")], drop_result=flaky)
        # the slot disappears anyway (instance-side), but the drop itself is unproven
        conn, lst, drop, ws = f
        r = SL.run(conn, lambda: (E.OK, []) if state["n"] else lst(), drop, ws, expected=["s"])
        self.assertEqual(r["result"], "not_verifiable")


class WalGuard(unittest.TestCase):
    def s(self, t, used, quota=10 * G, retained=0, active=False, status="reserved", disk_from_monitoring=True):
        return W.Sample(t=t, disk_quota_bytes=quota, disk_used_bytes=int(used) if disk_from_monitoring else None,
                        database_bytes=int(0.3 * G), slots=[{"slot_name": "lakehouse_cdc", "active": active, "wal_status": status,
                                                              "retained_bytes": int(retained)}])

    def test_levels_by_fraction(self):
        for used, level in ((4 * G, W.OK), (5 * G, W.ALERT), (6.6 * G, W.STOP_NEW), (8.1 * G, W.EARLY_CLEANUP)):
            self.assertEqual(W.assess([self.s(0, used)])["level"], level, used)

    def test_unknown_capacity_stops_new_activity(self):
        a = W.assess([W.Sample(t=0, disk_quota_bytes=None, disk_used_bytes=None)])
        self.assertEqual(a["level"], W.STOP_NEW)

    def test_sql_fallback_is_an_estimate_with_allowance(self):
        a = W.assess([self.s(0, 0, retained=0.5 * G, disk_from_monitoring=False)])
        self.assertTrue(a["inputs"]["used_basis"].startswith("estimated"))
        self.assertEqual(a["inputs"]["used_bytes"], int(0.3 * G) + int(0.5 * G) + 2 * G)

    def test_inactive_slot_and_wal_status(self):
        self.assertEqual(W.assess([self.s(0, 2 * G, retained=1.2 * G)])["level"], W.ALERT)
        self.assertEqual(W.assess([self.s(0, 2 * G, retained=2.1 * G)])["level"], W.STOP_NEW)
        self.assertEqual(W.assess([self.s(0, 2 * G, retained=2.1 * G, active=True)])["level"], W.OK)
        self.assertEqual(W.assess([self.s(0, 2 * G, status="lost")])["level"], W.STOP_NEW)

    def test_rate_needs_a_window_and_time_trigger_is_an_extrapolation(self):
        rate = 4.05 * G / 3600
        one = W.assess([self.s(0, 2 * G)])
        self.assertIsNone(one["estimate"]["minutes_to_cleanup_line"])
        hist = [self.s(i * 30, 5 * G + i * 30 * rate, retained=i * 30 * rate) for i in range(10)]
        a = W.assess(hist)
        self.assertEqual(a["inputs"]["rate"]["status"], "observed")
        self.assertAlmostEqual(a["inputs"]["rate"]["value"], 4.05, places=2)
        self.assertEqual(a["estimate"]["status"], "hypothesis")
        self.assertTrue(a["estimate"]["extrapolation"])
        self.assertIn(a["level"], (W.STOP_NEW, W.ALERT))

    def test_simulated_runaway_escalates_and_never_executes(self):
        rate = 8.1 * G / 3600
        hist = [self.s(i * 60, 2 * G + i * 60 * rate, retained=i * 60 * rate) for i in range(50)]
        levels = [a["level"] for a in W.simulate(hist)]
        idx = [W.LEVELS.index(lv) for lv in levels]
        self.assertEqual(idx, sorted(idx))  # monotonic under monotonic growth
        self.assertEqual(levels[-1], W.EARLY_CLEANUP)
        self.assertTrue(all(a["executed"] is False for a in W.simulate(hist)))

    def test_execute_mode_does_not_exist(self):
        with self.assertRaises(ValueError):
            W.assess([self.s(0, 2 * G)], mode="execute")

    def test_guard_has_no_database_or_cloud_access(self):
        src = (ROOT / "tools" / "s02b" / "wal_guard.py").read_text()
        for bad in ("import psycopg", "import subprocess", "urllib", "gcloud", "pg_drop_replication_slot", "pg_terminate_backend"):
            self.assertNotIn(bad, src)
        for q in W.READ_ONLY_QUERIES.values():
            self.assertTrue(q.lstrip().startswith("SELECT"))


class EvidenceDocument(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.s02b import evidence, synthetic
        cls.evidence, cls.synthetic = evidence, synthetic
        cls.rec = synthetic.run_record()
        cls.doc = evidence.build(cls.rec, synthetic.raw_inputs())

    def test_valid_and_simulated_throughout(self):
        from eef.core import contract
        self.assertEqual(contract.validate(self.doc), [])
        self.assertEqual(self.doc["experiment"]["collection_mode"], "simulated")
        self.assertTrue(self.doc["limitations"][0].startswith("simulated"))
        for t in self.doc["tests"]:
            self.assertNotEqual(t["status"], "observed", t["id"])
        self.assertFalse(any(m["status"] == "observed" for m in self.doc["metrics"]))

    def test_all_checkpoints_and_required_evidence_mapped(self):
        from eef.core.checkpoints import CHECKPOINTS
        self.assertEqual(sorted(c["name"] for c in self.doc["lifecycle"]["checkpoints"]), sorted(CHECKPOINTS))
        ids = {t["id"] for t in self.doc["tests"]}
        self.assertEqual(ids, {"C03", "C10b", "C13", "C12-sql", "C12-connector"})
        names = {m["name"] for m in self.doc["metrics"]}
        for n in ("wal.retained", "wal.retained_growth", "revocation.connector_denial"):
            self.assertIn(n, names)
        keys = {c["key"] for c in self.doc["security"]["controls"]}
        self.assertIn("replication_slots.left", keys)
        self.assertIn("audit.denied_or_failed_calls", keys)

    def test_extrapolation_is_a_hypothesis_and_costs_pending(self):
        for m in self.doc["metrics"]:
            if m.get("extrapolation"):
                self.assertEqual(m["status"], "hypothesis")
        billed = [e for e in self.doc["costs"]["entries"] if e["kind"] in ("billed_gross", "credits", "discounts", "net")]
        self.assertEqual(len(billed), 4)
        self.assertTrue(all(e["value"]["value"] is None and e["value"]["status"] == "pending" for e in billed))
        env = [e for e in self.doc["costs"]["entries"] if e["kind"] == "authorized_envelope"][0]
        self.assertIsNone(env["value"]["value"])  # proposal, not authorized

    def test_live_failures_are_never_upgraded(self):
        import copy
        run = copy.deepcopy(self.rec)
        run["mode"] = "live"
        run["privileges"]["comparison"]["c03"] = "failed"
        run["c13"] = {"result": "not_verifiable", "outcome": "not_measured", "reason": "timeout"}
        run["c12"] = {}
        run.pop("wal")
        doc = self.evidence.build(run)
        t = {x["id"]: x for x in doc["tests"]}
        self.assertEqual((t["C03"]["outcome"], t["C03"]["status"]), ("failed", "failed"))
        self.assertEqual(t["C13"]["outcome"], "not_measured")
        self.assertEqual(t["C12-connector"]["outcome"], "not_measured")
        self.assertEqual(t["C10b"]["outcome"], "not_measured")
        self.assertEqual(doc["experiment"]["collection_mode"], "live")
        keys = {c["key"]: c for c in doc["security"]["controls"]}
        self.assertEqual(keys["audit.events"]["value"]["status"], "not_collected")

    def test_committed_fixture_matches_and_conforms(self):
        from eef.conformance import run as conformance
        committed = json.loads((ROOT / "tests" / "fixtures" / "s02b" / "cec-simulated.json").read_text())
        self.assertEqual(committed, json.loads(json.dumps(self.doc, sort_keys=True, ensure_ascii=False)))
        res, n = conformance.k5_to_k8([str(ROOT / "tests" / "fixtures" / "s02b")])
        self.assertEqual(n, 1)
        self.assertTrue(all(v == [] for v in res.values()), res)

    def test_report_renders_and_scans_clean(self):
        from eef.core import report, sanitize
        from eef.providers.gcp.patterns import PACK
        with tempfile.TemporaryDirectory() as d:
            report.generate(self.doc, Path(d))
            self.assertEqual(sanitize.scan_path(Path(d), sanitize.Sanitizer(packs=[PACK])), [])

    def test_shared_kit_untouched(self):
        from eef.conformance import run as conformance
        self.assertEqual(conformance.k9(), [])


class MatrixAndEstimate(unittest.TestCase):
    def setUp(self):
        self.m = json.loads((ROOT / "tools" / "s02b" / "collection_matrix.json").read_text())

    def test_every_entry_complete(self):
        need = ("evidence", "source", "api", "permission", "identity", "level", "frequency", "cost", "sensitivity", "timeout_s",
                "on_failure", "timing")
        for e in self.m["entries"]:
            for k in need:
                self.assertIn(k, e, (e["id"], k))
            self.assertIn(e["level"], ("required", "optional"))
            self.assertIn(e["cost"]["status"], ("D", "E", "P"))
            if e["cost"]["value"] == 0:
                self.fail(f"{e['id']}: a cost is never recorded as zero")

    def test_monitoring_and_logging_need_owner_approval(self):
        e = {x["id"]: x for x in self.m["entries"]}
        for i in ("M08", "M10"):
            self.assertIn("owner approval", e[i]["requires"])
            self.assertIn("before cleanup", e[i]["timing"].replace("_", " "))
        self.assertEqual(e["M11"]["recommendation"], "do not enable")

    def test_no_forbidden_grant(self):
        roles = {g["role"] for g in self.m["grants_proposed"]}
        for bad in ("roles/owner", "roles/editor", "roles/logging.privateLogViewer"):
            self.assertNotIn(bad, roles)
        self.assertIn("not authorized", self.m["status"])

    def test_estimate_within_envelope_and_never_zero(self):
        from tools.s02b import estimate
        e = estimate.estimate()
        self.assertTrue(e["envelope_sufficient"])
        self.assertLessEqual(e["worst_case_usd"], 0.50)
        self.assertEqual(e["exposure_if_authorized"], 3.17)
        self.assertLessEqual(e["exposure_if_authorized"], e["line_limit"])
        self.assertIsNone(e["evidence_collection"]["admin_activity_audit_usd"])
        self.assertGreater(e["scenarios"]["planned"], 0)


class LocalDrillRecord(unittest.TestCase):
    PATH = ROOT / "docs" / "evidence" / "s02b-offline" / "local-drill.json"

    def setUp(self):
        if not self.PATH.exists():
            self.skipTest("local drill not recorded")
        self.d = json.loads(self.PATH.read_text())

    def test_level_and_results(self):
        self.assertEqual(self.d["level"], "L")
        self.assertIn("not_shown", self.d)
        self.assertEqual(self.d["privileges"]["comparison"]["recommended"], "B")
        self.assertEqual(self.d["privileges"]["A"]["status"], "failed")
        self.assertEqual(self.d["slots"]["c13"]["result"], "passed")
        self.assertEqual(self.d["slots"]["c13"]["scenario_while_consumer_active"]["result"], "failed")
        neg = self.d["slots"]["negatives"]
        self.assertEqual(neg["drop_missing_slot"]["sqlstate"], "42704")
        self.assertEqual(neg["drop_active_slot"]["sqlstate"], "55006")
        self.assertEqual(self.d["revocation_sql"]["existing_session_next_decoding_call"]["sqlstate"], "42501")
        self.assertEqual(self.d["connection_errors"], {"wrong_password": "authentication_failed", "closed_port": "network_unreachable"})

    def test_offline_outputs_scan_clean(self):
        from eef.core import sanitize
        from eef.providers.gcp.patterns import PACK
        san = sanitize.Sanitizer(packs=[PACK])
        for rel in ("docs/evidence/s02b-offline", "tests/fixtures/s02b"):
            self.assertEqual(sanitize.scan_path(ROOT / rel, san, root=ROOT), [], rel)


class Scope(unittest.TestCase):
    def test_no_cloud_mutation_in_s02b_tools(self):
        for f in (ROOT / "tools" / "s02b").glob("*.py"):
            src = f.read_text()
            for bad in ("remove-iam-policy-binding", "add-iam-policy-binding", "services enable", "instances delete", "gcloud\"", "'gcloud'"):
                self.assertNotIn(bad, src, f.name)

    def test_s02_original_tooling_and_evidence_unchanged(self):
        import subprocess
        r = subprocess.run(["git", "diff", "--name-only", "origin/main", "--", "tools/s02", "docs/evidence/v0.4.0", "docs/evidence/v0.3.0",
                            "eef/core", "eef/contracts", "eef/templates", "eef/conformance", "dist/eef"],
                           cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            self.skipTest("git origin/main not available")
        # A-19 (EEF-17, option A) redacts five preserved files and adds one record per directory;
        # tests/test_eef17_sanitization.py proves that only identifiers changed. Nothing else may change.
        eef17 = {f"docs/evidence/{d}/{n}" for d, ns in {"v0.3.0/g08": ["cleanup.log", "gcloud-journal.jsonl", "iam-snapshot.json"],
                                                         "v0.4.0/s02": ["cleanup.log", "gcloud-journal.jsonl"]}.items() for n in ns + ["SANITIZATION.json"]}
        # A-24a-R3 (doc 45 §7): the only other change allowed is the preventive gate before the S-02 catalog container
        # starts (SG5, approved image ID, --pull=never); the exact changed lines are pinned here.
        # A24A-SIGN.1: the diff is taken against the last commit before the gate (febfc42), so the whole allowed
        # change stays pinned after A-24a-R3 merged (comparing with origin/main would then see only the delta).
        changed = (set(r.stdout.split()) - eef17) | {"tools/s02/cases.py"}
        if "tools/s02/cases.py" in changed:
            d = subprocess.run(["git", "diff", "-U0", PRE_GATE, "--", "tools/s02/cases.py"], cwd=ROOT, capture_output=True, text=True).stdout
            lines = sorted(ln[0] + ln[1:].strip() for ln in d.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---")))
            self.assertEqual(lines, sorted(S02_GATE_DIFF))
            changed.discard("tools/s02/cases.py")
        self.assertEqual(changed, set())


PRE_GATE = "febfc425dd4d8aa193bbf7f68cdf822083f34bfd"  # main before A-24a-R3 (PR #14)
S02_GATE_DIFF = [
    '-subprocess.run(["docker", "run", "-d", "--name", CATALOG_CONTAINER, "--label", "pdr-spike=s02",',
    '+from tools.security.gate import guard as security_gate  # A-24a-R3: SG5 before the container starts',
    '+image_id = security_gate.require_image(CATALOG_IMAGE, "s02-catalog")',
    '+subprocess.run(["docker", "run", "--pull=never", "--platform", image_id.platform, "-d", "--name", CATALOG_CONTAINER, "--label", "pdr-spike=s02",',
    '-"-e", "POSTGRES_PASSWORD=lakehouse", CATALOG_IMAGE], check=True, capture_output=True)',
    '+"-e", "POSTGRES_PASSWORD=lakehouse", image_id], check=True, capture_output=True)',
]


if __name__ == "__main__":
    unittest.main()

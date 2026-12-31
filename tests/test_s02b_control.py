"""S-02B limits, stop rules, stopper specification, watcher and cleanup (doc 108). Offline: a fake gcloud, synthetic ids, no cloud."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.s02b import control as C  # noqa: E402
from tools.s02b import estimate, identity, revocation, stop_confirm  # noqa: E402

P = "pdr-s02b-" + "0f0f0f"
BA = "-".join(["0" * 6] * 3)
FAKE = ROOT / "tests/fixtures/s02b/fake_gcloud_s02b.py"
GOOD = {"state": "ACTIVE", "label": "s02b", "parent": "", "instances": C.INSTANCE}
CALM = {"now_min": 30, "credential_exposed": False, "resource_outside_project": False, "unexpected_iam_change": False,
        "permission_refused": False, "heartbeat_age_s": 10, "stopper_ready": True, "cost_estimate_usd": 0.05, "reprovisions": 0,
        "guard_level": "ok", "writer_stop": "not_requested"}


class Schedule(unittest.TestCase):
    def test_rounds_that_fit(self):
        self.assertEqual([C.schedule(m)["c12_rounds"] for m in (10, 12, 13, 20, 25)], [3, 3, 2, 2, 2])

    def test_two_complete_rounds_are_the_minimum(self):
        self.assertEqual([C.c12_valid(n) for n in (0, 1, 2, 3)], [False, False, True, True])
        self.assertEqual([C.third_round(m) for m in (61, 61.1, 74)], [True, False, False])

    def test_steps_are_contiguous_and_end_in_time(self):
        for start in range(12, 26):
            s = C.schedule(start)
            with self.subTest(start=start):
                self.assertTrue(s["fits"])
                self.assertEqual(s["steps"][0][1], start)
                self.assertLessEqual(s["ends"], C.LIMITS["cases_end"])
                self.assertEqual(s["steps"][-1][2], s["ends"])
                wal = next(x for x in s["steps"] if x[0] == "WAL")
                self.assertGreaterEqual(wal[2] - wal[1], C.WAL_MIN)
                rounds = [x for x in s["steps"] if x[0].startswith("C12 round")]
                self.assertEqual(len(rounds), s["c12_rounds"])
                for a, b in zip(rounds, rounds[1:]):
                    self.assertEqual(b[1] - a[2], C.C12_REGRANT)

    def test_late_provisioning_runs_nothing(self):
        self.assertEqual(C.schedule(26)["steps"], [])
        self.assertFalse(C.schedule(26)["fits"])

    def test_bounds_agree_with_the_modules_they_describe(self):
        self.assertGreaterEqual(C.C12_ROUND * 60, revocation.Params().timeout_s + 30)
        self.assertIn("180", json.dumps(stop_confirm.stop_budget(), default=str))
        self.assertEqual(C.STOP * 60, 180)

    def test_the_old_window_did_not_hold_three_rounds(self):
        self.assertGreater(3 * C.C12_ROUND + 2 * C.C12_REGRANT, 74 - 65)

    def test_may_start(self):
        self.assertTrue(C.may_start(6, 68))
        self.assertFalse(C.may_start(6, 68.1))
        self.assertFalse(C.may_start(0, 10))
        self.assertFalse(C.may_start(6, -1))

    def test_order_of_limits(self):
        x = C.LIMITS
        flat = [x["setup"], x["provisioned"], x["cases_end"], x["cleanup"], x["watcher"], x["stopper"][0], x["window"], x["stopper"][1], x["retries_end"]]
        self.assertEqual(flat, sorted(flat))
        sh = (ROOT / "tools/s02b/deadline.sh").read_text()
        for name, key in (("cleanup_start", "cleanup"), ("automatic", "watcher"), ("window", "window"), ("emergency_end", "retries_end")):
            self.assertIn(f"{name}=$(({x[key] * 60} / div))", sh)


class Decide(unittest.TestCase):
    def test_calm(self):
        self.assertEqual(C.decide(CALM), (C.CONTINUE, []))

    def test_each_missing_or_badly_typed_value_stops(self):
        for k in CALM:
            for bad in (None, "x", float("nan")):
                with self.subTest(k=k, bad=bad):
                    self.assertNotEqual(C.decide(CALM | {k: bad})[0], C.CONTINUE)
            with self.subTest(absent=k):
                self.assertNotEqual(C.decide({a: b for a, b in CALM.items() if a != k})[0], C.CONTINUE)

    def test_cleanup_reasons(self):
        for change in ({"credential_exposed": True}, {"resource_outside_project": True}, {"unexpected_iam_change": True},
                       {"permission_refused": True}, {"heartbeat_age_s": 301}, {"stopper_ready": False}, {"cost_estimate_usd": 0.40},
                       {"reprovisions": 2}, {"guard_level": "early_cleanup"}, {"writer_stop": "unconfirmed"},
                       {"writer_stop": "growing_without_writer"}, {"now_min": 80}, {"now_min": -1}, {"reprovisions": True}):
            with self.subTest(change=change):
                self.assertEqual(C.decide(CALM | change)[0], C.CLEAN)

    def test_stop_new_only(self):
        for change in ({"now_min": 74}, {"guard_level": "stop_generation"}, {"guard_level": None}):
            self.assertEqual(C.decide(CALM | change)[0], C.STOP_NEW)

    def test_limits_themselves_are_allowed(self):
        for change in ({"heartbeat_age_s": 300}, {"reprovisions": 1}, {"now_min": 73.9}, {"guard_level": "alert"}, {"writer_stop": "confirmed"}):
            self.assertEqual(C.decide(CALM | change)[0], C.CONTINUE)

    def test_cleanup_wins_and_keeps_every_reason(self):
        action, why = C.decide(CALM | {"guard_level": "stop", "credential_exposed": True})
        self.assertEqual((action, len(why)), (C.CLEAN, 2))


class Stopper(unittest.TestCase):
    T0 = dt.datetime(2026, 12, 31, 22, 30, 1, tzinfo=dt.UTC)

    def test_times_never_early_and_cross_midnight(self):
        jobs = C.stopper_jobs(P, self.T0)
        self.assertEqual([j["schedule"] for j in jobs], ["6 0 1 1 *", "36 0 1 1 *"])
        local = self.T0.astimezone(dt.timezone(dt.timedelta(hours=-3)))
        self.assertEqual(C.stopper_jobs(P, local), jobs)

    def test_only_the_campaign_instance(self):
        for j in C.stopper_jobs(P, self.T0):
            t = j["httpTarget"]
            self.assertEqual((t["httpMethod"], t["uri"]),
                             ("DELETE", f"https://sqladmin.googleapis.com/v1/projects/{P}/instances/{C.INSTANCE}"))
        self.assertEqual(C.STOPPER_ROLE["permissions"], ["cloudsql.instances.delete"])

    def seen(self):
        return {"jobs": [j | {"state": "ENABLED"} for j in C.stopper_jobs(P, self.T0)], "account_bindings": [], "keys": [],
                "bindings": [{"role": "roles/owner", "members": ["user:x"]}, C.stopper_binding(P, self.T0)],
                "permissions": ["cloudsql.instances.delete"]}

    def check(self, seen, minutes=5):
        return C.check_stopper(seen, P, self.T0, self.T0 + dt.timedelta(minutes=minutes))

    def test_binding_one_instance_and_an_end(self):
        x = C.stopper_binding(P, self.T0)["condition"]["expression"]
        self.assertIn(f"resource.name == 'projects/{P}/instances/{C.INSTANCE}'", x)
        self.assertIn("request.time < timestamp('2027-01-01T01:00:01Z')", x)
        self.assertNotIn("||", x)

    def test_every_attempt_ends_before_the_next_job_and_before_the_right_ends(self):
        tail = 1 + C.stopper_last_attempt_s() / 60
        first, second = C.LIMITS["stopper"]
        self.assertLess(first + tail, second)
        self.assertLess(second + tail, C.LIMITS["retries_end"])

    def test_read_back(self):
        self.assertEqual(self.check(self.seen()), [])
        self.assertTrue(self.check(self.seen(), 25))
        for k in self.seen():
            with self.subTest(missing=k):
                self.assertTrue(self.check({a: b for a, b in self.seen().items() if a != k}))
                self.assertTrue(self.check(self.seen() | {k: None}))

    def test_read_back_differences(self):
        def job(**kw):
            s = self.seen()
            s["jobs"][1] |= kw
            return s

        def bind(**kw):
            s = self.seen()
            s["bindings"][1] |= kw
            return s
        good = self.seen()
        other = {"httpMethod": "DELETE", "uri": "https://sqladmin.googleapis.com/v1/projects/x/instances/y"}
        for name, s in {"paused": job(state="PAUSED"), "no state": job(state=None), "other time": job(schedule="0 0 1 1 *"), "other target": job(httpTarget=other),
                        "zone": job(timeZone="America/Sao_Paulo"), "one job": good | {"jobs": good["jobs"][:1]},
                        "extra job": good | {"jobs": good["jobs"] + [{"name": "z", "state": "ENABLED"}]},
                        "no condition": bind(condition=None), "wider": bind(condition={"title": "pdr-s02b-stopper", "expression": "true"}),
                        "other role": bind(role="roles/cloudsql.admin"), "other member": bind(members=C.stopper_binding(P, self.T0)["members"] + ["user:x"]),
                        "no binding": good | {"bindings": []}, "second binding": good | {"bindings": good["bindings"] + [C.stopper_binding(P, self.T0)]},
                        "more rights": good | {"permissions": ["cloudsql.instances.delete", "cloudsql.instances.get"]},
                        "a key": good | {"keys": ["k"]}, "impersonated": good | {"account_bindings": [{"role": "x"}]}}.items():
            with self.subTest(name):
                self.assertTrue(self.check(s))

    def test_refusals(self):
        for bad in ("my-first-project", "pdr-s02-0f0f0f", P + "/x", P + "\n"):
            with self.assertRaises(ValueError):
                C.stopper_jobs(bad, self.T0)
        with self.assertRaises(ValueError):
            C.stopper_jobs(P, self.T0.replace(tzinfo=None))


class Entry(unittest.TestCase):
    ENTRY = json.loads((ROOT / "tools/s02b/entry.json").read_text())

    def test_not_ready_today(self):
        self.assertIs(self.ENTRY["authorized"], False)
        out = C.missing()
        for i in ("E01", "E02", "E03", "E06", "E10"):
            self.assertTrue(any(x.startswith(i) for x in out))
        self.assertEqual(sum(x.startswith("cost not read") for x in out), 3)

    def test_met_items_name_a_file_that_exists(self):
        for i in self.ENTRY["items"]:
            if i["state"] == "met":
                self.assertTrue((ROOT / i["evidence"].split(" ")[0]).is_file(), i)

    def test_rules(self):
        done = {"items": [{"id": "E01", "what": "x", "state": "met"}], "cost_waived_by_owner": ["b"]}
        self.assertEqual(C.missing(done, {"entries": [{"campaign": "a", "pending_reconciliation": False}, {"campaign": "b"}]}), [])
        self.assertEqual(len(C.missing(done, {"entries": [{"campaign": "c"}]})), 1)
        self.assertEqual(C.missing({"items": []}, {"entries": []}), ["no entry criteria"])


class Proxy(unittest.TestCase):
    PIN = json.loads((ROOT / "tools/s02b/proxy_pin.json").read_text())

    def test_the_right_bytes_are_not_an_approval(self):
        f = Path(tempfile.mkdtemp()) / "p"
        f.write_bytes(b"x")
        pin = {"sha256": hashlib.sha256(b"x").hexdigest(), "approved_for_execution": False}
        self.assertEqual(C.proxy_problems(f, pin), ["use not approved"])
        self.assertEqual(C.proxy_problems(f, pin | {"approved_for_execution": True}), [])
        self.assertEqual(C.proxy_problems(f, pin | {"approved_for_execution": "yes"}), ["use not approved"])
        self.assertEqual(len(C.proxy_problems(f, {})), 2)
        f.write_bytes(b"y")
        self.assertEqual(C.proxy_problems(f, pin | {"approved_for_execution": True}), ["other bytes than the pin"])
        self.assertIn("no file", C.proxy_problems(f.with_name("q")))

    def test_the_pin(self):
        self.assertIs(self.PIN["approved_for_execution"], False)
        self.assertIn("/v" + self.PIN["version"] + "/", self.PIN["url"])
        self.assertTrue(self.PIN["url"].startswith("https://storage.googleapis.com/cloud-sql-connectors/"))


class Cost(unittest.TestCase):
    def test_revalidated(self):
        r = estimate.revalidated()
        self.assertEqual(r["prices_changed"], {})
        self.assertGreater(r["worst_case_usd"], r["before_usd"])
        self.assertLess(r["with_contingency_usd"], C.COST_STOP_USD)
        self.assertTrue(r["envelope_sufficient"])
        self.assertLess(r["workstation_lost_with_stopper_usd"], r["worst_case_usd"])
        self.assertLess(r["stopper_usd"], 0.02)
        self.assertIs(r["envelope_authorized"], False)
        self.assertTrue(r["pending"])


class Shell(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.cfg, self.fake = self.d / "cfg", self.d / "fake"
        self.cfg.mkdir(), self.fake.mkdir()

    def env(self, **over):
        for k, v in {**GOOD, **over}.items():
            (self.fake / k).write_text(v)
        return {"PATH": "/usr/bin:/bin", "HOME": str(self.d), "PDR_S02B_CONFIG": str(self.cfg), "PDR_S02B_GCLOUD": str(FAKE),
                "FAKE_GCLOUD_DIR": str(self.fake), "PDR_S02B_DEADLINE_DIV": "1800", "PDR_S02B_TICK": "1"}

    def calls(self):
        f = self.fake / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    def done(self):
        return (self.cfg / f"cleanup-done-{P}").exists()

    def cleanup(self, project=P, **over):
        return subprocess.run([str(ROOT / "tools/s02b/cleanup.sh"), project, BA], capture_output=True, text=True, env=self.env(**over))

    def watch(self, t0=None, **over):
        if t0 is not None:
            (self.cfg / "t0").write_text(str(t0))
        return subprocess.run([str(ROOT / "tools/s02b/deadline.sh"), P, BA], capture_output=True, text=True, env=self.env(**over), timeout=60)

    def test_cleanup_order(self):
        (self.cfg / "pgpass").write_text("x")
        r = self.cleanup()
        self.assertEqual(r.returncode, 0, r.stderr)
        want = [f"sql instances delete {C.INSTANCE}", "iam service-accounts delete pdr-s02b-admin", "iam service-accounts delete pdr-s02b-evidence",
                f"iam roles delete {identity.CUSTOM_ROLE['id']}", "billing budgets delete", "scheduler jobs delete pdr-s02b-stop-1",
                "scheduler jobs delete pdr-s02b-stop-2", "projects remove-iam-policy-binding", "iam service-accounts delete pdr-s02b-stopper",
                f"iam roles delete {C.STOPPER_ROLE['id']}", "projects delete"]
        at = [next(i for i, c in enumerate(self.calls()) if c.startswith(w)) for w in want]
        self.assertEqual(at, sorted(at))
        self.assertTrue(self.done())
        self.assertFalse((self.cfg / "pgpass").exists())
        self.assertNotIn(BA, r.stdout + r.stderr)

    def test_cleanup_refusals_delete_nothing(self):
        for project, over, rc in (("my-first-project", {}, 2), ("pdr-s02-0f0f0f", {}, 2), (P, {"label": "s02"}, 2), (P, {"parent": "1"}, 2),
                                  (P, {"instances": C.INSTANCE + "\nother"}, 3), (P, {"fail": "parent.id"}, 4)):
            with self.subTest(over=over, project=project):
                self.assertEqual(self.cleanup(project, **over).returncode, rc)
                self.assertFalse([c for c in self.calls() if " delete" in c])
                self.assertFalse(self.done())

    def test_no_answer_is_not_done(self):
        self.assertEqual(self.cleanup(state="").returncode, 4)
        self.assertFalse(self.done())

    def test_failed_project_deletion_is_not_done_and_can_be_repeated(self):
        self.assertEqual(self.cleanup(fail="projects delete").returncode, 4)
        self.assertFalse(self.done())
        self.assertEqual(self.cleanup(fail="", instances="").returncode, 0)

    def test_stopper_stays_while_the_instance_is_there(self):
        self.cleanup(fail="sql instances delete\nprojects delete")
        self.assertFalse([c for c in self.calls() if "scheduler jobs delete" in c or "pdr-s02b-stopper" in c])

    def test_stopper_stays_when_the_list_does_not_answer(self):
        self.cleanup(fail="sql instances list\nprojects delete")
        self.assertFalse([c for c in self.calls() if "scheduler jobs delete" in c])

    def test_a_reused_pid_is_not_killed(self):
        p = subprocess.Popen(["sleep", "30"])
        try:
            (self.cfg / "proxy.pid").write_text(str(p.pid))
            self.cleanup()
            self.assertIsNone(p.poll())
        finally:
            p.kill()
            p.wait()

    def test_watcher_cleans_and_leaves(self):
        r = self.watch()
        self.assertEqual(r.returncode, 0)
        self.assertTrue(self.done())
        self.assertTrue((self.cfg / f"cleanup-start-{P}").exists())
        self.assertLess(time.time() - int((self.cfg / "heartbeat").read_text()), 30)

    def test_watcher_without_answers_never_says_done(self):
        r = self.watch(state="")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(self.done())
        self.assertIn("WINDOW PASSED", (self.cfg / "deadline.log").read_text())

    def test_watcher_started_again_keeps_the_first_t0(self):
        t0 = int(time.time()) - 4
        self.assertEqual(self.watch(t0=t0).returncode, 0)
        self.assertEqual((self.cfg / "t0").read_text().strip(), str(t0))

    def test_bad_t0_cleans_now(self):
        for bad in ("", "abc", int(time.time()) + 5000):
            with self.subTest(bad=bad):
                (self.cfg / f"cleanup-done-{P}").unlink(missing_ok=True)
                self.assertEqual(self.watch(t0=bad).returncode, 0)
                self.assertIn("cleaning now", (self.cfg / "deadline.log").read_text())

    def test_one_watcher_only(self):
        env = self.env() | {"PDR_S02B_DEADLINE_DIV": "1"}
        first = subprocess.Popen([str(ROOT / "tools/s02b/deadline.sh"), P], env=env)
        try:
            for _ in range(50):
                if (self.cfg / "heartbeat").exists():
                    break
                time.sleep(0.1)
            self.assertEqual(self.watch().returncode, 2)
        finally:
            first.kill()
            first.wait()

    def test_hooks_cannot_extend(self):
        for k, v in (("PDR_S02B_DEADLINE_DIV", "0"), ("PDR_S02B_DEADLINE_DIV", "0.5"), ("PDR_S02B_TICK", "31"), ("PDR_S02B_TICK", "0")):
            r = subprocess.run([str(ROOT / "tools/s02b/deadline.sh"), P], env=self.env() | {k: v}, capture_output=True, timeout=20)
            self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()

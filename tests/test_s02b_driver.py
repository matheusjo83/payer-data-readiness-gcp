"""Driver of S-02B (doc 110), rehearsed with simulated dependencies. pdr: security-relevant

Nothing here shows how Cloud SQL, IAM or Cloud Scheduler behave: only what the driver decides, and that the deadlines fit together.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core import contract  # noqa: E402
from tools.s02b import control as L  # noqa: E402
from tools.s02b import driver as D  # noqa: E402
from tools.s02b import driver_sim as S  # noqa: E402
from tools.s02b import errors as E  # noqa: E402
from tools.s02b import revocation as R  # noqa: E402


def starts(r):
    return [(e["t"] / 60, e["step"], e["worst_min"]) for e in r["driver"].events if e["event"] == "start"]


class Rules(unittest.TestCase):
    """What must hold in every run, whatever fails."""

    def hold(self, r, name):
        w, d, rep = r["world"], r["driver"], r["report"]
        ev = d.events
        ops = [(t, op) for t, who, op in w.log if who == "driver"]
        first = {op: t for t, op in reversed(ops)}
        with self.subTest(name):
            for t, step, worst in starts(r):
                self.assertLessEqual(t + worst, L.LIMITS["cases_end"], step)
            halts = [i for i, e in enumerate(ev) if e["event"] in ("halt", "cleanup")]
            if halts:
                self.assertFalse([e for e in ev[halts[0]:] if e["event"] == "start"], "a case after the end")
            if "create_instance" in first:
                self.assertLess(first["create_budget"], first["create_instance"])
                self.assertLess(first["create_stopper"], first["create_instance"])
                self.assertIn([], [e.get("problems") for e in ev if e["event"] == "stopper"])
            self.assertLessEqual(sum(op == "create_instance" for _, op in ops), 2)
            self.assertLessEqual(w.births, 2)
            if {"NOREPLICATION", "revoke_client"} & set(first):  # access goes only when no slot is left
                self.assertEqual(d.cases["C13"]["left"], [])
            c12 = d.cases.get("C12-connector", {"rounds": [], "outcome": "not_measured"})
            whole = [x for x in c12["rounds"] if x["complete"]]
            self.assertEqual(c12["outcome"] == "observed", len(whole) >= 2)
            self.assertLessEqual(len(c12["rounds"]), 3)
            for x in whole:
                self.assertLessEqual(x["start_min"] + x["took_s"] / 60, L.LIMITS["cases_end"] + 0.02)
            self.assertTrue(all(e["evidence"] == "simulated" for e in ev))
            if w.born_at is not None and w.f.get("job_fails") != "both":
                self.assertIsNotNone(w.gone_at)
                self.assertLess(w.gone_at / 60, L.LIMITS["retries_end"])
            if rep:
                self.assertEqual((rep["evidence"], rep["operational_evidence"]), ("simulated", False))
                self.assertTrue(rep["cleanup"]["confirmed"] or rep["owner_must_act"])
                if rep["verdict"] == "complete":
                    self.assertTrue(rep["cleanup"]["confirmed"] and w.mark and not rep["halt"])
                    self.assertEqual(len(rep["cases"]), 6)
                if rep["cleanup"]["confirmed"] and w.project_state:
                    self.assertEqual(w.project_state, "DELETE_REQUESTED")
        return r

    def test_01_each_scenario(self):
        for name, (fault, verdict, confirmed, word) in S.SCENARIOS.items():
            r = self.hold(S.rehearse(fault), name)
            rep = r["report"]
            with self.subTest(name):
                self.assertEqual(rep and rep["verdict"], verdict)
                if rep:
                    self.assertEqual(rep["cleanup"]["confirmed"], confirmed)
                    self.assertEqual(bool(rep["halt"]) and bool(word), bool(word))
                    if word:
                        self.assertIn(word, "; ".join(rep["halt"]["reasons"]))
                else:
                    self.assertEqual(r["world"].mark, confirmed)

    def test_02_lost_at_any_minute(self):
        """The workstation, the driver alone, the network, a pause: each one begun at each minute of a long run."""
        slow = {"create_min": 20, "denied_after_s": 9999, "role_s": 180}
        for m in range(0, 78):
            for fault in ({"workstation_lost": m}, {"driver_killed": m}, {"offline": [(m, S.NEVER)]}, {"offline": [(m, m + 7)]}, {"suspend": (m + 0.5, 70)}, {"suspend": (m + 0.5, 5 + m % 23)}):
                r = self.hold(S.rehearse({**slow, **fault}), (m, fault))
                w = r["world"]
                if "workstation_lost" in fault and w.born_at is not None and not r["report"]:
                    self.assertAlmostEqual(w.gone_at / 60, 95.3, delta=0.2)
                if "driver_killed" in fault and w.born_at is not None and not r["report"]:
                    self.assertLessEqual(w.gone_at / 60, 90.2)

    def test_03_any_start_and_any_answer(self):
        """The slowest start that still fits, a denial at any moment, and each write without a clear answer."""
        for create in range(4, 40):
            for denied in (30, 299, 9999):
                self.hold(S.rehearse({"create_min": create, "denied_after_s": denied, "role_s": 180}), (create, denied))
        for op in (*D.SETUP, "create_instance", "revoke_client", "grant_client"):
            for kind in ("lost_request", "lost_answer", "late_effect"):
                r = self.hold(S.rehearse({kind: [op]}), (kind, op))
                self.assertEqual(r["report"]["verdict"], "complete", (kind, op))
            self.hold(S.rehearse({"refuse": op}), ("refuse", op))
            r = self.hold(S.rehearse({"lost_answer": [op], "unreadable": [op]}), ("unreadable", op))
            if op != "revoke_client":              # its effect is not read: the round is given up, and access given back
                self.assertIn("not known", r["report"]["halt"]["reasons"][0])

    def test_04_two_failures_together(self):
        for lost in range(4, 60, 5):
            for fault in ({"job_fails": 1}, {"skew": 60}, {"skew": -60}, {"create_min": 110, "busy_while_creating": True}):
                r = self.hold(S.rehearse({"workstation_lost": lost, **fault}), (lost, fault))
                if fault.get("job_fails") and not r["report"]:
                    self.assertAlmostEqual(r["world"].gone_at / 60, 125.3, delta=0.2)


    def test_05_what_each_failure_leaves(self):
        def run(cls=S.World, **fault):
            with tempfile.TemporaryDirectory() as d:
                w = cls(**fault)
                driver = D.Driver(w, Path(d) / "j")
                return w, driver, self.hold({"world": w, "driver": driver, "report": driver.run()}, fault)["report"]
        w, d, rep = run(wal_silent=33, denied_after_s=9999)            # "no new activity" is enough to cut a round
        self.assertEqual((rep["halt"]["action"], len(d.cases["C12-connector"]["rounds"]), rep["cases"]["C12-connector"]), (L.STOP_NEW, 1, "not_measured"))
        self.assertLess(w.gone_at / 60, 39)
        w, *_ = run(create_min=40)
        self.assertLess(w.gone_at / 60, 30)
        w, d, rep = run(lost_answer=["revoke_client"])                 # the moment of the revocation is not known: that round measures nothing
        self.assertEqual([x["complete"] for x in d.cases["C12-connector"]["rounds"]], [False, True, True])
        w, *_ = run(still_replicates=["existing", "new"])
        self.assertEqual(w.slots, {})
        *_, rep = run(credential_exposed=44, denied_after_s=9999)      # in the third round: two are whole, and the run is still not complete
        self.assertEqual((rep["cases"]["C12-connector"], rep["verdict"]), ("observed", "partial"))
        *_, rep = run(cleanup_answers=[4] * 10)
        self.assertEqual((rep["cleanup"]["confirmed"], rep["cleanup"]["finished_min"] > L.LIMITS["window"], rep["verdict"]), (True, True, "partial"))

        class NoAnswer(S.World):
            def missing_permissions(self):
                return D.UNAVAILABLE, None

        class Unread(S.World):
            def denied(self, v, op):
                return E.TIMEOUT if v in "BC" and op == "create_role" else super().denied(v, op)
        w, _, rep = run(NoAnswer)
        self.assertIsNone(w.born_at)
        *_, rep = run(Unread)                                          # a lost answer is not a denial, and not a failure of the role either
        self.assertEqual((rep["cases"]["C03"], rep["verdict"]), ("not_measured", "partial"))
        keep = L.LIMITS["stopper"]
        try:
            L.LIMITS["stopper"] = (89, 125)
            w = S.World()
            with tempfile.TemporaryDirectory() as t:
                rep = D.Driver(w, Path(t) / "j").run()
        finally:
            L.LIMITS["stopper"] = keep
        self.assertIn("job 1 can start before", rep["halt"]["reasons"][0])
        self.assertEqual(w.log, [])


class Times(unittest.TestCase):
    def test_01_the_jobs_the_watcher_and_the_expiry(self):
        """From the job specifications, at each second of an hour, over midnight and over the end of the year."""
        for base in (dt.datetime(2026, 12, 31, 21, 30, tzinfo=dt.UTC), dt.datetime(2028, 2, 28, 22, 30, tzinfo=dt.UTC)):
            for s in range(0, 3600 * 3, 37):
                bad, t = D.coordination(base + dt.timedelta(seconds=s))
                self.assertEqual(bad, [])
                self.assertTrue(95 <= t["job_1"][0] < 96 and 125 <= t["job_2"][0] < 126, t)
                self.assertEqual(t["expiry"], 150)
                self.assertLess(t["job_1"][1], 125)
                self.assertLess(t["job_2"][1], 149)

    def test_02_what_would_not_fit_is_said(self):
        keep = dict(L.LIMITS), dict(L.RETRIES), D.SKEW_MAX_S
        t0 = dt.datetime(2026, 1, 1, 10, 0, 41, tzinfo=dt.UTC)
        try:
            for change, word in ((lambda: L.LIMITS.update(stopper=(89, 125)), "before the cleanup of the watcher"), (lambda: L.LIMITS.update(stopper=(70, 125)), "while a case"),
                                 (lambda: L.LIMITS.update(stopper=(95, 110)), "still tries"), (lambda: L.LIMITS.update(retries_end=143), "expires before"),
                                 (lambda: L.RETRIES.update(retryCount=7), "expires before"), (lambda: setattr(D, "SKEW_MAX_S", 600), "before the cleanup")):
                change()
                self.assertTrue(any(word in x for x in D.coordination(t0)[0]), word)
                L.LIMITS.update(keep[0]), L.RETRIES.update(keep[1]), setattr(D, "SKEW_MAX_S", keep[2])
        finally:
            L.LIMITS.update(keep[0]), L.RETRIES.update(keep[1]), setattr(D, "SKEW_MAX_S", keep[2])
        self.assertEqual(D.coordination(t0)[0], [])

    def test_03_the_watcher_script_has_the_same_times(self):
        sh = (ROOT / "tools/s02b/deadline.sh").read_text()
        got = {k: int(v) / 60 for k, v in re.findall(r"(\w+)=\$\(\((\d+) / div\)\)", sh)}
        self.assertEqual(got, {"cleanup_start": L.LIMITS["cleanup"], "automatic": L.LIMITS["watcher"], "window": L.LIMITS["window"],
                               "emergency_end": L.LIMITS["retries_end"], "retry": 5})

    def test_04_a_round_of_c12(self):
        self.assertLessEqual(D.c12_worst_s(), L.C12_ROUND * 60)
        self.assertGreater(D.c12_worst_s(R.Params(probe_timeout_s=5)), L.C12_ROUND * 60)
        for cost in (0, 0.3, 0.5, 1, 1.7, 2, 2.9, 3.3, 4):   # each probe takes time: a clean round always counts, and never takes longer than planned
            clock = {"t": 0.0}

            def go(s):
                clock["t"] += s

            def probe(_):
                go(cost)
                return E.OK
            tr = R.run(probe, lambda: go(10) or True, lambda: clock["t"], go, D.C12_PARAMS)
            self.assertEqual(R.evaluate(tr, D.C12_PARAMS)["result"], "not_observed_within_timeout", cost)
            self.assertLessEqual(clock["t"], D.c12_worst_s())
            cut = R.Trace(tr.gate, True, 10, [s for s in tr.samples if s.t < 270])
            self.assertNotEqual(R.evaluate(cut, D.C12_PARAMS)["result"], "not_observed_within_timeout")
            hole = R.Trace(tr.gate, True, 10, [s for s in tr.samples if not 60 < s.t < 160])
            self.assertNotEqual(R.evaluate(hole, D.C12_PARAMS)["result"], "not_observed_within_timeout")

    def test_05_a_third_round_only_with_the_margin(self):
        n = {c: S.rehearse({"create_min": c, "denied_after_s": 9999, "role_s": 180, "back_after_s": 280})["driver"].cases.get("C12-connector", {}).get("rounds", []) for c in range(4, 24)}
        self.assertEqual({len(x) for x in n.values()}, {2, 3})
        for x in n.values():
            if len(x) == 3:
                self.assertLessEqual(x[2]["start_min"], L.LIMITS["cases_end"] - L.C12_ROUND - L.C12_MARGIN)

    def test_06_the_denial_is_between_two_probes(self):
        r = S.rehearse(S.SCENARIOS["network lost in round 1 of C12"][0])
        a, b = r["driver"].cases["C12-connector"]["rounds"][:2]
        self.assertGreater(a["denied_between_s"][1] - a["denied_between_s"][0], 30)   # the network hid the moment, and the record says so
        self.assertLess(b["denied_between_s"][1] - b["denied_between_s"][0], 10)


class Driver(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.d, True)

    def test_01_nothing_live(self):
        class Live(S.World):
            simulated = False
        for port in (Live(), object(), type("X", (), {"simulated": 1})()):
            with self.assertRaises(D.LiveNotAuthorized) as e:
                D.Driver(port, self.d / "j")
        self.assertIn("G-14", str(e.exception))
        for f in ("driver.py", "driver_sim.py"):
            text = (ROOT / "tools/s02b" / f).read_text()
            self.assertNotRegex(text, r"(?m)^\s*(import|from) (subprocess|socket|urllib|http|requests|psycopg|google)|os\.(system|exec|spawn|environ)")

    def test_07_no_step_without_its_worst_case(self):
        w = S.World()
        d = D.Driver(w, self.d / "j")
        d.t0 = w.time()
        w.go(69 * 60)
        d.start("fits", 5)
        with self.assertRaises(D.Halt) as e:
            d.start("does not", 5.5)
        self.assertEqual((e.exception.action, e.exception.reasons), (L.STOP_NEW, ["no time for does not"]))

    def test_02_started_again_does_only_the_cleanup(self):
        for text in ('{"event": "T0"}\n', '{"event": "in', '{"event": "cleanup", "confirmed": true}\n'):
            j = self.d / "j"
            j.write_text(text)
            r = S.rehearse({}, j)
            self.assertEqual(starts(r), [])
            self.assertNotIn("create_project", [x[2] for x in r["world"].log])
            self.assertGreater(r["world"].cleanups, 0)
            self.assertEqual(r["report"]["verdict"], "partial")
        r = S.rehearse({"old_watcher": 30}, self.d / "k")
        self.assertIn("long before", r["report"]["halt"]["reasons"][0])

    def test_03_without_a_journal_it_ends(self):
        r = S.rehearse({}, self.d)                 # a folder cannot be written as a file
        self.assertFalse(r["report"]["journal_written"])
        self.assertIsNone(r["world"].born_at)
        self.assertEqual(len(r["report"]["cleanup"]["answers"]), 3)     # it is not known whether something ran before: cleanup is asked

        w = S.World()
        d = D.Driver(w, self.d / "j")
        real = d.j.write
        d.j.write = lambda **k: real(**k) if w.m() < 20 else (_ for _ in ()).throw(OSError("disk full"))
        rep = d.run()
        self.assertIn("the journal cannot be written", rep["halt"]["reasons"])
        self.assertTrue(rep["cleanup"]["confirmed"])

    def test_04_the_intent_is_on_disk_first(self):
        j, seen = self.d / "j", []

        class W(S.World):
            def call(self, op):
                seen.append(json.loads(j.read_text().splitlines()[-1]))
                return super().call(op)
        with mock.patch.object(D.os, "fsync", wraps=os.fsync) as sync:
            D.Driver(W(), j).run()
        self.assertEqual(sync.call_count, len(j.read_text().splitlines()))
        self.assertTrue(seen and all(e["event"] == "intent" for e in seen))
        self.assertNotRegex(j.read_text(), r"@|password|token|gserviceaccount")

    def test_05_the_document_is_simulated_everywhere(self):
        for name in ("nominal", "network lost in WAL, for good", "slot in use", "clock 2 min away", "every variant has too much", "answer of the revocation lost"):
            r = S.rehearse(S.SCENARIOS[name][0])
            doc = r["driver"].document(r["report"], "0" * 7)
            with self.subTest(name):
                self.assertEqual(contract.validate(doc) if hasattr(contract, "validate") else [], [])
                self.assertEqual(doc["experiment"]["collection_mode"], "simulated")
                text = json.dumps(doc)
                self.assertNotRegex(text, r'"status": "(observed|measured|live)"')
                self.assertIn("simulated: offline rehearsal data", doc["limitations"][0])
        r = S.rehearse({"denied_after_s": 9999, "create_min": 20, "role_s": 180, "credential_exposed": 54})   # one round only: not a result of C12
        self.assertEqual(r["driver"].cases["C12-connector"]["outcome"], "partial")
        doc = r["driver"].document(r["report"], "0" * 7)
        self.assertEqual({t["id"]: t["outcome"] for t in doc["tests"]}["C12-connector"], "not_measured")

    def test_06_the_real_cleanup_script(self):
        """`cleanup.sh` itself, with a stand-in for gcloud: the driver reads its exit codes, and trusts only its mark."""
        def run(**state):
            g, cfg = Path(tempfile.mkdtemp(dir=self.d)), Path(tempfile.mkdtemp(dir=self.d))
            for k, v in {"state": "ACTIVE", "label": "s02b", "parent": "", "instances": "pdr-s02b-pg", **state}.items():
                (g / k).write_text(v)

            class W(S.World):
                def script(self, who):
                    r = subprocess.run(["bash", str(ROOT / "tools/s02b/cleanup.sh"), self.project], capture_output=True, text=True, timeout=30,
                                       env=dict(os.environ, FAKE_GCLOUD_DIR=str(g), PDR_S02B_CONFIG=str(cfg),
                                                PDR_S02B_GCLOUD=str(ROOT / "tests/fixtures/s02b/fake_gcloud_s02b.py")))
                    self.mark = (cfg / f"cleanup-done-{self.project}").exists()
                    if self.mark:
                        self.gone_at = self.t
                    return r.returncode
            w = W(watcher_lost=20)                 # the driver ends its cases at +20 or so, and is alone with the cleanup
            return D.Driver(w, cfg / "j").run()
        ok = run()
        self.assertEqual((ok["cleanup"]["answers"], ok["cleanup"]["confirmed"]), ([0], True))
        for state, answers in (({"fail": "projects delete"}, [4, 4, 4]), ({"instances": "other"}, [3]), ({"label": "x"}, [2])):
            got = run(**state)
            self.assertEqual((got["cleanup"]["answers"], got["cleanup"]["confirmed"], got["owner_must_act"]), (answers, False, True))


if __name__ == "__main__":
    unittest.main()

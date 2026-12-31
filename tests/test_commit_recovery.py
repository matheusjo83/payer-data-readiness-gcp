"""A lost reply to a COMMIT (doc 107): the rules of `commit_recovery` against a real server process, cut connections and killed processes.

Level: local model. SQLite stands in for the catalog and `Lake` for DuckLake; nothing here says how DuckLake, Cloud Storage or Cloud SQL behave.
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in ("", "lifecycle", "runtime"):
    sys.path.insert(0, str(ROOT / p))

from pdr_lifecycle import commit_recovery as R  # noqa: E402
from pdr_step import claim, credentials as C  # noqa: E402
from tools.bench import commit_faults as F  # noqa: E402

NOW = {"pause": lambda n: None}
# A writer that dies with SIGKILL at the point where the engine would delete its files, just before or just after the COMMIT.
KILLED = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tools.bench import commit_faults as F
class Session(F.Session):
    def __call__(self, sql, *args):
        if sql == "COMMIT" and sys.argv[4] == "before":
            raise F.Lost
        got = super().__call__(sql, *args)
        if sql == "COMMIT":
            raise F.Lost
        return got
F.Session = Session
store = F.Store(Path(sys.argv[3]))
store.delete = lambda path: os.kill(os.getpid(), 9)
F.Lake(int(sys.argv[2]), store).write("w", ["w"])
"""


class Case(unittest.TestCase):
    def bench(self, rule="delete") -> F.Bench:
        b = F.Bench(rule)
        self.addCleanup(b.close)
        return b


class LostReply(Case):
    def test_01_the_writer_cannot_tell_the_two_cases_apart(self):
        b = self.bench()
        seen = []
        for how in ("before", "after"):
            b.cut.plan[:] = [how]
            with self.assertRaises(F.Lost) as e:
                b.lake.write(how, [how])
            seen.append((type(e.exception), str(e.exception)))
        self.assertEqual(seen[0], seen[1])
        self.assertEqual([k for _, k in b.read("snapshots")], [None, "seed", "after"])
        self.assertEqual(b.table(), "unreadable")

    def test_02_lost_before(self):
        b = self.bench()
        out = b.settle("w", ["before"])
        self.assertEqual((out.status, out.writes, out.errors, b.exact()), (R.COMMITTED, 2, ["Lost"], True))

    def test_03_lost_after_is_seen_and_nothing_is_written_on_top(self):
        b = self.bench()
        since = b.since()
        out = b.settle("w", ["after"])
        self.assertEqual((out.status, out.damaged, out.writes), (R.NEEDS_RECONCILIATION, True, 1))
        self.assertEqual(b.settle("w", since=since).writes, 0)     # asked again: still no write
        other = b.settle("another", looks=1)                                  # another write does not hide it either
        self.assertEqual((other.status, other.writes), (R.NEEDS_RECONCILIATION, 0))
        self.assertIn("another write", other.reason)
        self.assertEqual(b.recover("w", since).status, R.COMMITTED)
        self.assertTrue(b.exact())
        self.assertEqual(b.settle("w", since=since).writes, 0)     # after the recovery, the same intent is done
        self.assertTrue(b.exact())

    def test_04_attempts_are_bounded(self):
        b = self.bench()
        out = b.settle("w", ["before"] * 9, writes=2)
        self.assertEqual((out.status, out.writes, len(b.cut.done)), (R.NOT_COMMITTED, 2, 2))
        self.assertTrue(b.exact())

    def test_05_a_commit_still_under_way_is_not_an_absence(self):
        b = self.bench()
        since = b.since()
        out = b.settle("w", ["held"], looks=2)
        self.assertEqual((out.status, out.damaged, out.writes), (R.NEEDS_RECONCILIATION, False, 1))
        self.assertIn("still commit", out.reason)
        b.cut.released.set()
        for _ in range(100):
            if len(b.read("snapshots")) == 3:
                break
            time.sleep(0.02)
        self.assertEqual([k for _, k in b.read("snapshots")], [None, "seed", "w"])  # it was committed later: a retry would have doubled it
        self.assertTrue(b.settle("w", since=since).damaged)

    def test_06_the_catalog_dies_after_the_commit(self):
        b = self.bench()
        since = b.since()
        out = b.settle("w", ["kill"], looks=2)
        self.assertEqual((out.status, out.damaged, out.writes), (R.NEEDS_RECONCILIATION, False, 1))
        self.assertIn("did not answer", out.reason)
        b.start()
        b.lake.port = b.port
        self.assertTrue(b.settle("w", since=since).damaged)        # SQLite had kept it
        self.assertEqual(b.recover("w", since).status, R.COMMITTED)
        self.assertTrue(b.exact())

    def test_07_a_writer_killed_before_or_after(self):
        for how, writes in (("before", 1), ("after", 0)):
            with self.subTest(how):
                b = self.bench()
                since, held = b.since(), len(b.files())
                child = subprocess.run([sys.executable, "-B", "-c", KILLED, str(ROOT), str(b.port), str(b.store.root), how], timeout=30)
                self.assertEqual(child.returncode, -signal.SIGKILL)
                out = b.settle("w", since=since)                     # a new process, the same intent
                self.assertEqual((out.status, out.writes, b.exact()), (R.COMMITTED, writes, True))
                self.assertEqual(len(b.files()) - held, 1 + writes)    # killed before: its file is an orphan
                R.clean(b.view, b.files(), b.store.delete, unsettled=[], min_age_s=1)
                self.assertEqual((len(b.files()) - held, b.exact()), (1, True))


class Recovery(Case):
    def damaged(self):
        b = self.bench()
        since = b.since()
        self.assertTrue(b.settle("w", ["after"]).damaged)
        return b, since

    def test_01_cut_at_every_step_of_the_recovery(self):
        for plan in (["before"], ["after"], ["", "before"], ["", "after"], ["after", "after"], ["after", "", "after"], ["before", "after", "", "before"]):
            with self.subTest(plan):
                b, since = self.damaged()
                self.assertEqual(b.recover("w", since, plan).status, R.COMMITTED)
                self.assertTrue(b.exact())

    def test_02_restores_are_bounded(self):
        b, since = self.damaged()
        out = b.recover("w", since, ["after"] * 9, rounds=2)
        self.assertEqual((out.status, out.damaged), (R.NEEDS_RECONCILIATION, True))
        self.assertIn("after 2 restores", out.reason)
        self.assertEqual(b.recover("w", since).status, R.COMMITTED)  # and it can go on later
        self.assertTrue(b.exact())

    def test_03_never_over_the_work_of_somebody_else(self):
        b, since = self.damaged()
        b.lake.write("other", ["other"])                             # somebody who did not look
        out = b.recover("w", since)
        self.assertEqual((out.status, out.damaged), (R.NEEDS_RECONCILIATION, True))
        self.assertIn("somebody else", out.reason)
        self.assertEqual([k for _, k in b.read("snapshots")], [None, "seed", "w", "other"])

    def test_04_the_state_before_must_be_whole(self):
        b, since = self.damaged()
        for name, _ in b.files():
            b.store.delete(name)
        out = b.recover("w", since)
        self.assertEqual(out.status, R.NEEDS_RECONCILIATION)
        self.assertIn("not whole", out.reason)

    def test_05_needs_a_name_and_a_damage(self):
        b, since = self.damaged()
        with self.assertRaises(ValueError):
            R.recover(b.view, "w", b.lake.restore, print, since=since, approved_by=" ")
        self.assertEqual(b.recover("w", since).status, R.COMMITTED)
        snaps = b.read("snapshots")
        self.assertEqual(b.recover("w", since).status, R.COMMITTED)
        self.assertEqual(b.read("snapshots"), snaps)

    def test_06_interrupted_after_the_restore(self):
        b, since = self.damaged()
        b.lake.restore("w#restore-1", since)
        self.assertEqual(b.settle("w", since=since).writes, 1)
        self.assertTrue(b.exact())

    def test_07_a_store_that_does_not_lose_the_file(self):
        b = self.bench("refuse")
        self.assertEqual(b.settle("w", ["after"]).status, R.COMMITTED)
        self.assertTrue(b.exact())
        b = self.bench("keep")
        since = b.since()
        self.assertTrue(b.settle("w", ["after"]).damaged)
        self.assertEqual(b.store.bring_back(), 1)
        self.assertEqual((b.settle("w", since=since).status, b.exact()), (R.COMMITTED, True))


class Idempotence(Case):
    def test_01_the_same_intent_again(self):
        b = self.bench()
        since = b.since()
        self.assertEqual([b.settle("w", since=since).writes for _ in range(3)], [1, 0, 0])
        self.assertTrue(b.exact())

    def test_02_a_key_does_not_match_another(self):
        b = self.bench()
        since = b.since()
        for k in ("w1", "w", "w10", "a.b", "axb"):
            self.assertEqual(b.settle(k, since=since).writes, 1)
        self.assertTrue(b.exact())
        self.assertEqual(R.look(Fake([(5, None), (6, "axb#restore-1"), (7, "axb#again-1")]), "a.b", 5).state, R.ABSENT)
        for bad in ("", "a#restore-1", "a b", "#", "a\n"):
            with self.assertRaises(ValueError):
                b.settle(bad)

    def test_03_two_executions_need_the_claim(self):
        """The key alone does not stop two executions that start together: it shows the double. The claim lets one in."""
        b = self.bench()
        since = b.since()
        both, outs = threading.Barrier(2), []

        def race(allowed):
            def write(k):
                both.wait(5)
                b.lake.write(k, [k])
            if allowed():
                outs.append(R.settle(b.view, "w", write, since=since, **NOW))

        ts = [threading.Thread(target=race, args=(lambda: True,)) for _ in range(2)]
        [t.start() for t in ts], [t.join() for t in ts]
        self.assertEqual(b.table().count("w"), 2)
        end = b.settle("w", since=since, looks=1)
        self.assertEqual((end.status, end.writes), (R.NEEDS_RECONCILIATION, 0))
        self.assertIn("more than once", end.reason)

        b = self.bench()
        with tempfile.TemporaryDirectory() as d:
            claims, got = claim.FileClaims(Path(d)), []

            def one():
                if claims.claim("w", {})[0] == claim.CLAIMED:
                    got.append(b.settle("w"))
            ts = [threading.Thread(target=one) for _ in range(6)]
            [t.start() for t in ts], [t.join() for t in ts]
        self.assertEqual(([o.status for o in got], b.exact()), ([R.COMMITTED], True))


class Fake:
    """A view with fixed answers."""

    def __init__(self, snaps, missing=(), quiet=True, referenced=()):
        self.snaps, self.gone, self.q, self.ref, self.open = snaps, list(missing), quiet, set(referenced), 0

    def __enter__(self):
        self.open += 1
        return self

    def __exit__(self, *_):
        self.open -= 1

    def snapshots(self):
        return self.snaps

    def missing(self, _):
        return self.gone

    def quiet(self):
        return self.q

    def referenced(self):
        return self.ref


class Unknown(unittest.TestCase):
    def never_writes(self, view, **kw):
        def connect():
            if isinstance(view, Exception):
                raise view
            return view
        out = R.settle(connect, "w", lambda k: self.fail("it wrote"), **{"since": 5, **NOW, **kw})
        self.assertEqual((out.status, out.writes), (R.NEEDS_RECONCILIATION, 0))
        return out

    def test_01_no_answer_or_no_certainty(self):
        self.never_writes(OSError("token=abc"))
        self.never_writes(Fake([(5, None)], quiet=False))
        self.never_writes(Fake([]))
        self.assertNotIn("abc", self.never_writes(OSError("token=abc")).reason)

    def test_02_history_that_was_trimmed(self):
        self.assertIn("history", self.never_writes(Fake([(6, None), (7, None)])).reason)
        self.assertEqual(R.look(Fake([(5, None)]), "w", 5).state, R.ABSENT)

    def test_03_committed_between_the_two_readings(self):
        class Late(Fake):
            def quiet(self):
                self.snaps = [*self.snaps, (6, "w")]
                return True
        self.assertEqual(R.look(Late([(5, None)]), "w", 5).state, R.WHOLE)

    def test_04_reported_as_done_and_absent(self):
        wrote = []
        out = R.settle(lambda: Fake([(5, None)]), "w", wrote.append, since=5, **NOW)
        self.assertEqual((out.status, wrote), (R.NEEDS_RECONCILIATION, ["w"]))

    def test_05_a_restore_still_under_way(self):
        self.assertEqual(R.look(Fake([(5, None), (6, "w")], [("f", 6)], quiet=False), "w", 5).state, R.UNKNOWN)
        self.assertEqual(R.look(Fake([(5, None), (6, "w")], [("f", 6)]), "w", 5).state, R.DAMAGED)

    def test_06_looks_are_bounded_and_errors_carry_no_message(self):
        n = []
        self.never_writes(Fake([(5, None)], quiet=False), looks=4, pause=n.append)
        self.assertEqual(n, [1, 2, 3])
        view = Fake([(5, None)])
        R.settle(lambda: view, "w", [].append, since=5, **NOW)
        R.clean(lambda: view, [("f", 9)], [].append, unsettled=[], min_age_s=1)
        self.assertEqual(view.open, 0)  # every look closed its connection
        out = R.settle(lambda: Fake([(5, None)]), "w", lambda k: (_ for _ in ()).throw(OSError("token=abc")), since=5, **NOW)
        self.assertEqual((out.status, out.errors), (R.NOT_COMMITTED, ["OSError"] * 3))


class Files(Case):
    def test_01_only_what_no_snapshot_names(self):
        b = self.bench()
        b.settle("w")
        (b.store.root / "orphan.json").write_text("[]")
        done = R.clean(b.view, b.files(), b.store.delete, unsettled=[], min_age_s=60)
        self.assertEqual((done["deleted"], set(done["kept"].values()), b.exact()), (["orphan.json"], {"a snapshot names it"}, True))

    def test_01b_a_lock_of_a_moment_is_not_an_open_session(self):
        """Seen in the CI of 2026-12-30: SQLite locks the file while it closes a finished connection."""
        b = self.bench()
        other = F.Session(b.port)
        with b.view() as view:
            other("BEGIN IMMEDIATE")
            self.assertFalse(view.quiet())
            end = threading.Timer(0.2, other, ["ROLLBACK"])
            end.start()
            self.assertTrue(view.quiet())
            end.join()
        other.close()

    def test_02_what_keeps_an_orphan(self):
        deleted = []
        free = Fake([(1, None)])
        for why, view, unsettled, age in (("not settled", free, ["w"], 99), ("too recent", free, [], 59), ("still commit", Fake([], quiet=False), [], 99), ("did not answer", None, [], 99)):
            def connect(view=view):
                if view is None:
                    raise OSError
                return view
            done = R.clean(connect, [("f", age)], deleted.append, unsettled=unsettled, min_age_s=60)
            self.assertIn(why, done["kept"]["f"])
        self.assertEqual(deleted, [])

    def test_03_asked_again_before_each_file(self):
        """A file that a snapshot names only after the first deletion is kept."""
        view = Fake([(1, None)])

        def delete(path):
            view.ref.add("b")
        self.assertEqual(R.clean(lambda: view, [("a", 99), ("b", 99)], delete, unsettled=[], min_age_s=1)["deleted"], ["a"])

    def test_04_a_file_of_an_older_snapshot_is_kept(self):
        b = self.bench()
        since = b.since()
        b.settle("w", ["after"])
        b.recover("w", since)
        old = b.read("referenced") & {n for n, _ in b.files()}
        R.clean(b.view, b.files(), b.store.delete, unsettled=[], min_age_s=1)
        self.assertEqual({n for n, _ in b.files()}, old)
        self.assertEqual(b.read("rows", since), ["seed"])


class WithRunStatement(Case):
    """`run_statement` (doc 31) and this module together. `run_statement` is part of the pipeline image and does not change here."""

    def manager(self):
        return C.TokenManager(lambda: C.Token("t", time.time() + 3600), lambda c, t: None)

    def test_01_known_defect_a_second_lost_reply_is_called_a_failure(self):
        """GATE for the image work: when it is corrected, this test must be turned round (doc 107 §4)."""
        told = []

        def lost(_):
            raise C.Ambiguous
        out, why = C.run_statement(self.manager(), None, lost, estimate_s=1, idempotent=True, reconcile=lambda c: False, on_failure=told.append)
        self.assertEqual((out, why), (C.FAILED, "retry after reconciliation failed: Ambiguous"))  # it may have committed
        self.assertEqual(len(told), 2)

    def test_02_settle_around_it_is_right(self):
        """One statement, no retry of its own, no reconciliation of its own: `settle` decides."""
        for plan, status, damaged in ((["before"], R.COMMITTED, False), (["after"], R.NEEDS_RECONCILIATION, True), (["before", "after"], R.NEEDS_RECONCILIATION, True)):
            with self.subTest(plan):
                b = self.bench()
                b.cut.plan[:] = plan

                def write(key):
                    def statement(_):
                        try:
                            b.lake.write(key, [key])
                        except F.Lost:
                            raise C.Ambiguous from None
                    out, why = C.run_statement(self.manager(), None, statement, estimate_s=1, idempotent=False)
                    if out != C.OK:
                        raise RuntimeError(why)
                got = R.settle(b.view, "w", write, since=b.since(), **F.PATIENT)
                self.assertEqual((got.status, got.damaged), (status, damaged))


class Evidence(unittest.TestCase):
    def test_01_reproduced_and_the_control_shows_the_problem(self):
        got = F.results()
        self.assertEqual(json.loads(json.dumps(got)), json.loads(F.EVIDENCE.read_text()))
        self.assertEqual([c["table"] for c in got["control_blind_retry"]], ["1 time(s)", "unreadable", "2 time(s)"])
        for run in got["random"].values():
            self.assertEqual((run["not_exact"], run["confirmed_files_deleted_by_clean"]), (0, 0))
            self.assertGreater(min(run["cuts"], run["recoveries"]), 0)


if __name__ == "__main__":
    unittest.main()

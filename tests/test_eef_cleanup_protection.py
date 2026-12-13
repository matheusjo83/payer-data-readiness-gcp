"""A-15 §5: the checkpoint runner never lets evidence collection delay or block cleanup.
Offline, real wall-clock with short limits; hung collectors are released at the end."""

from __future__ import annotations

import multiprocessing
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core.checkpoints import Collector, Runner  # noqa: E402


class CleanupProtection(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.calls: list[str] = []

    def tearDown(self):
        self.release.set()

    def hung(self, ctx):
        self.calls.append("hung")
        self.release.wait(30)
        ctx["mutated_late"] = True
        return {"late": "result"}

    def cleanup(self):
        self.calls.append("cleanup")
        return {"verified": True}

    def test_hung_collector_does_not_block_cleanup_and_attempts_are_limited(self):
        r = Runner(deadline_s=3.0, cleanup_reserve_s=1.0)
        ctx = {"k": 1}
        t0 = time.monotonic()
        rec = r.run_cleanup(self.cleanup, [Collector("inventory", self.hung, timeout_s=0.4, max_attempts=3, backoff_s=0.05)], ctx)
        elapsed = time.monotonic() - t0
        self.assertEqual(rec["status"], "observed")
        self.assertEqual(self.calls.count("hung"), 3)                      # bounded by max_attempts
        self.assertLess(elapsed, 2.5)                                       # cleanup started inside deadline - reserve + slack
        self.assertEqual(self.calls[-1], "cleanup")
        export = r.records[0]
        self.assertEqual(export["name"], "evidence_export_before_cleanup")
        self.assertEqual(export["status"], "failed")
        self.assertEqual(export["attempts"], 3)
        self.assertTrue(all("timeout" in e for e in export["errors"]))
        self.assertTrue(any("abandoned" in lim for lim in export["limitations"]))
        self.assertNotIn("evidence_export_before_cleanup/inventory", r.collected)   # nothing fabricated
        self.release.set()
        time.sleep(0.1)
        self.assertNotIn("mutated_late", ctx)                               # late work isolated from the caller's context
        self.assertNotIn("evidence_export_before_cleanup/inventory", r.collected)   # late result never recorded

    def test_reserve_is_respected_when_timeout_is_longer_than_the_time_left(self):
        r = Runner(deadline_s=1.6, cleanup_reserve_s=1.0)
        t0 = time.monotonic()
        rec = r.run_cleanup(self.cleanup, [Collector("inventory", self.hung, timeout_s=60, max_attempts=5)])
        self.assertLess(time.monotonic() - t0, 1.2)        # waited at most ~0.6 s, not 60 s
        self.assertEqual(rec["status"], "observed")
        self.assertEqual(self.calls.count("hung"), 1)      # no new attempt after the limit

    def test_no_collection_starts_after_the_limit(self):
        r = Runner(deadline_s=1.0, cleanup_reserve_s=1.0)   # no time for evidence at all
        rec = r.run_cleanup(self.cleanup, [Collector("inventory", self.hung), Collector("billing", self.hung)])
        self.assertNotIn("hung", self.calls)
        self.assertEqual(r.records[0]["status"], "not_collected")
        self.assertEqual(r.records[0]["attempts"], 0)
        self.assertEqual(rec["status"], "observed")

    def test_partial_collection_is_never_complete(self):
        r = Runner(deadline_s=5.0, cleanup_reserve_s=1.0)
        ok = Collector("inventory", lambda ctx: {"n": 3}, timeout_s=1)
        bad = Collector("billing", lambda ctx: (_ for _ in ()).throw(RuntimeError("synthetic")), timeout_s=1, max_attempts=2, backoff_s=0)
        rec = r.run("post_provision_inventory", [ok, bad])
        self.assertEqual(rec["status"], "partial")
        self.assertIn("post_provision_inventory/inventory", r.collected)
        self.assertNotIn("post_provision_inventory/billing", r.collected)
        self.assertEqual(len(rec["errors"]), 2)
        self.assertTrue(any("incomplete" in lim for lim in rec["limitations"]))

    def test_cleanup_failure_is_recorded_not_hidden(self):
        r = Runner(deadline_s=5.0, cleanup_reserve_s=1.0)
        def boom():
            raise RuntimeError("synthetic cleanup failure")
        rec = r.run_cleanup(boom)
        self.assertEqual(rec["status"], "failed")
        self.assertIn("synthetic cleanup failure", rec["errors"][0])

    def test_collector_cannot_mutate_the_shared_context(self):
        r = Runner(deadline_s=5.0, cleanup_reserve_s=1.0)
        ctx = {"resources": ["a"]}
        def greedy(c):
            c["resources"].append("injected")
            return {"seen": list(c["resources"])}
        r.run("post_provision_inventory", [Collector("x", greedy), Collector("y", lambda c: {"seen": list(c["resources"])})], ctx)
        self.assertEqual(ctx, {"resources": ["a"]})
        self.assertEqual(r.collected["post_provision_inventory/y"], {"seen": ["a"]})

    @unittest.skipUnless("fork" in multiprocessing.get_all_start_methods(), "fork start method not available")
    def test_process_isolation_terminates_hung_work(self):
        r = Runner(deadline_s=5.0, cleanup_reserve_s=1.0)
        def stuck(ctx):
            time.sleep(30)
            return {"never": True}
        t0 = time.monotonic()
        rec = r.run("post_provision_inventory", [Collector("stuck", stuck, timeout_s=0.5, max_attempts=1, isolation="process"),
                                        Collector("fine", lambda c: {"n": 1}, timeout_s=2, isolation="process")])
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(rec["status"], "partial")
        self.assertIn("process terminated", rec["errors"][0])
        self.assertEqual(r.collected["post_provision_inventory/fine"], {"n": 1})
        self.assertNotIn("post_provision_inventory/stuck", r.collected)
        live = [p for p in multiprocessing.active_children() if p.name.startswith("eef-collector-")]
        self.assertEqual(live, [])

    def test_lifecycle_cleanup_mechanisms_are_not_imported_or_changed(self):
        src = (ROOT / "eef" / "core" / "checkpoints.py").read_text()
        self.assertNotIn("lifecycle", src.split('"""', 2)[2])


if __name__ == "__main__":
    unittest.main()

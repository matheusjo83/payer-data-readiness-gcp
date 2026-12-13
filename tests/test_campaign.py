"""Campaign controller (0.4-01): every failure row of doc 10 §2 simulated offline."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_lease import Clock, MemoryStore, make  # noqa: E402

from pdr_lifecycle import campaign as K  # noqa: E402
from pdr_lifecycle import lease as L  # noqa: E402

C1 = K.Budget(rate_usd_h=1.0, target_usd=3.0, emergency_usd=2.0)


class FakePorts:
    def __init__(self, clock, preflight=(), deploy="complete", items=("pipeline", "smoke", "bench"),
                 item_results=None, item_hours=0.5, export=True, destroy_complete=True, audit="audited-clean",
                 stop_at=None):
        self.clock, self.pre, self.dep, self.items = clock, list(preflight), deploy, list(items)
        self.item_results, self.item_hours = dict(item_results or {}), item_hours
        self.exp, self.destroy_complete, self.aud, self.stop_at = export, destroy_complete, audit, stop_at
        self.calls, self.statuses, self.entry = [], [], None

    def preflight(self):
        self.calls.append("preflight")
        return self.pre

    def register(self, entry):
        self.calls.append("register")
        self.entry = entry

    def set_status(self, s):
        self.statuses.append(s)

    def deploy(self):
        self.calls.append("deploy")
        if self.dep == "stop":
            raise K.Stop("runner lost")
        return self.dep

    def work_items(self):
        return self.items

    def run_item(self, item):
        self.calls.append(item)
        if item == self.stop_at:
            raise K.Stop("cancelled")
        self.clock.advance(self.item_hours * 3600)
        return self.item_results.get(item, "ok")

    def export(self):
        self.calls.append("export")
        if self.exp == "raise":
            raise OSError("bucket unreachable")
        return self.exp

    def destroy(self, evidence_verified):
        self.calls.append(f"destroy(evidence={evidence_verified})")
        return {"complete": self.destroy_complete}

    def audit(self):
        self.calls.append("audit")
        return self.aud


class CampaignTest(unittest.TestCase):
    def setUp(self):
        self.store, self.clock = MemoryStore(), Clock()
        self.lock = make(self.store, self.clock, kind="campaign", runtime=7200)

    def go(self, ports, ttl_s=4 * 3600, budget=C1, measured=lambda: None):
        return K.run("c1-smoke-20261211", ports, self.lock, budget, ttl_s=ttl_s,
                     clock=lambda: self.clock().timestamp(), measured_usd=measured)

    def test_happy_path_ends_audited_clean_and_releases(self):
        p = FakePorts(self.clock)
        r = self.go(p)
        self.assertEqual(r.status, "audited-clean")
        self.assertEqual(p.calls[-3:], ["export", "destroy(evidence=True)", "audit"])
        self.assertFalse(self.lock.held)
        self.assertEqual(p.statuses, ["destroying", "audited-clean"])

    def test_row_preflight_fails_stops_before_the_lease(self):
        p = FakePorts(self.clock, preflight=["authorization A-xx missing"])
        r = self.go(p)
        self.assertEqual((r.status, p.calls), ("refused", ["preflight"]))
        self.assertFalse(self.lock.held)

    def test_row_partial_deploy_goes_to_destroy(self):
        p = FakePorts(self.clock, deploy="partial")
        r = self.go(p)
        self.assertNotIn("pipeline", p.calls)
        self.assertIn("destroy(evidence=True)", p.calls)
        self.assertEqual(r.status, "audited-clean")

    def test_row_failed_item_is_recorded_and_work_continues(self):
        p = FakePorts(self.clock, item_results={"smoke": "failed"})
        r = self.go(p)
        self.assertIn("bench", p.calls)
        self.assertIn({"phase": "work", "item": "smoke", "result": "failed"}, r.events)
        self.assertEqual(r.status, "audited-clean")

    def test_row_cancel_runner_loss_timeout_auth_loss(self):
        for kw in ({"stop_at": "smoke"}, {"deploy": "stop"}):
            with self.subTest(**kw):
                self.setUp()
                p = FakePorts(self.clock, **kw)
                r = self.go(p)
                self.assertIn("export", p.calls)
                self.assertTrue(any(e.get("phase") == "stop" for e in r.events))
                self.assertEqual(r.status, "audited-clean")
        self.setUp()
        p = FakePorts(self.clock, item_hours=1.5)
        r = self.go(p, ttl_s=2 * 3600, budget=K.Budget(0.1, 3.0, 2.0))  # TTL reached
        self.assertIn({"phase": "stop", "reason": "ttl reached"}, r.events)

    def test_row_operational_target_stops_new_work_cleanup_continues(self):
        p = FakePorts(self.clock, items=[f"bench-{i}" for i in range(10)], item_hours=1.0)
        r = self.go(p, ttl_s=24 * 3600)
        self.assertEqual([c for c in p.calls if c.startswith("bench")], ["bench-0", "bench-1", "bench-2"])
        self.assertIn({"phase": "stop", "reason": "operational target reached"}, r.events)
        self.assertEqual(r.status, "audited-clean")
        self.assertEqual(r.incidents, [])

    def test_measured_spend_above_the_estimate_wins(self):
        p = FakePorts(self.clock)
        r = self.go(p, measured=lambda: 3.5)
        self.assertNotIn("pipeline", p.calls)
        self.assertEqual(r.status, "audited-clean")

    def test_row_emergency_margin_exhausted_cleanup_still_runs_incident(self):
        p = FakePorts(self.clock, item_hours=0.1)
        r = self.go(p, measured=lambda: 0.0 if "export" not in p.calls else 6.0)
        self.assertIn("audit", p.calls)
        self.assertEqual(r.incidents[0]["kind"], "emergency-margin-exceeded")

    def test_row_export_fails_evidence_holders_kept(self):
        for exp in (False, "raise"):
            with self.subTest(export=exp):
                self.setUp()
                p = FakePorts(self.clock, export=exp)
                self.go(p)
                self.assertIn("destroy(evidence=False)", p.calls)

    def test_row_partial_destroy_stays_destroying_and_keeps_the_lease_for_recovery(self):
        p = FakePorts(self.clock, destroy_complete=False)
        r = self.go(p)
        self.assertEqual(r.status, "destroying")
        self.assertNotIn("audit", p.calls)
        self.assertEqual(p.statuses, ["destroying"])

    def test_row_audit_fails_is_audit_incomplete(self):
        p = FakePorts(self.clock, audit="audit-incomplete")
        self.assertEqual(self.go(p).status, "audit-incomplete")

    def test_busy_lease_starts_nothing(self):
        other = make(self.store, self.clock, kind="cleanup", run="999")
        other.acquire()
        p = FakePorts(self.clock)
        r = self.go(p)
        self.assertEqual((r.status, p.calls), ("busy", ["preflight"]))

    def test_registry_entry_carries_the_ttl(self):
        p = FakePorts(self.clock)
        self.go(p, ttl_s=3600)
        self.assertEqual(p.entry["expires_at"] - int(T0_ts(self.clock)), 3600)


def T0_ts(clock):
    import test_lease
    return test_lease.T0.timestamp()


if __name__ == "__main__":
    unittest.main()

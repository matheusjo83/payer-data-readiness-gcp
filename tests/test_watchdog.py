"""Watchdog decision logic, dry-run (backlog 0.2-10, doc 11 §2): rule 1 (registry), rule 2 (hard age
cap), false positives, forged registries and labels, the lease, activity and the act gate.
Level: simulation (no GCP call; the actor is never reached without gate G-11)."""

from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_lease import DEP, T0, Clock, MemoryStore, make  # noqa: E402

from pdr_lifecycle import lease as L  # noqa: E402
from pdr_lifecycle import watchdog as W  # noqa: E402
from pdr_lifecycle.inventory import campaign_labels, res  # noqa: E402

CONTROL, CAMPAIGN = "pdr-control-test", "pdr-campaign-test"
NOW = T0 + dt.timedelta(hours=6)
T = NOW.timestamp()
EXP = int((T0 + dt.timedelta(hours=2)).timestamp())  # expired 4 h ago (> 2 h grace)
CFG = W.Config(CONTROL, CAMPAIGN)
P = f"pdr-{DEP}"


def reg(**kw):
    return {DEP: {"deployment_id": DEP, "campaign_project": CAMPAIGN, "region": "us-central1",
                  "status": "active", "expires_at": EXP, **kw}}


def sql(age_h=5.0, labels=None, project=CAMPAIGN, **kw):
    return res("sql-instance", f"{P}-legacy", project, labels=campaign_labels(DEP, EXP) if labels is None else labels,
               created_at=T - age_h * 3600, **kw)


def wd_lock(store=None, clock=None, execution="exec-1"):
    """The watchdog's own lease: runtime bound = the job timeout (600 s)."""
    return L.Lease(store or MemoryStore(), "pdr-watchdog", L.Holder("watchdog", execution, 600), 600, 120,
                   clock or Clock(), (clock or Clock()).monotonic)


def quiet(_r):
    return None


def decide(resources, registry=None, leases=None, activity=quiet, cfg=CFG, holder_inactive=lambda r: None):
    return W.decide(resources, reg() if registry is None else registry, leases or {}, activity, cfg, NOW,
                    holder_inactive)


class RuleOneTest(unittest.TestCase):
    def test_expired_labelled_quiet_resource_is_selected(self):
        rep = decide([sql()])
        self.assertEqual(rep.selected(), [sql().key])
        self.assertEqual(rep.decisions[0].rule, "registry")
        self.assertEqual(rep.mode, "dry-run")

    def test_each_condition_is_required(self):
        cases = {
            "not expired": (reg(expires_at=int(T) + 3600), sql(labels=campaign_labels(DEP, int(T) + 3600))),
            "inside the grace": (reg(expires_at=int(T) - 3600), sql(labels=campaign_labels(DEP, int(T) - 3600))),
            "registry not active": (reg(status="destroying"), sql()),
            "registry project differs": (reg(campaign_project="elsewhere"), sql()),
            "label expiry differs": (reg(), sql(labels=campaign_labels(DEP, EXP + 1))),
            "no registry entry": ({}, sql()),
            "no labels": (reg(), sql(labels={})),
            "expires_at forged as text": (reg(expires_at=str(EXP)), sql()),
        }
        for why, (registry, r) in cases.items():
            with self.subTest(why=why):
                self.assertEqual(decide([r], registry).selected(), [])

    def test_recent_activity_delays(self):
        rep = decide([sql()], activity=lambda r: T - 600)
        self.assertEqual((rep.selected(), rep.decisions[0].action), ([], "delay"))

    def test_held_lease_delays_and_released_lease_allows(self):
        store, clock = MemoryStore(), Clock(NOW)
        lease = make(store, clock, kind="cleanup")
        lease.acquire()
        rep = decide([sql()], leases={DEP: L.read(store, DEP)})
        self.assertEqual(rep.decisions[0].reason, "lease held")
        lease.release("done")
        self.assertEqual(decide([sql()], leases={DEP: L.read(store, DEP)}).selected(), [sql().key])

    def test_a_deleted_lease_is_not_a_free_lease(self):
        store, clock = MemoryStore(), Clock(NOW)
        make(store, clock, kind="cleanup").acquire()
        store.delete(L.key_for(DEP))
        self.assertIsNone(L.read(store, DEP))
        rec = L.effective_record(store, DEP)
        self.assertEqual(decide([sql()], leases={DEP: rec}).decisions[0].reason, "lease held")
        store.history_fails = True
        with self.assertRaises(L.LeaseMissing):
            L.effective_record(store, DEP)

    def test_expired_lease_needs_an_inactive_holder(self):
        store, clock = MemoryStore(), Clock(NOW - dt.timedelta(minutes=30))
        make(store, clock, kind="campaign", runtime=21600).acquire()  # ttl 600 s, runtime 6 h
        rec = L.read(store, DEP)
        self.assertEqual(decide([sql()], leases={DEP: rec}).decisions[0].reason, "lease unknown")
        self.assertEqual(decide([sql()], leases={DEP: rec}, holder_inactive=lambda r: True).selected(), [sql().key])


class RuleTwoTest(unittest.TestCase):
    def test_age_cap_selects_whatever_labels_and_registry_say(self):
        forged = {
            "registry pushed far ahead": (reg(expires_at=int(T) + 10**8), sql(age_h=9, labels=campaign_labels(DEP, int(T) + 10**8))),
            "labels removed": (reg(), sql(age_h=9, labels={})),
            "labels of another deployment": (reg(), sql(age_h=9, labels=campaign_labels("other-dep", EXP))),
            "registry deleted": ({}, sql(age_h=9)),
            "registry says destroyed": (reg(status="destroyed"), sql(age_h=9)),
        }
        for why, (registry, r) in forged.items():
            with self.subTest(why=why):
                rep = decide([r], registry)
                self.assertEqual(rep.selected(), [r.key])
                self.assertEqual(rep.decisions[0].rule, "age-cap")

    def test_age_cap_respects_a_live_cleanup_lease_but_ignores_activity(self):
        store, clock = MemoryStore(), Clock(NOW)
        make(store, clock, kind="cleanup").acquire()
        rep = decide([sql(age_h=6.5)], leases={DEP: L.read(store, DEP)})
        self.assertEqual(rep.decisions[0].action, "delay")  # a cleanup within cap + LEASE_DEFERRAL_H
        rep = decide([sql(age_h=9)], activity=lambda r: T - 60)
        self.assertEqual(rep.selected(), [sql(age_h=9).key])

    def test_unknown_or_future_creation_time_is_reported_not_acted_on(self):
        for created in (None, T + 3600):
            r = res("compute-instance", f"{P}-vm", CAMPAIGN, labels={}, created_at=created)
            rep = decide([r], {})
            self.assertEqual(rep.selected(), [])
            self.assertTrue(rep.warnings)

    def test_cap_is_configurable_within_bounds(self):
        self.assertEqual(decide([sql(age_h=5, labels={})], {}, cfg=W.Config(CONTROL, CAMPAIGN, hard_max_age_h=4)).selected(),
                         [sql(age_h=5, labels={}).key])
        for bad in (0, 25):
            with self.assertRaises(ValueError):
                W.Config(CONTROL, CAMPAIGN, hard_max_age_h=bad)


    def test_c1_cap_fails_toward_the_shorter_cap(self):
        """A-06: C1 ≤ 5 h while 6 h stays the global default. Forged or missing campaign labels
        never earn the longer cap."""
        cfg = W.Config(CONTROL, CAMPAIGN, campaign_max_age_h=(("c1", 5),))

        def capped(rs, c):  # rule 2 only: rule 1 may select the same resource for other reasons
            return [d.key for d in decide(rs, registry={}, cfg=c).decisions if d.rule == "age-cap" and d.action == "select"]

        with_label = lambda c: sql(age_h=5.5, labels={**campaign_labels(DEP, EXP), **({"pdr_campaign": c} if c else {})})
        for label in ("c1", "perf", "", None):
            with self.subTest(label=label):
                self.assertEqual(capped([with_label(label)], cfg), [with_label(label).key])
        self.assertEqual(capped([with_label("c1")], CFG), [], "no map: the 6 h default")
        cfg2 = W.Config(CONTROL, CAMPAIGN, campaign_max_age_h=(("c1", 5), ("perf", 6)))
        self.assertEqual(capped([with_label("perf")], cfg2), [])
        self.assertEqual(capped([with_label("forged")], cfg2), [with_label("forged").key])
        self.assertEqual(W.Config(CONTROL, CAMPAIGN, campaign_max_age_h=(("c1", 4.5),)).cap_for({}), 4.5)
        env = {"PDR_CAMPAIGN_PROJECT": CAMPAIGN, "PDR_HARD_MAX_AGE_H": "6", "PDR_CAMPAIGN_MAX_AGE_H": '{"c1":5}'}
        self.assertEqual(W.Config.from_env(env, CONTROL).cap_for({"pdr_campaign": "c1"}), 5)
        self.assertEqual(W.Config.from_env({**env, "PDR_CAMPAIGN_MAX_AGE_H": "{}"}, CONTROL).cap_for({}), 6)
        self.assertEqual(W.Config.from_env(env, CONTROL).mode, "dry-run")
        import inspect
        import re as _re
        module = (Path(__file__).resolve().parents[1] / "infra/terraform/modules/watchdog/main.tf").read_text()
        read = set(_re.findall(r'"(PDR_[A-Z_]+)"', inspect.getsource(W.Config.from_env)))
        declared = set(_re.findall(r'name\s*=\s*"(PDR_[A-Z_]+)"', module)) | {"PDR_CAMPAIGN_PROJECT", "PDR_REGION"}
        self.assertLessEqual(read, declared, "every variable the watchdog reads is set by its module")
        for bad in ((("c1", 7),), (("c1", 0.5),)):
            with self.assertRaises(ValueError):
                W.Config(CONTROL, CAMPAIGN, campaign_max_age_h=bad)

class FalsePositiveTest(unittest.TestCase):
    def test_never_selected(self):
        cases = {
            "control project, very old": sql(age_h=500, project=CONTROL),
            "another project": sql(age_h=500, project="unrelated"),
            "not billable": res("storage-bucket", f"{P}-lakehouse", CAMPAIGN, labels=campaign_labels(DEP, EXP), created_at=T - 9 * 3600),
            "already deleting": sql(age_h=9, state="DELETING"),
            "young, not expired": sql(age_h=1, labels=campaign_labels(DEP, int(T) + 3600)),
        }
        for why, r in cases.items():
            with self.subTest(why=why):
                registry = reg(expires_at=int(T) + 3600) if why.startswith("young") else reg()
                self.assertEqual(decide([r], registry).selected(), [])

    def test_same_projects_refused(self):
        with self.assertRaises(ValueError):
            W.Config(CAMPAIGN, CAMPAIGN)

    def test_actions_are_bounded_per_run(self):
        many = [res("run-execution", f"{P}-x{i:02d}", CAMPAIGN, labels={}, created_at=T - 10 * 3600) for i in range(15)]
        rep = decide(many, {})
        self.assertEqual(len(rep.selected()), W.MAX_ACTIONS)
        self.assertEqual(sum(1 for d in rep.decisions if d.action == "delay"), 5)
        self.assertTrue(rep.more_pending)

    def test_bound_defers_the_cheapest_kinds_never_a_database(self):
        old = T - 10 * 3600
        many = [res("run-execution", f"{P}-x{i:02d}", CAMPAIGN, created_at=old) for i in range(12)]
        many += [res("sql-instance", f"{P}-legacy", CAMPAIGN, created_at=old),
                 res("run-service", f"{P}-api", CAMPAIGN, created_at=old)]
        sel = decide(many, {}).selected()
        self.assertEqual(sel[:2], [f"sql-instance/{CAMPAIGN}/us-central1/{P}-legacy", f"run-service/{CAMPAIGN}/us-central1/{P}-api"])
        self.assertEqual(len(sel), W.MAX_ACTIONS)

    def test_continuation_batches_reach_everything_within_the_execution(self):
        old = T - 10 * 3600
        world = {r.key: r for r in [res("run-execution", f"{P}-x{i:02d}", CAMPAIGN, created_at=old) for i in range(25)]}
        acted = []

        def actor(r):
            acted.append(r.key)
            world.pop(r.key)

        cfg = W.Config(CONTROL, CAMPAIGN, mode="act", act_authorization="SIMULATION-ONLY")
        rep = W.run(list(world.values()), {}, {}, quiet, cfg, NOW, actor=actor, refresh=lambda: list(world.values()),
                    exclusive=wd_lock())
        self.assertEqual((len(acted), rep.batches, rep.more_pending), (25, 3, False))

    def test_continuation_stops_at_the_batch_limit_and_time_budget(self):
        old = T - 10 * 3600
        world = {r.key: r for r in [res("run-execution", f"{P}-x{i:02d}", CAMPAIGN, created_at=old) for i in range(45)]}
        cfg = W.Config(CONTROL, CAMPAIGN, mode="act", act_authorization="SIMULATION-ONLY")
        rep = W.run(list(world.values()), {}, {}, quiet, cfg, NOW, actor=lambda r: world.pop(r.key),
                    refresh=lambda: list(world.values()), exclusive=wd_lock())
        self.assertEqual((rep.batches, len(world), rep.more_pending), (3, 15, True))
        world2 = {r.key: r for r in [res("run-execution", f"{P}-y{i:02d}", CAMPAIGN, created_at=old) for i in range(25)]}
        rep = W.run(list(world2.values()), {}, {}, quiet, cfg, NOW, actor=lambda r: world2.pop(r.key),
                    refresh=lambda: list(world2.values()), elapsed=lambda: W.RUN_BUDGET_S,
                    exclusive=wd_lock())
        self.assertEqual((rep.batches, len(world2)), (1, 15))


class ModeTest(unittest.TestCase):
    def test_act_without_authorization_is_a_dry_run_and_never_calls_the_actor(self):
        called = []
        cfg = W.Config(CONTROL, CAMPAIGN, mode="act")
        rep = W.run([sql()], reg(), {}, quiet, cfg, NOW, actor=called.append)
        self.assertEqual((rep.mode, called), ("dry-run", []))
        self.assertIn("authorization", rep.warnings[0])

    def test_any_other_mode_is_dry_run(self):
        called = []
        for mode in ("dry-run", "ACT", "", "act "):
            rep = W.run([sql()], reg(), {}, quiet, W.Config(CONTROL, CAMPAIGN, mode=mode), NOW, actor=called.append)
            self.assertEqual(rep.mode, "dry-run")
        self.assertEqual(called, [])



class ExecutionSafetyTest(unittest.TestCase):
    """Third brief §8: overlapping executions, API failures, lease loss."""

    def setUp(self):
        self.cfg = W.Config(CONTROL, CAMPAIGN, mode="act", act_authorization="SIMULATION-ONLY")
        old = T - 10 * 3600
        self.world = {r.key: r for r in [res("run-execution", f"{P}-x{i:02d}", CAMPAIGN, created_at=old) for i in range(5)]}

    def go(self, actor, exclusive, refresh=True):
        return W.run(list(self.world.values()), {}, {}, quiet, self.cfg, NOW, actor=actor,
                     refresh=(lambda: list(self.world.values())) if refresh else None, exclusive=exclusive)

    def test_acting_needs_the_watchdog_lease(self):
        called = []
        rep = W.run(list(self.world.values()), {}, {}, quiet, self.cfg, NOW, actor=called.append)
        self.assertEqual(called, [])
        self.assertIn("without the watchdog lease", rep.warnings[-1])

    def test_overlapping_execution_only_reports(self):
        store, clock = MemoryStore(), Clock()
        first = wd_lock(store, clock, "exec-1")
        first.acquire()  # the first execution is still running
        called = []
        rep = self.go(called.append, wd_lock(store, clock, "exec-2"))
        self.assertEqual(called, [])
        self.assertIn("another execution", rep.warnings[-1])
        self.assertTrue(rep.selected(), "the overlapping execution still reports its decisions")

    def test_lock_is_released_so_the_next_hourly_run_can_act(self):
        store, clock = MemoryStore(), Clock()
        self.go(lambda r: self.world.pop(r.key), wd_lock(store, clock, "exec-1"))
        self.assertEqual(store.record("pdr-watchdog")["status"], "released")
        self.assertEqual(self.world, {})

    def test_an_api_failure_does_not_stop_the_batch_and_is_retried_after_relisting(self):
        attempts = {}
        bad = sorted(self.world)[0]

        def actor(r):
            attempts[r.key] = attempts.get(r.key, 0) + 1
            if r.key == bad and attempts[r.key] == 1:
                raise RuntimeError("HTTP 503")
            self.world.pop(r.key)

        rep = self.go(actor, wd_lock())
        self.assertEqual(self.world, {})
        self.assertEqual(attempts[bad], 2)
        self.assertEqual(rep.failed, {})

    def test_a_persistent_failure_is_bounded_and_reported(self):
        bad = sorted(self.world)[0]

        def actor(r):
            if r.key == bad:
                raise RuntimeError("HTTP 400 dependency")
            self.world.pop(r.key)

        rep = self.go(actor, wd_lock())
        self.assertEqual(list(self.world), [bad])
        self.assertEqual(rep.batches, W.MAX_BATCHES)
        self.assertIn(bad, rep.failed)

    def test_losing_the_lease_mid_batch_stops_before_the_next_delete(self):
        store, clock = MemoryStore(), Clock()
        lock = wd_lock(store, clock)
        done = []

        def actor(r):
            done.append(r.key)
            if len(done) == 2:  # another identity overwrites the watchdog lease
                key = L.key_for("pdr-watchdog")
                body, etag = store.objects[key]
                forged = {**json.loads(body), "holder": {"kind": "watchdog", "run": "x", "owner_id": "x", "max_runtime_s": 600}}
                store.put(key, json.dumps(forged).encode(), if_generation_match=etag)
            self.world.pop(r.key)

        rep = self.go(actor, lock)
        self.assertEqual(len(done), 2)
        self.assertIn("lease lost", rep.warnings[-1])


    def test_own_lease_store_unavailable_nothing_deleted(self):
        store = MemoryStore()
        store.read_fails = True
        called = []
        rep = self.go(called.append, wd_lock(store))
        self.assertEqual(called, [])
        self.assertIn("not acquired", rep.warnings[-1])

    def test_lease_expiring_during_the_run(self):
        """Expired but not taken over: the next intent is a conditional write, so it proves nobody
        else holds the lease and renews it. Expired and taken over: the run stops."""
        store, clock = MemoryStore(), Clock()
        done = []

        def slow(r):
            done.append(r.key)
            clock.advance(600)
            self.world.pop(r.key)

        self.go(slow, wd_lock(store, clock))
        self.assertEqual(len(done), 5)
        self.setUp()
        store, clock = MemoryStore(), Clock()
        done = []

        def taken_over(r):
            done.append(r.key)
            clock.advance(600 + L.SKEW_S + 1)
            wd_lock(store, clock, f"exec-{len(done) + 1}").acquire()  # runtime bound elapsed
            self.world.pop(r.key)

        rep = self.go(taken_over, wd_lock(store, clock))
        self.assertEqual(len(done), 1)
        self.assertIn("lease lost", rep.warnings[-1])

    def test_failure_of_the_intent_write_means_no_delete(self):
        store, clock = MemoryStore(), Clock()
        lock = wd_lock(store, clock)
        lock.acquire()
        lock.release("x")
        called = []
        orig_intent = lock.intent

        def failing_intent(op, **kw):
            store.fail_next = 1
            return orig_intent(op, **kw)

        lock.intent = failing_intent
        rep = self.go(called.append, lock)
        self.assertEqual(called, [])
        self.assertIn("lease lost", rep.warnings[-1])

    def test_failure_after_the_delete_was_sent_is_not_resent_once_deleting(self):
        sent = []

        def actor(r):
            sent.append(r.key)
            self.world[r.key] = res(r.kind, r.name, r.project, created_at=r.created_at, state="DELETING")
            raise TimeoutError("response lost after send")

        rep = self.go(actor, wd_lock())
        self.assertEqual(len(sent), 5, "each sent once; re-listing shows DELETING and skips them")
        self.assertEqual(len(rep.failed), 5)

    def test_every_batch_failing_then_the_next_execution_continues(self):
        def broken(r):
            raise RuntimeError("HTTP 503")

        rep = self.go(broken, wd_lock())
        self.assertEqual((rep.batches, len(rep.failed), len(self.world)), (W.MAX_BATCHES, 5, 5))
        rep2 = self.go(lambda r: self.world.pop(r.key), wd_lock(execution="exec-2"))
        self.assertEqual((self.world, rep2.failed), ({}, {}))

    def test_a_lease_held_for_ever_cannot_block_the_cap_indefinitely(self):
        """Fourth brief §7: fail-closed must not keep billing resources alive without end."""
        rec = {"status": "held", "expires_at": "2099-01-01T00:00:00Z", "holder": {"kind": "cleanup"}}
        young = sql(age_h=W.DEFAULT_HARD_MAX_AGE_H + 0.5)
        old = sql(age_h=W.DEFAULT_HARD_MAX_AGE_H + W.LEASE_DEFERRAL_H + 0.5)
        self.assertEqual(decide([young], registry={}, leases={DEP: rec}).decisions[0].action, "delay")
        d = decide([old], registry={}, leases={DEP: rec}).decisions[0]
        self.assertEqual((d.rule, d.action), ("age-cap", "select"))
    def test_a_campaign_lease_never_defers_its_own_cap(self):
        """Fifth brief §4.1: renewals by a live or hung campaign cannot extend the campaign past its
        cap; only a cleanup in progress gets the bounded deferral (priced in the cap study)."""
        for kind in ("campaign", "watchdog", None):
            rec = {"status": "held", "expires_at": "2099-01-01T00:00:00Z", "holder": {"kind": kind}}
            d = decide([sql(age_h=W.DEFAULT_HARD_MAX_AGE_H + 0.1)], registry={}, leases={DEP: rec}).decisions[0]
            self.assertEqual((d.rule, d.action), ("age-cap", "select"), kind)
            self.assertIn("never defers", d.reason)

if __name__ == "__main__":
    unittest.main()

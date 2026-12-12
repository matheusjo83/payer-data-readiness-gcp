"""Cleanup plan / execute / verify on a fake inventory (backlog 0.2-09, doc 11 §1).

Covers idempotence, partial provisioning, interrupted campaigns, ownership divergence, protected
resources, the intent write before each destructive call, lease loss, evidence holders, pending
long-running operations and audit gaps. Level: simulation (no GCP call).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_lease import DEP, T0, Clock, MemoryStore, make  # noqa: E402

from pdr_lifecycle import cleanup as C  # noqa: E402
from pdr_lifecycle import lease as L  # noqa: E402
from pdr_lifecycle.inventory import AUDITED_SERVICES, Inventory, campaign_labels, full, res  # noqa: E402

CONTROL, CAMPAIGN = "pdr-control-test", "pdr-campaign-test"
EXP = int(T0.timestamp()) + 4 * 3600
LAB = campaign_labels(DEP, EXP)
P = f"pdr-{DEP}"


def entry(**kw) -> C.Entry:
    doc = {"deployment_id": DEP, "campaign_project": CAMPAIGN, "region": "us-central1", "status": "active",
           "expires_at": EXP, **kw}
    return C.Entry.parse(doc, DEP, CONTROL)


def deployment() -> list:
    return [
        res("compute-network", f"{P}-net", CAMPAIGN, "global"),  # networks carry no labels in GCP
        res("compute-subnetwork", f"{P}-subnet", CAMPAIGN),
        res("sql-instance", f"{P}-legacy", CAMPAIGN, labels=LAB),
        res("run-service", f"{P}-api", CAMPAIGN, labels=LAB),
        res("run-job", f"{P}-ingest", CAMPAIGN, labels=LAB),
        res("run-execution", f"{P}-ingest-x7k2", CAMPAIGN, labels=LAB),  # service-created
        res("storage-bucket", f"{P}-lakehouse", CAMPAIGN, labels=LAB),
        res("secret", f"{P}-db-password", CAMPAIGN, "global", LAB),
    ]


def state_of(resources) -> set[str]:
    return {r.key for r in resources if r.kind != "run-execution"}


class Cloud:
    """Fake campaign project: deletes remove resources; faults per key."""

    def __init__(self, resources):
        self.resources = {r.key: r for r in resources}
        self.calls: list[str] = []
        self.fail: dict[str, Exception] = {}
        self.long_running: set[str] = set()

    def inventory(self) -> Inventory:
        return full(list(self.resources.values()))

    def delete(self, r):
        self.calls.append(r.key)
        if r.key in self.fail:
            raise self.fail[r.key]
        if r.key in self.long_running:
            return f"operations/{r.name}-delete"
        self.resources.pop(r.key, None)
        return None


class Harness(unittest.TestCase):
    def setUp(self):
        self.store, self.clock = MemoryStore(), Clock()
        self.lease = make(self.store, self.clock, kind="cleanup")
        self.lease.acquire()
        self.cloud = Cloud(deployment())
        self.state = state_of(self.cloud.resources.values())
        self.journal = C.Journal()

    def plan(self, e=None, state=...):
        e = e or entry()
        a = C.assess(e, self.cloud.inventory(), self.state if state is ... else state, CONTROL)
        return e, a, C.plan_document(e, a, T0)

    def run_once(self, evidence=True, e=None):
        e, a, plan = self.plan(e)
        ex = C.Executor(self.lease, self.cloud.delete, self.journal)
        cur = C.assess(e, self.cloud.inventory(), self.state, CONTROL)
        return ex.execute(plan, e, cur, evidence_verified=evidence)


class EntryTest(unittest.TestCase):
    def test_refuses_bad_entries(self):
        base = {"deployment_id": DEP, "campaign_project": CAMPAIGN, "region": "us-central1", "status": "active",
                "expires_at": EXP}
        for bad in ({"campaign_project": CONTROL}, {"campaign_project": ""}, {"region": "us-east1"},
                    {"status": "whatever"}, {"expires_at": "soon"}, {"expires_at": True}, {"deployment_id": "other-x"}):
            with self.subTest(bad=bad), self.assertRaises(C.Refused):
                C.Entry.parse({**base, **bad}, DEP, CONTROL)
        with self.assertRaises(C.Refused):
            C.Entry.parse({**base, "deployment_id": "BAD_ID"}, "BAD_ID", CONTROL)


class AssessTest(Harness):
    def test_full_deployment_is_eligible_in_dependency_order(self):
        _, a, plan = self.plan()
        self.assertTrue(a.consistent)
        self.assertEqual(len(a.eligible), 8)
        kinds = [r.kind for r in a.eligible]
        self.assertLess(kinds.index("run-service"), kinds.index("sql-instance"))
        self.assertEqual(kinds[-1], "compute-network")
        self.assertEqual(plan["destructive_phase"], "allowed")
        self.assertEqual(len(plan["sha256"]), 64)

    def test_control_project_and_protected_names_are_never_eligible(self):
        self.cloud.resources.update({r.key: r for r in [
            res("storage-bucket", "pdr-state-x", CONTROL, labels=LAB),
            res("storage-bucket", f"{P}-evidence", CONTROL, labels=LAB),
            res("run-job", "pdr-watchdog", CAMPAIGN, labels=LAB),
            res("compute-network", "default", CAMPAIGN, "global", LAB),
        ]})
        _, a, _ = self.plan()
        self.assertEqual(len(a.protected), 4)
        self.assertNotIn(CONTROL, {r.project for r in a.eligible})
        self.assertTrue(a.consistent)

    def test_foreign_resources_are_ignored(self):
        self.cloud.resources.update({r.key: r for r in [
            res("sql-instance", "someone-else", CAMPAIGN),
            res("sql-instance", "pdr-other-dep-legacy", CAMPAIGN, labels=campaign_labels("other-dep", EXP)),
        ]})
        _, a, _ = self.plan()
        self.assertEqual(a.foreign, 2)
        self.assertTrue(a.consistent)

    def test_ownership_divergence_blocks_the_destructive_phase(self):
        cases = {
            "labels of another deployment": res("sql-instance", f"{P}-x", CAMPAIGN, labels=campaign_labels("other-dep", EXP)),
            "labels missing": res("run-service", f"{P}-y", CAMPAIGN),
            "labelled but unnamed": res("run-job", "renamed-job", CAMPAIGN, labels=LAB),
            "other region": res("run-job", f"{P}-z", CAMPAIGN, "us-east1", LAB),
            "other project": res("run-job", f"{P}-w", "unrelated-project", labels=LAB),
        }
        for why, r in cases.items():
            with self.subTest(why=why):
                self.setUp()
                self.cloud.resources[r.key] = r
                e, a, plan = self.plan()
                self.assertFalse(a.consistent)
                self.assertEqual(plan["destructive_phase"], "blocked")
                with self.assertRaises(C.Refused):
                    C.Executor(self.lease, self.cloud.delete, self.journal).execute(plan, e, a, True)
                self.assertEqual(self.cloud.calls, [])

    def test_unlabelled_kinds_are_owned_by_name_and_state(self):
        _, a, _ = self.plan()
        kinds = {r.kind for r in a.eligible}
        self.assertTrue({"compute-network", "compute-subnetwork"} <= kinds)
        self.assertEqual(a.warnings, [])

    def test_stripped_labels_are_drift_not_a_block(self):
        sql = next(r for r in self.cloud.resources.values() if r.kind == "sql-instance")
        stripped = res("sql-instance", sql.name, CAMPAIGN)
        del self.cloud.resources[sql.key]
        self.cloud.resources[stripped.key] = stripped
        _, a, plan = self.plan()
        self.assertTrue(a.consistent)
        self.assertIn(stripped.key, [r.key for r in a.eligible])
        self.assertEqual(len(plan["warnings"]), 1)

    def test_orphan_is_reported_does_not_block_and_needs_an_explicit_decision(self):
        orphan = res("compute-instance", f"{P}-vm", CAMPAIGN, labels=LAB)  # created, state never written
        self.cloud.resources[orphan.key] = orphan
        e, a, plan = self.plan()
        self.assertTrue(a.consistent)
        self.assertEqual(plan["orphans"], [orphan.key])
        self.assertNotIn(orphan.key, plan["eligible"])
        out = C.Executor(self.lease, self.cloud.delete, self.journal).execute(plan, e, a, True)
        self.assertEqual(len(out["deleted"]), 8)
        self.assertEqual(C.verify(e, self.cloud.inventory(), CONTROL)["remaining_billable"], [orphan.key])
        a2 = C.assess(e, self.cloud.inventory(), self.state, CONTROL, include_orphans=True)
        plan2 = C.plan_document(e, a2, T0)
        self.assertTrue(plan2["orphans_included"])
        C.Executor(self.lease, self.cloud.delete, self.journal).execute(plan2, e, a2, True)
        self.assertEqual(C.verify(e, self.cloud.inventory(), CONTROL)["status"], "audited-clean")

    def test_unlabelled_unstated_resource_with_only_the_prefix_is_inconsistent(self):
        r = res("run-service", f"{P}-ghost", CAMPAIGN)
        self.cloud.resources[r.key] = r
        _, a, _ = self.plan()
        self.assertFalse(a.consistent)

    def test_unreadable_state_leaves_only_service_created_kinds(self):
        _, a, plan = self.plan(state=None)
        self.assertEqual([r.kind for r in a.eligible], ["run-execution"])
        self.assertEqual(plan["destructive_phase"], "blocked")


class ExecuteTest(Harness):
    def test_intent_is_written_before_each_destructive_call(self):
        order = []
        real_intent, real_delete = self.lease.intent, self.cloud.delete
        self.lease.intent = lambda op, **kw: (order.append(("intent", op)), real_intent(op, **kw))[1]
        self.cloud.delete = lambda r: (order.append(("delete", r.key)), real_delete(r))[1]
        out = self.run_once()
        self.assertEqual(len(out["deleted"]), 8)
        for i in range(0, len(order), 2):
            self.assertEqual(order[i][0], "intent")
            self.assertEqual(order[i][1], f"delete {order[i + 1][1]}")
        self.assertEqual(L.read(self.store, DEP)["intent"]["operation"], f"delete {order[-1][1]}")

    def test_idempotent_second_run_does_nothing(self):
        self.run_once()
        self.assertEqual(C.verify(entry(), self.cloud.inventory(), CONTROL)["status"], "audited-clean")
        calls = list(self.cloud.calls)
        out = self.run_once()
        self.assertEqual(out["deleted"], [])
        self.assertEqual(self.cloud.calls, calls)

    def test_partial_provisioning_is_cleaned(self):
        for key in [k for k in self.cloud.resources if "sql-instance" in k or "run-service" in k]:
            del self.cloud.resources[key]
        out = self.run_once()
        self.assertEqual(len(out["deleted"]), 6)
        self.assertEqual(C.verify(entry(), self.cloud.inventory(), CONTROL)["status"], "audited-clean")

    def test_failure_is_recorded_and_the_next_run_resumes(self):
        sql = next(k for k in self.cloud.resources if "sql-instance" in k)
        self.cloud.fail[sql] = RuntimeError("HTTP 503")
        out = self.run_once()
        self.assertIn(sql, out["failed"])
        self.assertEqual(len(out["deleted"]), 7)
        self.assertEqual(C.verify(entry(status="destroying"), self.cloud.inventory(), CONTROL)["status"], "residual")
        del self.cloud.fail[sql]
        out = self.run_once(e=entry(status="destroying"))
        self.assertEqual(out["deleted"], [sql])
        self.assertEqual(C.verify(entry(), self.cloud.inventory(), CONTROL)["status"], "audited-clean")

    def test_lease_loss_stops_before_the_next_call(self):
        n = {"calls": 0}
        real = self.cloud.delete

        def delete_then_lose(r):
            n["calls"] += 1
            if n["calls"] == 2:  # the lease object is deleted (T-18) while this call runs
                self.store.delete(L.key_for(DEP))
            return real(r)

        self.cloud.delete = delete_then_lose
        out = self.run_once()
        self.assertEqual(n["calls"], 2)
        self.assertIn("LeaseLost", out["stopped"])
        self.assertEqual(self.journal.events[-1]["event"], "stopped")

    def test_interrupted_campaign_without_release_is_recovered_after_takeover(self):
        self.lease.release("test-setup")
        campaign = make(self.store, self.clock, kind="campaign", run="500", runtime=3600)
        campaign.acquire()  # the runner dies here: no release
        cleaner = make(self.store, self.clock, kind="cleanup", run="501")
        with self.assertRaises(L.LeaseBusy):
            cleaner.acquire()
        self.clock.advance(3600 + L.SKEW_S + 1)
        cleaner.acquire()  # holder proven inactive by its own runtime bound
        self.lease = cleaner
        out = self.run_once()
        self.assertEqual(len(out["deleted"]), 8)

    def test_evidence_holders_wait_for_verified_evidence(self):
        out = self.run_once(evidence=False)
        self.assertEqual(sorted(k.split("/")[0] for k in out["skipped"]), ["sql-instance", "storage-bucket"])
        self.assertEqual(C.verify(entry(), self.cloud.inventory(), CONTROL)["status"], "residual")

    def test_bucket_waits_while_multipart_uploads_remain(self):
        e, a, plan = self.plan()
        cur = C.assess(e, self.cloud.inventory(), self.state, CONTROL)
        seen = []

        def mp(r):
            seen.append(r.key)
            return {"aborted": 3, "active": 1, "failed": 0, "deferred": 0, "remaining_after": 1, "complete": False}

        out = C.Executor(self.lease, self.cloud.delete, self.journal, before_bucket=mp).execute(plan, e, cur, True)
        buckets = [k for k in seen]
        self.assertTrue(buckets)
        for k in buckets:
            self.assertIn("multipart", out["skipped"][k])
            self.assertNotIn(k, out["deleted"])
        clean = C.Executor(self.lease, self.cloud.delete, self.journal,
                           before_bucket=lambda r: {"aborted": 0, "remaining_after": 0, "complete": True})
        cur = C.assess(e, self.cloud.inventory(), self.state, CONTROL)
        out2 = clean.execute(C.plan_document(e, cur, T0), e, cur, True)
        self.assertTrue(set(buckets) <= set(out2["deleted"]) | {o["key"] for o in out2["operations"]})

    def test_pending_long_running_operation_is_not_reissued(self):
        sql = next(k for k in self.cloud.resources if "sql-instance" in k)
        self.cloud.long_running.add(sql)
        out = self.run_once()
        self.assertEqual(out["operations"][0]["key"], sql)
        e = entry(status="destroying", operations=out["operations"])
        calls = self.cloud.calls.count(sql)
        out2 = self.run_once(e=e)
        self.assertEqual(out2["skipped"][sql], "a long-running operation is pending")
        self.assertEqual(self.cloud.calls.count(sql), calls)
        self.assertEqual(C.verify(e, self.cloud.inventory(), CONTROL)["status"], "residual")

    def test_tampered_or_foreign_plan_is_refused(self):
        e, a, plan = self.plan()
        ex = C.Executor(self.lease, self.cloud.delete, self.journal)
        for bad in ({**plan, "eligible": plan["eligible"] + ["sql-instance/x/us-central1/y"]},
                    {**plan, "deployment_id": "other-dep"}):
            with self.subTest(), self.assertRaises(C.Refused):
                ex.execute(bad, e, a, True)
        self.assertEqual(self.cloud.calls, [])

    def test_resources_new_since_planning_are_not_touched(self):
        e, _, plan = self.plan()
        late = res("run-execution", f"{P}-ingest-late", CAMPAIGN, labels=LAB)
        self.cloud.resources[late.key] = late
        cur = C.assess(e, self.cloud.inventory(), self.state, CONTROL)
        out = C.Executor(self.lease, self.cloud.delete, self.journal).execute(plan, e, cur, True)
        self.assertIn(late.key, out["skipped"])
        self.assertNotIn(late.key, self.cloud.calls)


class ReconcileTest(Harness):
    def test_async_delete_is_done_only_when_reported_done_and_absent(self):
        sql = next(k for k in self.cloud.resources if "sql-instance" in k)
        ops = [{"key": sql, "op": "operations/x", "done": False}]
        status = {"operations/x": "RUNNING"}
        self.assertFalse(C.reconcile(ops, status.get, self.cloud.inventory())[0]["done"])
        status["operations/x"] = "DONE"  # reported done, but the instance is still listed
        r = C.reconcile(ops, status.get, self.cloud.inventory())[0]
        self.assertEqual((r["done"], r["status"]), (False, "DONE-BUT-PRESENT"))
        del self.cloud.resources[sql]
        self.assertTrue(C.reconcile(ops, status.get, self.cloud.inventory())[0]["done"])
        status["operations/x"] = "ERROR"
        self.assertFalse(C.reconcile(ops, status.get, self.cloud.inventory())[0]["done"])


class VerifyTest(unittest.TestCase):
    def test_listing_gap_is_never_clean(self):
        inv = Inventory([], set(AUDITED_SERVICES) - {"sql.backups"}, {})
        self.assertEqual(C.verify(entry(), inv, CONTROL)["status"], "audit-incomplete")
        inv = Inventory([], set(AUDITED_SERVICES), {"logging.sinks": "HTTP 403"})
        v = C.verify(entry(), inv, CONTROL)
        self.assertEqual((v["status"], v["unlisted_services"]), ("audit-incomplete", ["logging.sinks"]))

    def test_retained_backup_is_residual_and_counted(self):
        inv = full([res("sql-backup", f"{P}-legacy-backup-1", CAMPAIGN, labels=LAB),
                    res("sql-instance", f"{P}-legacy", CAMPAIGN, labels=LAB)])
        v = C.verify(entry(), inv, CONTROL)
        self.assertEqual(v["status"], "residual")
        self.assertEqual(v["remaining_by_kind"], {"sql-backup": 1, "sql-instance": 1})
        self.assertEqual(len(v["remaining_billable"]), 1)

    def test_unlabelled_residue_is_found_by_name(self):
        inv = full([res("compute-network", f"{P}-net", CAMPAIGN, "global")])
        self.assertEqual(C.verify(entry(), inv, CONTROL)["status"], "residual")

    def test_control_project_is_not_residue(self):
        inv = full([res("storage-bucket", f"{P}-evidence", CONTROL, labels=LAB)])
        self.assertEqual(C.verify(entry(), inv, CONTROL)["status"], "audited-clean")


if __name__ == "__main__":
    unittest.main()


class StopNewDoesNotBlockCleanup(Harness):
    """A-09 §7: the stop-new-activities block (T1, PDR_STOP_NEW_AFTER) must never prevent cleanup
    or recovery. It is read only by pdr-step; cleanup, watchdog, controller and leases ignore it."""

    def test_cleanup_completes_with_an_expired_cut_off_in_the_environment(self):
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"PDR_STOP_NEW_AFTER": "2000-01-01T00:00:00Z"}):
            self.run_once()
            self.assertEqual(state_of(self.cloud.resources.values()) & self.state, set())

    def test_only_pdr_step_reads_the_cut_off(self):
        root = Path(__file__).resolve().parents[1]
        readers = sorted(str(p.relative_to(root)) for d in ("lifecycle", "runtime", "tools")
                         for p in (root / d).rglob("*.py") if "PDR_STOP_NEW_AFTER" in p.read_text())
        self.assertTrue(readers and all(r.startswith("runtime/pdr_step/") for r in readers), readers)

"""Backlog 0.3-07: the pipeline controller's exclusion and its handling of ambiguous starts.
Level: simulation (MemoryStore lease, fake Workflows client)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_lease import Clock, MemoryStore, make  # noqa: E402

from pdr_lifecycle import controller as K  # noqa: E402
from pdr_lifecycle import lease as L  # noqa: E402


class FakeWorkflows:
    def __init__(self, polls_to_finish=2, result=None, start_outcome="ok", state="SUCCEEDED"):
        self.executions: list[dict] = []
        self.starts = 0
        self.polls = 0
        self.polls_to_finish, self.state = polls_to_finish, state
        self.result = result or {"status": "succeeded"}
        self.start_outcome = start_outcome
        self.on_poll = None

    def start(self, argument):
        self.starts += 1
        if self.start_outcome == "lost-before":
            raise K.Ambiguous("connection refused")
        ex = {"name": f"wf/executions/{len(self.executions) + 1}", "argument": json.dumps(argument), "state": "ACTIVE"}
        self.executions.append(ex)
        if self.start_outcome == "lost-after":
            raise K.Ambiguous("timeout after the request was sent")
        return ex["name"]

    def list_recent(self):
        return list(self.executions)

    def get(self, name):
        self.polls += 1
        if self.on_poll:
            self.on_poll()
        ex = next(e for e in self.executions if e["name"] == name)
        if self.polls >= self.polls_to_finish:
            ex["state"] = self.state
            ex["result"] = json.dumps(self.result)
        return ex


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.store, self.clock = MemoryStore(), Clock()

    def lock(self, kind="campaign", run="c1-r1"):
        return make(self.store, self.clock, kind=kind, run=run, runtime=21600)

    def go(self, wf, lock=None, **kw):
        return K.run_pipeline(lock or self.lock(), wf, "c1-r1", sleep=lambda s: self.clock.advance(s), **kw)

    def test_runs_the_workflow_under_the_lease_and_keeps_it(self):
        wf = FakeWorkflows()
        lock = self.lock()
        out = self.go(wf, lock)
        self.assertEqual((out.status, wf.starts), ("succeeded", 1))
        self.assertTrue(lock.held, "kept for export and destroy")
        self.assertIn("start workflow c1-r1", json.dumps(L.read(self.store, lock.deployment_id)))

    def test_a_cleanup_holding_the_lease_excludes_the_pipeline(self):
        make(self.store, self.clock, kind="cleanup", run="cl-1").acquire()
        wf = FakeWorkflows()
        out = self.go(wf)
        self.assertEqual((out.status, wf.starts), ("busy", 0))

    def test_the_pipeline_excludes_a_cleanup_while_it_runs(self):
        wf = FakeWorkflows(polls_to_finish=3)
        busy = []

        def cleanup_tries():
            try:
                make(self.store, self.clock, kind="cleanup", run="cl-1").acquire()
            except L.LeaseBusy:
                busy.append(True)

        wf.on_poll = cleanup_tries
        self.assertEqual(self.go(wf).status, "succeeded")
        self.assertEqual(len(busy), 3)

    def test_ambiguous_start_that_landed_is_adopted(self):
        wf = FakeWorkflows(start_outcome="lost-after")
        out = self.go(wf)
        self.assertEqual((out.status, wf.starts, len(wf.executions)), ("succeeded", 1, 1))

    def test_ambiguous_start_with_nothing_listed_is_never_retried(self):
        wf = FakeWorkflows(start_outcome="lost-before")
        out = self.go(wf)
        self.assertEqual((out.status, wf.starts), ("needs_reconciliation", 1))

    def test_a_restarted_controller_adopts_the_running_execution(self):
        wf = FakeWorkflows(polls_to_finish=99)
        first = self.go(wf, max_polls=2, release=True)
        self.assertEqual(first.status, "needs_reconciliation")
        wf.polls_to_finish = 0
        out = self.go(wf, self.lock(run="c1-r1-retry"))
        self.assertEqual((out.status, wf.starts), ("succeeded", 1))

    def test_two_executions_for_one_campaign_run_stop_for_a_human(self):
        wf = FakeWorkflows()
        wf.executions = [{"name": f"wf/executions/{i}", "argument": json.dumps({"campaign_run": "c1-r1"}),
                          "state": "ACTIVE"} for i in (1, 2)]
        out = self.go(wf)
        self.assertEqual((out.status, wf.starts), ("needs_reconciliation", 0))

    def test_the_workflow_result_is_passed_through(self):
        for res in ({"status": "failed", "failed_step": "dbt"}, {"status": "needs_reconciliation", "step": "ingest"},
                    {"status": "rejected"}):
            with self.subTest(res=res):
                self.store = MemoryStore()
                out = self.go(FakeWorkflows(result=res))
                self.assertEqual(out.status, res["status"])

    def test_a_failed_or_cancelled_execution_is_a_failure(self):
        for state in ("FAILED", "CANCELLED"):
            with self.subTest(state=state):
                self.store = MemoryStore()
                self.assertEqual(self.go(FakeWorkflows(state=state)).status, "failed")

    def test_lease_lost_while_watching_stops_watching(self):
        wf = FakeWorkflows(polls_to_finish=99)

        def taken_over():
            if wf.polls == 2:
                self.clock.advance(21600 + L.SKEW_S + 1)  # beyond the runtime bound
                make(self.store, self.clock, kind="cleanup", run="cl-1").acquire()

        wf.on_poll = taken_over
        out = self.go(wf)
        self.assertEqual(out.status, "lease_lost")

    def test_lease_store_unavailable_while_watching_fails_closed(self):
        wf = FakeWorkflows(polls_to_finish=99)

        def outage():
            if wf.polls == 1:
                self.store.fail_next = 5

        wf.on_poll = outage
        out = self.go(wf)
        self.assertIn(out.status, ("lease_unavailable", "lease_lost"))


if __name__ == "__main__":
    unittest.main()

"""Backlog 0.3-07: the pipeline workflow (infra/workflows/pipeline.yaml) under the local harness.
Level: simulation; the Cloud Run connector is a fake that records executions."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "workflows"))
from harness import Harness, Unsupported, WorkflowError  # noqa: E402

PIPELINE = (ROOT / "infra" / "workflows" / "pipeline.yaml").read_text()
ENV = {"PDR_PROJECT": "pdr-campaign-test", "PDR_REGION": "us-central1", "PDR_STEPS": "seed,ingest,dbt"}
RUN = "googleapis.run.v2.projects.locations.jobs.run"


LIST = "googleapis.run.v2.projects.locations.jobs.executions.list"


class FakeRun:
    """jobs.run and executions.list of a fake Cloud Run. `fail`: job -> outcomes per jobs.run call:
    "ok"; "job-failed" (ran, failed); "rejected-<code>" (refused, nothing created); "after-<code>"
    / "lost-after-start" / "timeout-after-start" (an execution exists, the response is an error);
    "lost-before-start" (connection failed, nothing created); "ok-no-id" (started, the response has
    no name); "dup" (the connector's own retry created a second execution, the caller sees one);
    "running" (accepted, still running when the connector gives up: TimeoutError)."""

    def __init__(self, fail=None, list_fails=False, executions=None):
        self.fail = {k: list(v) for k, v in (fail or {}).items()}
        self.executions: list[dict] = list(executions or [])
        self.calls: list[str] = []
        self.list_fails = list_fails

    def started(self, job):
        return [e for e in self.executions if e["job"] == job]

    def _new(self, name, job, intent, succeeded):
        ex = {"job": job, "name": f"{name}/executions/{job}-{len(self.executions) + 1}", "taskCount": 1,
              "template": {"containers": [{"env": [{"name": "PDR_INTENT_ID", "value": intent}]}]}}
        if succeeded:
            ex["succeededCount"] = 1
        self.executions.append(ex)
        return ex

    def run(self, name, body=None, connector_params=None):
        job = name.rsplit("/", 1)[1]
        self.calls.append(job)
        intent = body["overrides"]["containerOverrides"][0]["env"][0]["value"]
        outcome = self.fail[job].pop(0) if self.fail.get(job) else "ok"
        if outcome.startswith("rejected-"):
            raise WorkflowError({"code": int(outcome.split("-")[1]), "message": "refused", "tags": ["HttpError"]})
        if outcome == "lost-before-start":
            raise WorkflowError({"message": "connection refused", "tags": ["ConnectionFailedError", "ConnectionError"]})
        ok = outcome in ("ok", "ok-no-id", "dup", "lost-after-start", "timeout-after-start") or outcome.startswith("after-")
        ex = self._new(name, job, intent, ok and outcome != "running")
        if outcome == "dup":
            self._new(name, job, intent, True)
        if outcome.startswith("after-"):
            raise WorkflowError({"code": int(outcome.split("-")[1]), "message": "server error", "tags": ["HttpError"]})
        if outcome == "lost-after-start":
            raise WorkflowError({"message": "connection reset while waiting", "tags": ["ConnectionError"]})
        if outcome in ("timeout-after-start", "running"):
            raise WorkflowError({"message": "timed out", "tags": ["TimeoutError"]})
        if outcome == "job-failed":
            raise WorkflowError({"message": "execution failed", "tags": ["OperationError"]})
        return {} if outcome == "ok-no-id" else {"name": ex["name"]}

    def list(self, parent, pageSize=None):
        if self.list_fails:
            raise WorkflowError({"code": 503, "message": "unavailable", "tags": ["HttpError"]})
        job = parent.rsplit("/", 1)[1]
        return {"executions": [{k: v for k, v in e.items() if k != "job"} for e in self.started(job)]}


def run(fake, campaign_run="c1-r1"):
    return Harness(PIPELINE, {RUN: fake.run, LIST: fake.list}, ENV).run({"campaign_run": campaign_run})


class PipelineTest(unittest.TestCase):
    def test_steps_run_in_order_and_succeed(self):
        fake = FakeRun()
        out = run(fake)
        self.assertEqual(out["status"], "succeeded")
        self.assertEqual(fake.calls, ["seed", "ingest", "dbt"])
        self.assertEqual(len(fake.executions), 3)

    def test_each_execution_carries_its_intent(self):
        fake = FakeRun()
        run(fake)
        envs = [e["template"]["containers"][0]["env"][0]["value"] for e in fake.executions]
        self.assertEqual(envs, ["c1-r1/seed", "c1-r1/ingest", "c1-r1/dbt"])

    def test_a_failed_step_stops_the_sequence(self):
        fake = FakeRun({"ingest": ["job-failed"]})
        out = run(fake)
        self.assertEqual((out["status"], out["failed_step"]), ("failed", "ingest"))
        self.assertEqual(fake.calls, ["seed", "ingest"])

    def test_refusals_before_start_stop_without_a_rerun(self):
        for code in (400, 403, 404):
            with self.subTest(code=code):
                fake = FakeRun({"seed": [f"rejected-{code}"]})
                out = run(fake)
                self.assertEqual((out["status"], fake.calls), ("rejected", ["seed"]))

    def test_429_is_never_rerun_automatically(self):
        """429 reaches the workflow only after the connector's own retries [D]; no document says no
        execution was created, so it is reconciled, not retried. Nothing found: stop."""
        fake = FakeRun({"seed": ["rejected-429"]})
        out = run(fake)
        self.assertEqual(fake.calls, ["seed"])
        self.assertEqual((out["status"], out["found"]["outcome"]), ("needs_reconciliation", "none"))

    def test_server_errors_after_the_execution_started_are_adopted_not_rerun(self):
        for code in (500, 502, 503, 504):
            with self.subTest(code=code):
                fake = FakeRun({"ingest": [f"after-{code}"]})
                out = run(fake)
                self.assertEqual(out["status"], "succeeded")
                self.assertEqual(len(fake.started("ingest")), 1)
                self.assertEqual(fake.calls.count("ingest"), 1)

    def test_server_error_with_nothing_created_stops_for_the_controller(self):
        fake = FakeRun({"ingest": ["rejected-500"]})
        out = run(fake)
        self.assertEqual((out["status"], out["step"], fake.calls.count("ingest")), ("needs_reconciliation", "ingest", 1))

    def test_connection_lost_and_timeouts(self):
        for outcome in ("lost-after-start", "timeout-after-start"):
            with self.subTest(outcome=outcome):
                fake = FakeRun({"ingest": [outcome]})
                self.assertEqual(run(fake)["status"], "succeeded")
                self.assertEqual(len(fake.started("ingest")), 1)
        fake = FakeRun({"ingest": ["lost-before-start"]})
        out = run(fake)
        self.assertEqual((out["status"], len(fake.started("ingest"))), ("needs_reconciliation", 0))

    def test_accepted_and_still_running_is_not_adopted_as_success(self):
        fake = FakeRun({"ingest": ["running"]})
        out = run(fake)
        self.assertEqual((out["status"], out["found"]["outcome"]), ("needs_reconciliation", "incomplete"))
        self.assertEqual(fake.calls, ["seed", "ingest"])

    def test_execution_started_without_a_returned_id(self):
        fake = FakeRun({"seed": ["ok-no-id"]})
        self.assertEqual(run(fake)["status"], "succeeded")
        self.assertEqual(len(fake.executions), 3)

    def test_a_duplicate_created_by_a_retry_is_detected(self):
        fake = FakeRun({"ingest": ["dup"]})
        out = run(fake)
        self.assertEqual((out["status"], out["found"]["outcome"]), ("needs_reconciliation", "duplicate"))
        self.assertNotIn("dbt", fake.calls)

    def test_orchestrator_restart_adopts_finished_steps_and_never_repeats_them(self):
        fake = FakeRun({"ingest": ["running"]})
        run(fake)
        fake.executions[-1]["succeededCount"] = 1  # the ingest finished meanwhile
        out = run(fake)  # a new workflow execution for the same campaign run
        self.assertEqual(out["status"], "succeeded")
        self.assertEqual(fake.calls, ["seed", "ingest", "dbt"])
        self.assertTrue(out["results"][0]["adopted"])

    def test_orchestrator_restart_with_a_step_still_running_stops(self):
        fake = FakeRun({"ingest": ["running"]})
        run(fake)
        out = run(fake)
        self.assertEqual((out["status"], out["step"]), ("needs_reconciliation", "ingest"))
        self.assertEqual(fake.calls.count("ingest"), 1)

    def test_another_campaign_run_does_not_adopt_these_executions(self):
        fake = FakeRun()
        run(fake, "c1-r1")
        run(fake, "c1-r2")
        self.assertEqual(len(fake.executions), 6)

    def test_listing_unavailable_runs_nothing(self):
        fake = FakeRun(list_fails=True)
        with self.assertRaises(WorkflowError):
            run(fake)
        self.assertEqual(fake.calls, [])

    def test_a_second_page_means_unknown_not_absent(self):
        fake = FakeRun()
        orig = fake.list
        fake.list = lambda parent, pageSize=None: {**orig(parent), "nextPageToken": "t"}
        out = run(fake)
        self.assertEqual((out["status"], out["found"]["outcome"], fake.calls), ("needs_reconciliation", "unknown", []))

    def test_the_old_default_predicate_ran_the_step_twice(self):
        """Regression record of the 0.3-07 finding: a retry on the run step (as the previous
        definition had with `http.default_retry_predicate`) starts the step twice."""
        old = PIPELINE.replace("                except:\n                  as: e\n",
                               "                retry:\n                  predicate: ${http.default_retry_predicate}\n"
                               "                  max_retries: 1\n                  backoff:\n                    initial_delay: 1\n"
                               "                except:\n                  as: e\n", 1)
        self.assertNotEqual(old, PIPELINE)
        fake = FakeRun({"ingest": ["lost-after-start"]})
        Harness(old, {RUN: fake.run, LIST: fake.list}, ENV).run({"campaign_run": "c1-r1"})
        self.assertEqual(len(fake.started("ingest")), 2)

    def test_every_workflow_definition_is_valid_yaml(self):
        """Finding (0.3-07): unquoted `${...{"k": v}...}` expressions made pipeline.yaml invalid
        YAML, so the deployment would have been refused; nothing checked it offline before."""
        import yaml

        for path in (ROOT / "infra" / "workflows").glob("*.yaml"):
            with self.subTest(path=path.name):
                self.assertIn("main", yaml.safe_load(path.read_text()))

    def test_the_harness_rejects_what_it_does_not_model(self):
        with self.assertRaises(Unsupported):
            Harness("main:\n  steps:\n    - x:\n        parallel: {}\n", {}, {}).run()


if __name__ == "__main__":
    unittest.main()

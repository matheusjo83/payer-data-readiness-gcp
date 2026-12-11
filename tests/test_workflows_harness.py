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


class FakeRun:
    """jobs.run through the connector: each call starts an execution, then the connector waits.
    `fail`: job -> list of outcomes per call: "ok", "job-failed", "rejected-429",
    "lost-after-start" (execution started, the connector loses the connection while waiting)."""

    def __init__(self, fail=None):
        self.fail = {k: list(v) for k, v in (fail or {}).items()}
        self.executions: list[str] = []
        self.calls: list[str] = []

    def __call__(self, name, connector_params=None):
        job = name.rsplit("/", 1)[1]
        self.calls.append(job)
        outcome = (self.fail.get(job) or ["ok"]).pop(0) if self.fail.get(job) else "ok"
        if outcome == "rejected-429":
            raise WorkflowError({"code": 429, "message": "rate limited", "tags": ["HttpError"]})
        self.executions.append(job)  # the execution exists from here on
        if outcome == "lost-after-start":
            raise WorkflowError({"message": "connection reset while waiting", "tags": ["ConnectionError"]})
        if outcome == "job-failed":
            raise WorkflowError({"message": "execution failed", "tags": ["OperationError"]})
        return {"name": f"{name}/executions/{job}-1"}


def run(fake):
    return Harness(PIPELINE, {RUN: fake}, ENV).run({})


class PipelineTest(unittest.TestCase):
    def test_steps_run_in_order_and_succeed(self):
        fake = FakeRun()
        out = run(fake)
        self.assertEqual(out["status"], "succeeded")
        self.assertEqual(fake.executions, ["seed", "ingest", "dbt"])

    def test_a_failed_step_stops_the_sequence(self):
        fake = FakeRun({"ingest": ["job-failed"]})
        out = run(fake)
        self.assertEqual((out["status"], out["failed_step"]), ("failed", "ingest"))
        self.assertEqual(fake.executions, ["seed", "ingest"])

    def test_a_rejected_request_is_retried_once(self):
        fake = FakeRun({"seed": ["rejected-429"]})
        self.assertEqual(run(fake)["status"], "succeeded")
        self.assertEqual(fake.calls[:2], ["seed", "seed"])
        self.assertEqual(fake.executions.count("seed"), 1)

    def test_a_connection_lost_after_the_execution_started_never_starts_a_second_one(self):
        """Finding (0.3-07): with `http.default_retry_predicate`, a ConnectionError while the
        connector waits re-invoked jobs.run and started the step twice, possibly concurrently
        (two ingests, or dbt against itself). The step must fail instead; the controller decides."""
        fake = FakeRun({"ingest": ["lost-after-start"]})
        out = run(fake)
        self.assertEqual(fake.executions.count("ingest"), 1)
        self.assertEqual(out["status"], "failed")

    def test_the_old_default_predicate_ran_the_step_twice(self):
        """Regression record of the finding: the previous definition, replayed in the harness."""
        old = PIPELINE.replace("predicate: ${rejected_before_start}", "predicate: ${http.default_retry_predicate}")
        fake = FakeRun({"ingest": ["lost-after-start"]})
        Harness(old, {RUN: fake}, ENV).run({})
        self.assertEqual(fake.executions.count("ingest"), 2)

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

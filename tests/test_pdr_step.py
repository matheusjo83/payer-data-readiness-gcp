"""Backlog 0.3-03: the `pdr-step` workload contract and the `docker` shim. Offline: a fake upstream
(a Makefile in a temporary directory), a fake docker binary and a fake Cloud Run transport. The
run of the real upstream steps through pdr-step is the local benchmark (doc 06, tools/bench)."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
from pdr_step import contract as C  # noqa: E402
from pdr_step import shim as S  # noqa: E402

MAKEFILE = """\
PY ?= python
seed:
\tmkdir -p data && echo '{"rows": 3}' > data/seed.json
dbt:
\t@echo "dbt build failed" && exit 7
fhir-provider-api-check:
\tdocker kill payer-fhir-gateway; docker start payer-fhir-gateway; echo continued
fhir-api-check:
\t@$(PY) -c "import sys; print(sys.executable)"
"""


@unittest.skipUnless(shutil.which("make"), "make not installed")
class ContractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.up = self.tmp / "upstream"
        self.up.mkdir()
        (self.up / "Makefile").write_text(MAKEFILE)
        subprocess.run(["git", "init", "-q"], cwd=self.up, check=True)
        self.res = self.tmp / "results"
        self.env = dict(os.environ, PATH=f"{ROOT / 'runtime' / 'bin'}:{os.environ['PATH']}",
                        PDR_SHIM_BACKEND="refuse", PDR_SHIM_PYTHON=sys.executable, PDR_INTENT_ID="c1-r1/seed")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def result(self, step):
        return json.loads((self.res / f"{step}.json").read_text())

    def run_step(self, step):
        return C.run_step(step, self.up, self.res, sys.executable, env=self.env)

    def test_success_writes_the_result_file_with_outputs(self):
        self.assertEqual(self.run_step("seed"), C.OK)
        r = self.result("seed")
        self.assertEqual((r["status"], r["exit_code"], r["contract"]), ("succeeded", 0, "pdr-step/1"))
        self.assertIn("seed.json", r["outputs"])
        self.assertEqual(len(r["outputs"]["seed.json"]), 64)
        self.assertIn("duration_s", r)

    def test_outputs_do_not_depend_on_the_wall_clock(self):
        """A file whose mtime reads earlier than the step start (coarse kernel clock) is still an
        output; an untouched pre-existing file is not."""
        data = self.tmp / "data"
        data.mkdir()
        (data / "old.json").write_text("{}")
        (data / "rewritten.json").write_text("{}")
        before = C._stat_snapshot(data)
        (data / "new.json").write_text('{"a": 1}')
        os.utime(data / "new.json", (1, 1))  # mtime in 1970
        (data / "rewritten.json").write_text('{"b": 2}')
        os.utime(data / "rewritten.json", (1, 1))
        self.assertEqual(sorted(C._outputs(data, before)), ["new.json", "rewritten.json"])

    def test_upstream_failure_is_exit_1_with_the_upstream_code(self):
        self.assertEqual(self.run_step("dbt"), C.FAILED)
        r = self.result("dbt")
        self.assertEqual((r["status"], r["upstream_exit_code"]), ("failed", 2))  # make reports 2
        self.assertIn("dbt build failed", (self.res / "dbt.log").read_text())

    def test_unknown_step_is_refused_not_skipped(self):
        self.assertEqual(self.run_step("drop-everything"), C.REFUSED)
        self.assertEqual(self.result("drop-everything")["status"], "refused")

    def test_missing_upstream_is_a_contract_error(self):
        self.assertEqual(C.run_step("seed", self.tmp / "nowhere", self.res, sys.executable), C.CONTRACT)

    def test_a_refused_docker_call_refuses_the_step_even_if_upstream_ignores_it(self):
        """The Makefile line ignores the docker exit codes (`;`) and ends with 0: the step is still
        recorded as refused, because the shim's refusal is in its output."""
        self.assertEqual(self.run_step("provider-api-check"), C.REFUSED)
        r = self.result("provider-api-check")
        self.assertIn("pdr-shim: refused", r["reason"])

    def test_the_python_of_the_contract_is_passed_to_upstream(self):
        self.assertEqual(self.run_step("api-check"), C.OK)
        self.assertIn(sys.executable, (self.res / "api-check.log").read_text())

    def test_no_step_starts_after_the_stop_new_activities_deadline(self):
        """Fifth brief §4: the cap's T1 stops new activity whatever the lease says; a step before
        T1 runs; a malformed or zone-less cut-off refuses (never ignored)."""
        import datetime as dt
        past = (dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        future = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)).isoformat()
        self.env["PDR_STOP_NEW_AFTER"] = past
        self.assertEqual(self.run_step("seed"), C.PAST_CUTOFF)
        r = self.result("seed")
        self.assertEqual(r["status"], "past-cutoff")
        self.assertNotIn("outputs", r)
        self.assertFalse((self.res / "seed.log").exists())
        for bad in ("tomorrow", "2026-12-11T20:00:00"):
            self.env["PDR_STOP_NEW_AFTER"] = bad
            self.assertEqual(self.run_step("seed"), C.PAST_CUTOFF, bad)
        self.env["PDR_STOP_NEW_AFTER"] = future
        self.assertEqual(self.run_step("seed"), C.OK)

    def test_the_intent_id_is_recorded(self):
        self.run_step("seed")
        self.assertEqual(self.result("seed")["intent_id"], "c1-r1/seed")

    def test_an_image_export_without_git_takes_the_sha_from_the_build_file(self):
        """0.3-06: the pipeline image holds a `git archive` export (no .git); the build writes the
        SHA to .upstream-sha."""
        shutil.rmtree(self.up / ".git")
        (self.up / ".upstream-sha").write_text("659ffa0de138ac3d9293a1387317a6646c96acaa\n")
        self.run_step("seed")
        self.assertEqual(self.result("seed")["upstream_sha"], "659ffa0de138ac3d9293a1387317a6646c96acaa")

    def test_an_image_without_git_does_not_crash(self):
        """Found running the pipeline image (A-09): no `git` binary at all, not just no .git."""
        (self.up / ".upstream-sha").write_text("659ffa0de138ac3d9293a1387317a6646c96acaa\n")

        def runner(argv, **kw):
            if argv[0] == "git":
                raise FileNotFoundError(2, "No such file or directory", "git")
            return subprocess.run(argv, **kw)
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=self.env, runner=runner), C.OK)
        self.assertEqual(self.result("seed")["upstream_sha"], "659ffa0de138ac3d9293a1387317a6646c96acaa")

    def test_each_image_role_runs_only_its_steps(self):
        """A-09 §6.4: Synthea (data generation) runs only in the generator image; the runtime
        image refuses it, and the generator refuses every other step."""
        self.env["PDR_IMAGE_ROLE"] = "runtime"
        self.assertEqual(self.run_step("synthea"), C.REFUSED)
        self.assertIn("generator image", self.result("synthea")["reason"])
        self.assertEqual(self.run_step("seed"), C.OK)
        self.env["PDR_IMAGE_ROLE"] = "generator"
        self.assertEqual(self.run_step("seed"), C.REFUSED)
        self.env["PDR_IMAGE_ROLE"] = "other"
        self.assertEqual(self.run_step("seed"), C.REFUSED)

    # --- step claims (fifth brief §8): duplicate executions after a connector retry -------------
    def counting_runner(self):
        calls = []

        def run(argv, **kw):
            if argv[0] == "make":
                calls.append(argv)
            return subprocess.run(argv, **kw)
        return run, calls

    def test_a_second_execution_of_the_same_intent_runs_nothing(self):
        from pdr_step.claim import FileClaims
        claims = FileClaims(self.tmp / "claims")
        run, calls = self.counting_runner()
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=self.env, runner=run, claims=claims), C.OK)
        env2 = dict(self.env, PDR_EXECUTION_ID="exec-2")
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=env2, runner=run, claims=claims),
                         C.DUPLICATE)
        self.assertEqual(len(calls), 1)
        dup = json.loads((self.res / "seed.duplicate-exec-2.json").read_text())
        self.assertEqual((dup["status"], dup["claim"]["status"]), ("duplicate", "succeeded"))
        self.assertEqual(self.result("seed")["status"], "succeeded")  # the winner's result is intact

    def test_two_simultaneous_executions_one_runs(self):
        import threading
        from pdr_step.claim import FileClaims
        claims = FileClaims(self.tmp / "claims")
        run, calls = self.counting_runner()
        codes, barrier = [], threading.Barrier(2)

        def go(i):
            barrier.wait()
            codes.append(C.run_step("seed", self.up, self.tmp / f"res{i}", sys.executable,
                                    env=dict(self.env, PDR_EXECUTION_ID=f"exec-{i}"), runner=run, claims=claims))
        th = [threading.Thread(target=go, args=(i,)) for i in range(2)]
        [t.start() for t in th]
        [t.join() for t in th]
        self.assertEqual(sorted(codes), [C.OK, C.DUPLICATE])
        self.assertEqual(len(calls), 1)

    def test_an_interrupted_claim_is_never_taken_over(self):
        from pdr_step.claim import FileClaims
        claims = FileClaims(self.tmp / "claims")
        claims.claim("c1-r1/seed", {"status": "running", "execution": "exec-dead"})
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=dict(self.env, PDR_EXECUTION_ID="e2"),
                                    claims=claims), C.DUPLICATE)
        self.assertIn("needs_reconciliation", json.loads((self.res / "seed.duplicate-e2.json").read_text())["reason"])

    def test_claims_over_the_lease_store_protocol(self):
        sys.path[:0] = [str(ROOT / "lifecycle"), str(ROOT / "tests")]
        from test_lease import MemoryStore
        from pdr_step.claim import StoreClaims
        store = MemoryStore()
        claims = StoreClaims(store)
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=self.env, claims=claims), C.OK)
        self.assertEqual(C.run_step("seed", self.up, self.res, sys.executable, env=self.env, claims=StoreClaims(store)),
                         C.DUPLICATE)
        body, _gen = store.get("claims/c1-r1__seed.json")
        self.assertEqual(json.loads(body)["status"], "succeeded")

    def test_result_files_are_replaced_atomically(self):
        self.run_step("seed")
        self.assertEqual([p.name for p in self.res.glob(".*.tmp")], [])


class FakeDocker:
    def __init__(self, code=0):
        self.calls, self.code = [], code

    def __call__(self, args):
        self.calls.append(args)
        return subprocess.CompletedProcess(args, self.code)


class ShimTest(unittest.TestCase):
    MAP = {"payer-fhir-gateway": "pdrbench-fhir-gateway"}

    def call(self, argv, backend):
        err = io.StringIO()
        with redirect_stderr(err):
            code = S.main(argv, env={}, backend=backend)
        return code, err.getvalue()

    def test_mapped_kill_and_start_reach_only_the_mapped_container(self):
        d = FakeDocker()
        be = S.LocalBackend(self.MAP, "/usr/bin/docker", runner=d)
        self.assertEqual(self.call(["kill", "payer-fhir-gateway"], be)[0], 0)
        self.assertEqual(self.call(["start", "payer-fhir-gateway"], be)[0], 0)
        self.assertEqual(d.calls, [["/usr/bin/docker", "kill", "pdrbench-fhir-gateway"],
                                   ["/usr/bin/docker", "start", "pdrbench-fhir-gateway"]])

    def test_an_unmapped_name_never_reaches_docker(self):
        """Finding (benchmark, 2026-12-11): upstream hard-codes `payer-fhir-gateway`; on a machine
        where another stack uses that name, the call would hit the wrong container."""
        d = FakeDocker()
        code, err = self.call(["start", "payer-fhir-server"], S.LocalBackend(self.MAP, "/usr/bin/docker", runner=d))
        self.assertEqual((code, d.calls), (S.REFUSED, []))
        self.assertIn("pdr-shim: refused", err)

    def test_everything_else_is_refused(self):
        d = FakeDocker()
        be = S.LocalBackend(self.MAP, "/usr/bin/docker", runner=d)
        for argv in (["compose", "up", "-d"], ["exec", "payer-fhir-gateway", "sh"], ["rm", "-f", "x"],
                     ["kill", "-s", "TERM", "payer-fhir-gateway"], ["kill"], []):
            with self.subTest(argv=argv):
                self.assertEqual(self.call(argv, be)[0], S.REFUSED)
        self.assertEqual(d.calls, [])

    def test_default_backend_refuses(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(S.main(["kill", "payer-fhir-gateway"], env={}), S.REFUSED)

    def test_docker_failure_is_passed_through(self):
        be = S.LocalBackend(self.MAP, "/usr/bin/docker", runner=FakeDocker(1))
        self.assertEqual(self.call(["kill", "payer-fhir-gateway"], be)[0], 1)

    def test_cloud_run_backend_request_shapes(self):
        sent = []

        def transport(method, url, headers, body):
            sent.append((method, url, headers["Authorization"], json.loads(body)))
            return 200, {}, b"{}"

        be = S.CloudRunBackend({"payer-fhir-gateway": "pdr-fhir-gateway"}, "pdr-campaign-test", "us-central1",
                               transport, lambda: "tok")
        self.assertEqual(self.call(["kill", "payer-fhir-gateway"], be)[0], 0)
        self.assertEqual(self.call(["restart", "payer-fhir-gateway"], be)[0], 0)
        self.assertEqual([s[3]["scaling"]["manualInstanceCount"] for s in sent], [0, 0, 1])
        for method, url, auth, _ in sent:
            self.assertEqual((method, auth), ("PATCH", "Bearer tok"))
            self.assertTrue(url.endswith("/projects/pdr-campaign-test/locations/us-central1/services/pdr-fhir-gateway"
                                         "?updateMask=scaling"))

    def test_cloud_run_error_is_a_failure_not_success(self):
        be = S.CloudRunBackend({"payer-fhir-gateway": "s"}, "p", "r", lambda *a: (403, {}, b""), lambda: "t")
        self.assertEqual(self.call(["start", "payer-fhir-gateway"], be)[0], 1)

    def test_cloud_run_verify_waits_for_the_operation_and_reads_back(self):
        """ADR 0014 prototype (proposed): verify=True."""
        state = {"count": 1, "polls": 0}

        def transport(method, url, headers, body):
            if method == "PATCH":
                state["want"] = json.loads(body)["scaling"]["manualInstanceCount"]
                return 200, {}, json.dumps({"name": "projects/p/locations/r/operations/op1"}).encode()
            if "/operations/" in url:
                state["polls"] += 1
                done = state["polls"] % 2 == 0
                if done:
                    state["count"] = state["want"]
                return 200, {}, json.dumps({"done": done}).encode()
            return 200, {}, json.dumps({"scaling": {"manualInstanceCount": state["count"]}}).encode()

        be = S.CloudRunBackend({"hapi": "pdr-hapi"}, "p", "r", transport, lambda: "t", verify=True, sleep=lambda s: None)
        self.assertEqual(self.call(["stop", "hapi"], be)[0], 0)
        self.assertEqual(state["count"], 0)

    def test_cloud_run_verify_fails_on_mismatch_missing_operation_or_timeout(self):
        def mismatch(method, url, headers, body):
            if method == "PATCH":
                return 200, {}, b'{"name": "op"}'
            if url.endswith("/op"):
                return 200, {}, b'{"done": true}'
            return 200, {}, b'{"scaling": {"manualInstanceCount": 1}}'

        def no_op(method, url, headers, body):
            return 200, {}, b"{}"

        def never_done(method, url, headers, body):
            return 200, {}, b'{"name": "op", "done": false}'

        for t in (mismatch, no_op, never_done):
            with self.subTest(t=t.__name__):
                be = S.CloudRunBackend({"hapi": "pdr-hapi"}, "p", "r", t, lambda: "t", verify=True,
                                       sleep=lambda s: None, timeout_s=9)
                self.assertEqual(self.call(["stop", "hapi"], be)[0], 1)

    def test_profile_selects_verification_and_unknown_is_refused(self):
        env = {"PDR_SHIM_BACKEND": "cloudrun", "PDR_SHIM_MAP": '{"hapi": "pdr-hapi"}', "PDR_PROJECT": "p", "PDR_REGION": "r"}
        self.assertFalse(S.backend_from_env(env).run.verify)
        self.assertTrue(S.backend_from_env(dict(env, PDR_SHIM_PROFILE="s03")).run.verify)
        with self.assertRaises(S.Refused):
            S.backend_from_env(dict(env, PDR_SHIM_PROFILE="fast"))

    # --- Cloud SQL adapter for failure checks 6-7 (S-03, fifth brief §7), request shapes mocked ---
    class FakeSql:
        def __init__(self, polls_until_done=2, final=None, first=200, instance=None, transient=0):
            self.calls, self.polls, self.final, self.first = [], polls_until_done, final or {"status": "DONE"}, first
            self.instance, self.transient, self.policy = instance, transient, None

        def __call__(self, method, url, headers, body):
            self.calls.append((method, url, json.loads(body) if body else None))
            if method in ("PATCH", "POST"):
                if body:
                    self.policy = json.loads(body)["settings"]["activationPolicy"]
                return self.first, {}, json.dumps({"name": "op-1"}).encode()
            if "/instances/" in url:  # post-condition read of the instance
                doc = self.instance or {"state": "RUNNABLE", "settings": {"activationPolicy": self.policy or "ALWAYS"}}
                return 200, {}, json.dumps(doc).encode()
            if self.transient:
                self.transient -= 1
                return 503, {}, b""
            self.polls -= 1
            return 200, {}, json.dumps(self.final if self.polls <= 0 else {"status": "RUNNING"}).encode()

    def sql(self, fake, **kw):
        return S.CloudSqlBackend({"payer-legacy-db": "pdr-legacy"}, "p", fake, lambda: "t", sleep=lambda s: None, **kw)

    def test_cloud_sql_stop_and_start_set_the_activation_policy_and_wait(self):
        f = self.FakeSql()
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(f))[0], 0)
        self.assertEqual(f.calls[0], ("PATCH", "https://sqladmin.googleapis.com/v1/projects/p/instances/pdr-legacy",
                                      {"settings": {"activationPolicy": "NEVER"}}))
        self.assertEqual([c[0] for c in f.calls[1:3]], ["GET", "GET"])  # polled until DONE
        self.assertTrue(f.calls[3][1].endswith("/instances/pdr-legacy"))  # then the post-condition read
        f2 = self.FakeSql()
        self.call(["start", "payer-legacy-db"], self.sql(f2))
        self.assertEqual(f2.calls[0][2], {"settings": {"activationPolicy": "ALWAYS"}})

    def test_cloud_sql_failures_never_report_done(self):
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(self.FakeSql(first=403)))[0], 1)
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(self.FakeSql(final={"status": "DONE", "error": {"errors": [1]}})))[0], 1)
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(self.FakeSql(polls_until_done=10**6), timeout_s=10, poll_s=5))[0], 1)

    def test_cloud_sql_success_needs_the_observed_state(self):
        """A-09 §9: DONE is not enough; the instance must show the requested policy (stop/start) or
        RUNNABLE (restart). Transient 5xx while polling are retried; nothing here touches Cloud SQL."""
        ok = self.FakeSql(transient=2)
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(ok))[0], 0)
        wrong = self.FakeSql(instance={"state": "RUNNABLE", "settings": {"activationPolicy": "ALWAYS"}})
        self.assertEqual(self.call(["stop", "payer-legacy-db"], self.sql(wrong))[0], 1)
        bad_restart = self.FakeSql(instance={"state": "MAINTENANCE", "settings": {"activationPolicy": "ALWAYS"}})
        self.assertEqual(self.call(["restart", "payer-legacy-db"], self.sql(bad_restart))[0], 1)
        good_restart = self.FakeSql()
        self.assertEqual(self.call(["restart", "payer-legacy-db"], self.sql(good_restart))[0], 0)
        self.assertEqual(good_restart.calls[0][0:2], ("POST", "https://sqladmin.googleapis.com/v1/projects/p/instances/pdr-legacy/restart"))
        unreadable = self.FakeSql(instance={"error": "x"})
        self.assertEqual(self.call(["start", "payer-legacy-db"], self.sql(unreadable))[0], 1)

    def test_routing_sends_each_name_to_its_platform(self):
        seen = []
        be = S.RoutingBackend({"payer-fhir-gateway": "run:gw", "payer-legacy-db": "sql:pdr-legacy"},
                              lambda m: (lambda v, n: seen.append(("run", m[n], v)) or 0),
                              lambda m: (lambda v, n: seen.append(("sql", m[n], v)) or 0))
        self.call(["kill", "payer-fhir-gateway"], be)
        self.call(["stop", "payer-legacy-db"], be)
        code, err = self.call(["network", "disconnect"], be)  # checks 10-11 stay refused
        self.assertEqual(seen, [("run", "gw", "kill"), ("sql", "pdr-legacy", "stop")])
        self.assertEqual(code, S.REFUSED)

    def test_the_wrapper_runs_the_shim(self):
        r = subprocess.run([str(ROOT / "runtime" / "bin" / "docker"), "compose", "up"], capture_output=True, text=True,
                           env=dict(os.environ, PDR_SHIM_PYTHON=sys.executable))
        self.assertEqual(r.returncode, S.REFUSED)
        self.assertIn("pdr-shim: refused", r.stderr)


if __name__ == "__main__":
    unittest.main()


class AbandonedClaims(unittest.TestCase):
    """A-09 §10: explicit, audited release of a claim left running; never an automatic takeover."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / "tests"))
        from test_lease import MemoryStore
        from pdr_step.claim import StoreClaims
        import datetime as dt
        self.dt = dt
        self.store = MemoryStore()
        self.claims = StoreClaims(self.store)
        self.t0 = dt.datetime(2026, 12, 11, 12, 0, tzinfo=dt.UTC)
        self.claims.claim("c1-r1/seed", {"intent_id": "c1-r1/seed", "status": "running", "execution": "x1",
                                         "claimed_at": "2026-12-11T12:00:00Z"})
        self.gen = self.store.get(self.claims._key("c1-r1/seed"))[1]
        self.ok = dict(observed_generation=self.gen, max_runtime_s=3600, operator="owner", reason="execution x1 dead",
                       audit_ref="WORK_LOG 2026-12-11")

    def later(self, h):
        return self.t0 + self.dt.timedelta(hours=h)

    def test_refusals(self):
        from pdr_step.claim import ClaimRefused, abandon
        for change in ({"operator": ""}, {"reason": " "}, {"audit_ref": None}, {"observed_generation": "999"}):
            with self.subTest(change=change), self.assertRaises(ClaimRefused):
                abandon(self.claims, "c1-r1/seed", now=self.later(2), **{**self.ok, **change})
        with self.assertRaises(ClaimRefused):  # may still be alive
            abandon(self.claims, "c1-r1/seed", now=self.later(0.5), **self.ok)
        with self.assertRaises(ClaimRefused):
            abandon(self.claims, "c1-r1/other", now=self.later(2), **self.ok)

    def test_abandon_is_conditional_and_blocks_the_late_finish(self):
        from pdr_lifecycle.lease import PreconditionFailed
        from pdr_step.claim import ABANDONED, ClaimRefused, abandon
        out = abandon(self.claims, "c1-r1/seed", now=self.later(2), **self.ok)
        self.assertEqual(out["status"], ABANDONED)
        self.assertEqual(out["retry_intent"], "c1-r1/seed/retry-1")
        with self.assertRaises(PreconditionFailed):  # the original execution comes back late
            self.claims.finish("c1-r1/seed", {"status": "succeeded"})
        with self.assertRaises(ClaimRefused):  # second operator, same inspected generation
            abandon(self.claims, "c1-r1/seed", now=self.later(2), **self.ok)
        # the old intent stays closed: a new execution of it is a duplicate and runs nothing
        from pdr_step.claim import DUPLICATE
        self.assertEqual(self.claims.claim("c1-r1/seed", {"status": "running"})[0], DUPLICATE)

    def test_a_finished_claim_cannot_be_abandoned(self):
        from pdr_step.claim import ClaimRefused, abandon
        self.claims.finish("c1-r1/seed", {"intent_id": "c1-r1/seed", "status": "succeeded",
                                         "claimed_at": "2026-12-11T12:00:00Z"})
        gen = self.store.get(self.claims._key("c1-r1/seed"))[1]
        with self.assertRaises(ClaimRefused):
            abandon(self.claims, "c1-r1/seed", now=self.later(2), **{**self.ok, "observed_generation": gen})

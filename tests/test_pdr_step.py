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

    def test_the_intent_id_is_recorded(self):
        self.run_step("seed")
        self.assertEqual(self.result("seed")["intent_id"], "c1-r1/seed")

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

    def test_the_wrapper_runs_the_shim(self):
        r = subprocess.run([str(ROOT / "runtime" / "bin" / "docker"), "compose", "up"], capture_output=True, text=True,
                           env=dict(os.environ, PDR_SHIM_PYTHON=sys.executable))
        self.assertEqual(r.returncode, S.REFUSED)
        self.assertIn("pdr-shim: refused", r.stderr)


if __name__ == "__main__":
    unittest.main()

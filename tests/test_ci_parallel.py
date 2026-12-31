"""CI-PAR (doc 106): the parallel runner never gives a smaller suite or hides a failure, and `check.sh` never takes a broken copy for a
detected mutation. pdr: security-relevant

The suites here are synthetic and run in real processes. Terraform is a small script that stands in for the real one: no download.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.ci import run_tests as RT  # noqa: E402

SERIAL = "python -m unittest discover -s tests -v"
PARALLEL = "python tools/ci/run_tests.py"
STEP = "      - name: Unit tests (lease, cleanup, watchdog, IAM, WIF, cost, checks)\n        run: "


class _Good(unittest.TestCase):
    def a(self):
        pass

    def b(self):
        pass


class _Bad(unittest.TestCase):
    def fails(self):
        self.fail("a reason")

    def raises(self):
        raise ValueError("a reason")

    def one_subtest(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertNotEqual(i, 1, "a reason")

    def failed_subtest_then_skip(self):
        with self.subTest():
            self.fail("a reason")
        self.skipTest("later")

    @unittest.expectedFailure
    def unexpected(self):
        pass

    def exits(self):
        sys.exit(0)

    def dies(self):
        os._exit(0)

    def killed(self):
        os.kill(os.getpid(), 9)


class _BadClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise ValueError("a reason")

    def a(self):
        pass


class _BadEnd(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        raise ValueError("a reason")

    def a(self):
        pass


class _Neutral(unittest.TestCase):
    @unittest.skip("no reason")
    def skipped(self):
        pass

    @unittest.expectedFailure
    def expected(self):
        self.fail("x")


class _SkippedClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raise unittest.SkipTest("not here")

    def a(self):
        pass

    def b(self):
        pass


def go(*tests, jobs=3) -> tuple[bool, str]:
    out = io.StringIO()
    return RT.run(list(tests), jobs, out), out.getvalue()


class Runner(unittest.TestCase):
    GOOD = staticmethod(lambda: [_Good("a"), _Good("b"), _Neutral("skipped"), _Neutral("expected")])

    def test_01_a_good_suite(self):
        for jobs in (1, 2, 8):
            ok, out = go(*self.GOOD(), jobs=jobs)
            self.assertTrue(ok, out)
            self.assertIn("Ran 4 of 4 discovered tests", out)
            self.assertIn("ok=2, skipped=1, expected failure=1", out)
            self.assertIn("_Neutral.skipped ... skipped: no reason", out)

    def test_02_every_kind_of_failure(self):
        for name in ("fails", "raises", "one_subtest", "failed_subtest_then_skip", "unexpected", "exits"):
            with self.subTest(name):
                ok, out = go(*self.GOOD(), _Bad(name))
                self.assertFalse(ok)
                self.assertIn(f"_Bad.{name}", out)
                self.assertTrue("a reason" in out or name in ("unexpected", "exits"), out)
                self.assertTrue(out.endswith("FAILED\n"))
        for t in (_BadClass("a"), _BadEnd("a")):
            ok, out = go(*self.GOOD(), t)
            self.assertFalse(ok, out)
            self.assertIn("a reason", out)

    def test_03_a_process_that_ends_is_a_failure_even_with_exit_zero(self):
        for name in ("dies", "killed"):
            for jobs in (1, 3):
                with self.subTest(name, jobs=jobs):
                    ok, out = go(_Bad(name), *self.GOOD(), jobs=jobs)
                    self.assertFalse(ok)
                    self.assertRegex(out, r"a process ended \(exit -?\d+\) while running \S+_Bad." + name)
                    self.assertIn(f"not reported exactly once (0): {__name__}._Bad.{name}", out)

    def test_04_a_class_skipped_as_a_whole_is_accounted_for(self):
        ok, out = go(_SkippedClass("a"), _SkippedClass("b"), _Good("a"))
        self.assertTrue(ok, out)
        self.assertIn("ok=1, skipped=2", out)

    def test_05_lost_repeated_or_foreign_results(self):
        tests = [_Good("a"), _Good("b")]
        name = [t.id() for t in tests]
        rep = lambda g, ids: (g, {"seen": {i: ("ok", []) for i in ids}, "ids": {i: name[i] for i in ids}, "loose": [], "out": "", "seconds": 0})  # noqa: E731
        judge = lambda reports, lost=(), ts=tests: RT.account(ts, reports, list(lost), 0, lambda s: None)  # noqa: E731
        self.assertTrue(judge([rep([0, 1], [0, 1])]))
        for reports in ([rep([0, 1], [0])], [rep([0, 1], [0, 1]), rep([0, 1], [1])], [rep([0], [0, 1])], []):
            self.assertFalse(judge(reports))
        other = rep([0, 1], [0, 1])
        other[1]["ids"][1] = "another.test"
        self.assertFalse(judge([other]))
        self.assertFalse(judge([rep([0, 1], [0, 1])], lost=[([1], 1)]))

    def test_06_nothing_discovered_or_not_importable(self):
        self.assertFalse(go()[0])
        self.assertFalse(go(*RT.flat(unittest.TestLoader().loadTestsFromName("test_that_does_not_exist")))[0])

    def test_07_the_same_test_discovered_twice_runs_twice(self):
        ok, out = go(_Good("a"), _Neutral("expected"), _Good("a"))
        self.assertTrue(ok, out)
        self.assertIn("Ran 3 of 3", out)

    def test_08_groups_are_a_partition_and_the_order_list_leaves_nothing_out(self):
        tests = [*self.GOOD(), _Good("a")]
        with mock.patch.object(RT, "SLOW_FIRST", (f"{__name__}._Neutral",)):
            g = RT.group(tests)
        self.assertEqual(g, [[2, 3], [0, 1], [4]])

    def test_09_same_discovery_as_unittest(self):
        """In new processes, because this one has already changed what a second discovery would find."""
        plain = "import unittest\nfrom tools.ci.run_tests import flat\nprint(*sorted(t.id() for t in flat(unittest.TestLoader().discover('tests'))), sep='\\n')"
        ours = "from tools.ci.run_tests import discover\nprint(*sorted(t.id() for t in discover()), sep='\\n')"
        a, b = (subprocess.run([sys.executable, "-B", "-c", c], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines() for c in (plain, ours))
        self.assertEqual(a, b)
        self.assertGreater(len(a), 2000)
        self.assertFalse([x for x in a if "_FailedTest" in x])

    def test_10_no_way_to_leave_tests_out(self):
        src = (ROOT / "tools/ci/run_tests.py").read_text()
        self.assertEqual(re.findall(r'add_argument\("([^"]+)"', src), ["--jobs"])
        self.assertNotIn("os.environ", src)
        self.assertNotIn("getenv", src)

    def test_11_the_exit_code(self):
        for result, code in ((True, 0), (False, 1)):
            with mock.patch.object(RT, "run", return_value=result), mock.patch.object(RT, "discover", return_value=[]), mock.patch.object(RT.os, "chdir"):
                self.assertEqual(RT.main(["--jobs", "1"]), code)


class Workflow(unittest.TestCase):
    """The step may run the suite in one process or in several; both run all of it, and nothing else is accepted."""

    def test_01_the_step(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertEqual(ci.count(STEP), 1)
        self.assertIn(ci.split(STEP)[1].split("\n", 1)[0], (SERIAL, PARALLEL))
        self.assertNotRegex(ci, r"\bpaths(-ignore)?:|continue-on-error")


FAKE = r"""#!/usr/bin/env bash
# stands in for terraform: `test` fails when the guardrail text is gone
case "$1" in
  init) [[ -e "$FAKE_STATE/no-init" && "$PWD" == *"$(cat "$FAKE_STATE/no-init")"* ]] && exit 1
        mkdir -p .terraform/providers/x; exit 0 ;;
  test) [[ -e "$FAKE_STATE/crash" && "$PWD" == */0/infra/* ]] && { echo "Error: something else"; exit 1; }
        [[ -e "$FAKE_STATE/baseline" && "$PWD" == */baseline/* ]] && { echo "Failure! 0 passed, 1 failed."; exit 1; }
        [[ -e "$FAKE_STATE/blind" ]] && { echo "Success! 1 passed, 0 failed."; exit 0; }
        if diff -r -x .terraform "$FAKE_STATE/clean" ../../../terraform >/dev/null; then echo "Success! 1 passed, 0 failed."; else echo "Failure! 0 passed, 1 failed."; exit 1; fi ;;
  validate) [[ -e "$FAKE_STATE/invalid" && "$PWD" == */modules/wif ]] && exit 1; exit 0 ;;
esac
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("xargs"), "needs bash")
class TerraformCheck(unittest.TestCase):
    def setUp(self):
        d = Path(tempfile.mkdtemp(prefix="pdr-tfcheck-"))
        self.addCleanup(shutil.rmtree, d, True)
        self.root, self.state = d / "repo", d / "state"
        (self.root / "tools/terraform").mkdir(parents=True)
        shutil.copy(ROOT / "tools/terraform/check.sh", self.root / "tools/terraform/check.sh")
        ignore = shutil.ignore_patterns(".terraform")
        shutil.copytree(ROOT / "infra/terraform", self.root / "infra/terraform", ignore=ignore)
        shutil.copytree(ROOT / "infra/terraform", self.state / "clean", ignore=ignore)
        for n, text in (("terraform", FAKE), ("tflint", "#!/bin/sh\n")):
            f = self.root / ".tools/bin" / n
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
            f.chmod(0o755)

    def check(self, state: str = "", text: str = "") -> tuple[int, str]:
        if state:
            (self.state / state).write_text(text)
        r = subprocess.run(["bash", str(self.root / "tools/terraform/check.sh"), "--mutations"], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PDR_CHECKOV="separate", PDR_TF_JOBS="4", FAKE_STATE=str(self.state)))
        return r.returncode, r.stdout + r.stderr

    def test_01_all_detected_after_a_passing_baseline(self):
        rc, out = self.check()
        self.assertEqual((rc, out.count("\ndetected: ")), (0, 8), out)
        self.assertLess(out.index("baseline: the unchanged copy passes"), out.index("detected: "))
        self.assertIn("terraform checks: OK", out)

    def test_02_what_must_fail(self):
        for state, text, says in (("baseline", "", "the unchanged copy does not pass"), ("blind", "", "NOT DETECTED"), ("crash", "", "the test did not run"),
                                  ("no-init", "/3/infra/", "the test did not run"), ("no-init", "/baseline/", "the unchanged copy does not pass"),
                                  ("invalid", "", "validate failed"), ("no-init", "/modules/iam", "validate failed")):
            with self.subTest(state=state, text=text):
                rc, out = self.check(state, text)
                (self.state / state).unlink()
                self.assertNotEqual(rc, 0, out)
                self.assertIn(says, out)
                if state == "crash":
                    self.assertRegex(out, r"did not run \(exit [1-9]\d*\)")
                    self.assertIn("-- end of its log:\nError: something else", out)
                self.assertNotIn("terraform checks: OK", out)

    def test_03_a_mutation_that_no_longer_applies(self):
        for d in (self.root / "infra/terraform", self.state / "clean"):
            f = d / "modules/run-service/main.tf"
            f.write_text(f.read_text().replace("max_instance_count = 1", "max_instance_count = 2"))
        rc, out = self.check()
        self.assertNotEqual(rc, 0)
        self.assertIn("mutation did not apply: API scaling above one instance", out)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(loader.loadTestsFromTestCase(c) for c in (Runner, Workflow, TerraformCheck))


if __name__ == "__main__":
    unittest.main()

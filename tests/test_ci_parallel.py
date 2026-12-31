"""CI-PAR (doc 106): the parallel runner never gives a smaller suite or hides a failure, and `check.sh` never takes a broken copy for a
detected mutation. pdr: security-relevant

The suites here are synthetic and run in real processes. Terraform is a small script that stands in for the real one: no download.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.ci import run_tests as RT  # noqa: E402

_spec = importlib.util.spec_from_file_location("accounted", ROOT / "tools/terraform/accounted.py")
TA = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(TA)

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
# stands in for terraform: `test` answers as `terraform test -json`, and fails the right test when the guardrail text is gone
case "$1" in
  init) [[ -e "$FAKE_STATE/no-init" && "$PWD" == *"$(cat "$FAKE_STATE/no-init")"* ]] && exit 1
        mkdir -p .terraform/providers/x; exit 0 ;;
  test) exec python3 "$FAKE_STATE/answer.py" ;;
  validate) [[ -e "$FAKE_STATE/invalid" && "$PWD" == */modules/wif ]] && exit 1; exit 0 ;;
esac
"""

# FAKE_STATE/how: {"where": part of the folder, "how": what goes wrong, "run": which test}
ANSWER = r"""
import json, os, re, signal, sys
from pathlib import Path
state, here = Path(os.environ["FAKE_STATE"]), Path.cwd()
root = here.name
how = json.loads((state / "how").read_text()) if (state / "how").exists() else {}
how = how if how and how["where"] in f"{here} " else {}
req = json.loads((state / "required_tests.json").read_text())
files = list(here.glob("tests/*.tftest.hcl"))
names = [n for f in files for n in re.findall(r'(?m)^run "([^"]+)"', f.read_text())]
bad = json.loads((state / "changed.json").read_text()).get(here.parents[3].name, [])  # the number of the copy, where check.sh made the change
if how.get("how") == "blind":
    bad = []
count = {"pass": 0, "fail": 0, "error": 0, "skip": 0}
if how.get("how") == "crash":
    sys.exit("Error: something else")
for n in names:
    status = "fail" if n in bad else "pass"
    if n == how.get("run"):
        if how["how"] == "absent":
            continue
        if how["how"] == "killed":
            sys.stdout.write('{"type": "test_run", "test_')
            sys.stdout.flush()
            os.kill(os.getpid(), signal.SIGKILL)
        status = {"skip": "skip", "error": "error", "wrong": "fail"}.get(how["how"], status)
    count[status] += 1
    print(json.dumps({"@message": n, "type": "test_run", "test_run": {"run": n, "progress": "complete", "status": status}}))
failed = count["fail"] + count["error"]
if how.get("how") != "no-summary":
    print(json.dumps({"@message": f"{'Failure' if failed else 'Success'}! {count['pass']} passed, {failed} failed.", "type": "test_summary",
                      "test_summary": {"passed": count["pass"], "failed": count["fail"], "errored": count["error"], "skipped": count["skip"]}}))
sys.exit(1 if failed else 0)
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("xargs"), "needs bash")
class TerraformCheck(unittest.TestCase):
    """The whole script, with a stand-in for terraform. What each test of the list means alone is in `Accounted`."""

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

        for n in ("accounted.py", "required_tests.json"):
            shutil.copy(ROOT / "tools/terraform" / n, self.root / "tools/terraform" / n)
        shutil.copy(ROOT / "tools/terraform/required_tests.json", self.state)
        self.required = json.loads((ROOT / "tools/terraform/required_tests.json").read_text())
        listed = re.findall(r"^    (\S+/main\.tf) '.*' \"(.*)\"$", (ROOT / "tools/terraform/check.sh").read_text(), re.M)
        (self.state / "answer.py").write_text(ANSWER)
        (self.state / "mutations.json").write_text(json.dumps(listed))
        (self.state / "changed.json").write_text(json.dumps({str(3 * k): self.required["mutations"][n] for k, (_, n) in enumerate(listed)}))

    def check(self, state: str = "", text: str = "") -> tuple[int, str]:
        if state:
            (self.state / state).write_text(text)
        r = subprocess.run(["bash", str(self.root / "tools/terraform/check.sh"), "--mutations"], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PDR_CHECKOV="separate", PDR_TF_JOBS="4", FAKE_STATE=str(self.state)))
        return r.returncode, r.stdout + r.stderr

    def wrong(self, how: str, where: str, run: str = "") -> str:
        rc, out = self.check("how", json.dumps({"how": how, "where": where, "run": run}))
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("terraform checks: OK", out)
        return out

    def test_01_all_detected_after_a_passing_baseline(self):
        rc, out = self.check()
        self.assertEqual((rc, out.count("\ndetected: ")), (0, 8), out)
        self.assertLess(out.index("baseline: the unchanged copy passes"), out.index("detected: "))
        self.assertIn("terraform checks: OK", out)
        self.assertRegex(out, r"required Terraform tests: (\d+) of \1 ran in 15 executions")

    def test_02_what_must_fail(self):
        for state, text, says in (("no-init", "/3/infra/", "did not run as expected"), ("no-init", "/baseline/", "the unchanged copy does not pass"),
                                  ("invalid", "", "validate failed"), ("no-init", "/modules/iam", "validate failed")):
            with self.subTest(state=state, text=text):
                rc, out = self.check(state, text)
                (self.state / state).unlink()
                self.assertNotEqual(rc, 0, out)
                self.assertIn(says, out)
                self.assertNotIn("terraform checks: OK", out)
        self.assertIn("the unchanged copy does not pass", self.wrong("crash", "/baseline/"))
        self.assertIn("NOT DETECTED: job egress to all traffic", self.wrong("blind", "/6/infra/"))

    def test_04_the_execution_that_did_not_finish(self):
        """The case of CI 52867635158: one mutation, without a result. The log is shown, and the check fails."""
        out = self.wrong("crash", "/6/infra/")
        self.assertIn("did not run as expected (exit 1), so nothing was shown: job egress to all traffic", out)
        self.assertIn("Error: something else", out)
        last = self.required["roots"]["campaign"][-1]
        for how in ("killed", "absent"):  # the other states: `Accounted`
            with self.subTest(how=how):
                self.assertIn("so nothing was shown: job egress to all traffic", self.wrong(how, "/6/infra/", last))

    def test_05_terraform_says_success_without_the_tests(self):
        """`terraform test` exits 0 here [M]: only the list of required tests refuses it."""
        f = self.root / "infra/terraform/roots/guardrails/tests/guardrails.tftest.hcl"
        whole = f.read_text()
        for name, text in (("no test in the file", ""), ("one test less", whole[:whole.rindex('\nrun "')])):
            with self.subTest(name):
                f.write_text(text)
                rc, out = self.check()
                self.assertNotEqual(rc, 0, out)
                self.assertIn("NOT ACCOUNTED FOR: guardrails: did not run: " + self.required["roots"]["guardrails"][-1], out)
        f.unlink()
        self.assertNotEqual(self.check()[0], 0)

    def test_06_a_profile_or_a_mutation_less(self):
        profile = self.root / "infra/terraform/profiles/c2-benchmark.tfvars"
        text = profile.read_text()
        profile.unlink()
        rc, out = self.check()
        self.assertNotEqual(rc, 0)
        self.assertIn("NOT ACCOUNTED FOR: no result: campaign@c2-benchmark.tfvars", out)
        profile.write_text(text)
        sh = self.root / "tools/terraform/check.sh"
        sh.write_text("".join(line for line in sh.read_text().splitlines(True) if '"backups on"' not in line))
        # the numbers of the copies change with the list
        (self.state / "changed.json").write_text(json.dumps({str(3 * k): v for k, v in enumerate(v for n, v in self.in_order() if n != "backups on")}))
        rc, out = self.check()
        self.assertNotEqual(rc, 0)
        self.assertIn("NOT ACCOUNTED FOR: no result: mutation@backups on", out)

    def in_order(self):
        return [(n, self.required["mutations"][n]) for _, n in json.loads((self.state / "mutations.json").read_text())]

    def test_03_a_mutation_that_no_longer_applies(self):
        for d in (self.root / "infra/terraform", self.state / "clean"):
            f = d / "modules/run-service/main.tf"
            f.write_text(f.read_text().replace("max_instance_count = 1", "max_instance_count = 2"))
        rc, out = self.check()
        self.assertNotEqual(rc, 0)
        self.assertIn("mutation did not apply: API scaling above one instance", out)


class Accounted(unittest.TestCase):
    REQ = json.loads((ROOT / "tools/terraform/required_tests.json").read_text())

    def folder(self) -> Path:
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        for name, (root, fails) in TA.executions(self.REQ).items():
            (d / f"{name}.json").write_text(self.output(root, fails))
        return d

    def output(self, root, fails, drop="", status="") -> str:
        res = {n: status if n == drop and status else "fail" if n in fails else "pass" for n in self.REQ["roots"][root] if n != drop or status}
        c = Counter(res.values())
        lines = [{"type": "test_run", "test_run": {"run": n, "progress": "complete", "status": s}} for n, s in res.items()]
        # a summary that agrees with what ran: Terraform is content
        lines.append({"type": "test_summary", "test_summary": {"passed": c["pass"], "failed": c["fail"], "errored": c["error"], "skipped": c["skip"]}})
        return "\n".join(map(json.dumps, lines)) + "\n"

    def test_01_the_absence_of_any_required_test_is_refused(self):
        """Each test, in each execution, absent and in each wrong state."""
        d, seen = self.folder(), 0
        self.assertEqual(TA.check_all(d, self.REQ)[0], [])
        for name, (root, fails) in TA.executions(self.REQ).items():
            f = d / f"{name}.json"
            whole = f.read_text()
            for run in self.REQ["roots"][root]:
                for status in ("", "skip", "error", "pending", "pass" if run in fails else "fail"):
                    f.write_text(self.output(root, fails, run, status))
                    self.assertTrue(any(run in x for x in TA.check_all(d, self.REQ)[0]), (name, run, status))
                    seen += 1
            f.unlink()
            self.assertIn(f"no result: {name}", TA.check_all(d, self.REQ)[0])
            f.write_text(whole)
        self.assertEqual(seen, 5 * TA.check_all(d, self.REQ)[1])

    def test_02_output_cut_at_any_line(self):
        d = self.folder()
        f = d / "bootstrap.json"
        lines = f.read_text().splitlines(True)
        for n in range(len(lines)):
            for text in ("".join(lines[:n]), "".join(lines[:n]) + lines[n][:9]):
                f.write_text(text)
                self.assertTrue(TA.check_all(d, self.REQ)[0])

    def test_03_more_than_the_list(self):
        d = self.folder()
        f = d / "bootstrap.json"
        whole = f.read_text()
        for extra in ({"run": "new", "progress": "complete", "status": "pass"}, {"run": self.REQ["roots"]["bootstrap"][0], "progress": "complete", "status": "pass"}):
            f.write_text(json.dumps({"test_run": extra}) + "\n" + whole)
            self.assertTrue(TA.check_all(d, self.REQ)[0])
        f.write_text(whole)
        for odd in (whole + "not json\n", whole + "[]\n", whole + '{"test_summary": {"passed": 0, "failed": 0, "errored": 0, "skipped": 0}}\n'):
            f.write_text(odd)  # every test passed, and the output still says something else
            self.assertEqual(len(TA.check_all(d, self.REQ)[0]), 1)
        f.write_text(whole)
        (d / "other.json").write_text(whole)
        self.assertEqual(TA.check_all(d, self.REQ)[0], ["result that is not in the required list: other"])

    def test_04_the_list_is_the_repository(self):
        """A change of the tests, profiles or mutations needs the same change in the list, in the same review."""
        tf = ROOT / "infra/terraform"
        roots = {p.parents[1].name: re.findall(r'(?m)^run "([^"]+)"', p.read_text()) for p in tf.glob("roots/*/tests/*.tftest.hcl")}
        self.assertEqual({k: sorted(v) for k, v in roots.items()}, {k: sorted(v) for k, v in self.REQ["roots"].items()})
        self.assertEqual({r: len(v) for r, v in self.REQ["roots"].items()}, {r: len(set(v)) for r, v in self.REQ["roots"].items()})
        self.assertEqual(self.REQ["executions"], {"bootstrap": [""], "guardrails": ["", *sorted(p.name for p in tf.glob("profiles/guardrails/*.tfvars"))],
                                                  "campaign": sorted(p.name for p in tf.glob("profiles/*.tfvars"))})
        listed = re.findall(r"^    \S+/main\.tf '.*' \"(.*)\"$", (ROOT / "tools/terraform/check.sh").read_text(), re.M)
        self.assertEqual(sorted(listed), sorted(self.REQ["mutations"]))
        self.assertTrue(all(self.REQ["mutations"].values()))

    def test_05_the_job_cannot_be_skipped(self):
        """GitHub counts a skipped job as a success of the required check."""
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        job = ci.split("\n  terraform:\n")[1].split("\n  checkov:\n")[0]
        self.assertRegex(job, r"(?m)^        run: tools/terraform/check\.sh --mutations$")
        self.assertNotRegex(ci, r"(?m)^\s*(- )?if:|continue-on-error")
        self.assertNotRegex(job, r"(?m)^    needs:|\|\|")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(loader.loadTestsFromTestCase(c) for c in (Runner, Workflow, Accounted, TerraformCheck))


if __name__ == "__main__":
    unittest.main()

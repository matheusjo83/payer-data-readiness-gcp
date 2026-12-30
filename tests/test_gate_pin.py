"""GATE-PIN (doc 80): the anchor covers every file a candidate run loads, and a divergence refuses before any gate code, download or
build, and again in SG4.

The first check is the workflow step itself, taken from the template and run with bash on a copy of the gate. Offline: no Docker, no
registry, no GitHub call.
"""

from __future__ import annotations

import hashlib
import json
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
sys.path.insert(0, str(ROOT / "tests"))

try:
    import yaml  # noqa: E402
except ImportError:
    yaml = None

from test_security_gate_b2 import DriverB2, SG4Modality, codes, entry, ok_comment  # noqa: E402
from test_trust_anchor_gcp import SEQ10, SEQ11, SEQ12, SEQ13, SEQ14, SEQ15, SEQ16, SEQ17, SEQ18, SEQ19, SEQ20, SEQ21, SEQ22, SEQ23, VERIFIER_1_10_0  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import producers as PR  # noqa: E402
from tools.security.gate import runner_trust as RT  # noqa: E402
from tools.security.gate import sg4_approval as SG4  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402

TEMPLATE = ROOT / "infra/github/workflow-templates/candidate-v2.yml"
LIST = "tools/security/gate/bundle.txt"
G = "tools/security/gate/"
MARK = "\nimport pathlib; pathlib.Path('ran').write_text('x')\n"


def steps() -> list[str]:
    """The script of the first step after the checkout in each job, as GitHub gives it to bash."""
    found = re.findall(r"        id: pin\n        run: \|\n((?:          .*\n)+)", TEMPLATE.read_text())
    return ["".join(line[10:] for line in f.splitlines(True)) for f in found]


class Tree(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="pdr-gate-pin-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        for n in {*V.BUNDLE_FILES, *PR.PRODUCERS, LIST, RT.ANCHOR}:
            self.write(n, (TEMPLATE if n == PR.WORKFLOW else ROOT / n).read_bytes())

    def write(self, name: str, data: bytes):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def step(self) -> tuple[int, str]:
        r = subprocess.run(["bash", "-e", "-c", steps()[0]], cwd=self.root, capture_output=True, text=True, timeout=60)
        self.assertFalse((self.root / "ran").exists(), "altered code ran before the refusal")
        return r.returncode, r.stdout + r.stderr

    def refused(self, *words: str):
        rc, out = self.step()
        self.assertNotEqual(rc, 0, out)
        for w in words:
            self.assertIn(w, out)

    def each(self, names, change, *words):
        for n in sorted(names):
            with self.subTest(n):
                p = self.root / n
                data = p.read_bytes()
                change(p, data)
                self.refused(*words, *([n] if n in PR.PRODUCERS else []))
                if p.is_symlink():
                    p.unlink()
                p.write_bytes(data)
        self.assertEqual(self.step()[0], 0)

    def repin(self, sequence=None) -> str:
        """What someone changing the gate would also do: list and anchor recomputed for the altered bundle."""
        a = json.loads((self.root / RT.ANCHOR).read_bytes())
        a["verifier_pin"]["sha256"] = V.bundle_sha256(self.root)
        a["sequence"] = sequence or a["sequence"]
        self.write(RT.ANCHOR, (json.dumps(a, indent=2) + "\n").encode())
        return a["verifier_pin"]["sha256"]


class Coverage(unittest.TestCase):
    def test_01_every_repository_file_a_run_loads_is_pinned(self):
        """Loaded modules plus the ones imported inside functions, against the bundle and the pinned producers."""
        code = ("import sys, json; sys.path.insert(0, sys.argv[1]); import tools.security.gate.candidate_run; "
                "print(json.dumps([m.__file__ for m in list(sys.modules.values()) if getattr(m, '__file__', None)]))")
        r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True, check=True, timeout=60)
        todo = {os.path.relpath(f, ROOT) for f in json.loads(r.stdout) if f.startswith(str(ROOT) + os.sep)}
        seen: set[str] = set()
        while todo:
            f = todo.pop()
            seen.add(f)
            for pkg, names in re.findall(r"^\s*from (tools[.\w]*) import ([\w, ]+)", (ROOT / f).read_text(), re.M):
                base = pkg.replace(".", "/")
                for c in [f"{base}.py", *(f"{base}/{n.split(' as ')[0].strip()}.py" for n in names.split(","))]:
                    if (ROOT / c).is_file() and c not in seen:
                        todo.add(c)
        self.assertEqual(seen - set(V.BUNDLE_FILES), set(PR.PRODUCERS) - {PR.WORKFLOW})
        self.assertEqual(len(PR.PRODUCERS), 18)
        self.assertFalse(set(PR.PRODUCERS) & set(V.BUNDLE_FILES))

    def test_02_the_manifest_is_in_the_bundle_and_the_list_is_the_bundle(self):
        self.assertIn(G + "producers.py", V.BUNDLE_FILES)
        self.assertEqual((ROOT / LIST).read_text(), "\n".join(sorted(V.BUNDLE_FILES)) + "\n")

    def test_03_both_jobs_run_the_same_step(self):
        self.assertEqual(len(steps()), 2)
        self.assertEqual(steps()[0], steps()[1])

    def test_04_this_checkout_is_as_pinned(self):
        """Fails until the owner installs the workflow; the gate refuses too."""
        self.assertEqual(PR.check(ROOT), [])


class FirstCheck(Tree):
    def test_01_the_committed_gate_passes(self):
        rc, out = self.step()
        self.assertEqual((rc, out), (0, "gate: 18 pinned files as the anchor requires\n"))

    def test_02_each_pinned_file_altered(self):
        self.each(PR.PRODUCERS, lambda p, d: p.write_bytes(d + (MARK.encode() if p.suffix == ".py" else b"# x\n")), "producer_divergent")

    def test_03_each_pinned_file_absent(self):
        self.each(PR.PRODUCERS, lambda p, d: p.unlink(), "producer_absent")

    def test_04_each_verifier_file_altered_or_absent(self):
        self.each(V.BUNDLE_FILES, lambda p, d: p.write_bytes(d + MARK.encode()), "verifier_divergent")
        self.each(V.BUNDLE_FILES, lambda p, d: p.unlink())

    def test_05_a_link_is_refused_even_with_the_right_content(self):
        def link(p, d):
            other = self.root / "copy"
            other.write_bytes(d)
            p.unlink()
            p.symlink_to(other)
        self.each(PR.PRODUCERS, link, "producer_divergent")
        gh = self.root / ".github"
        gh.rename(self.root / "elsewhere")
        gh.symlink_to("elsewhere")
        self.refused("producer_divergent", PR.WORKFLOW)

    def test_10_links_to_an_intact_copy_do_not_hide_an_altered_driver(self):
        """Found in review: the manifest followed its own link and checked the copy."""
        shutil.copytree(self.root, self.root / "decoy", ignore=shutil.ignore_patterns("decoy"))
        driver = self.root / G / "candidate_run.py"
        intact = driver.read_bytes()
        for n in sorted({*V.BUNDLE_FILES, LIST}):
            with self.subTest(n):
                p = self.root / n
                data = p.read_bytes()
                p.unlink()
                p.symlink_to(self.root / "decoy" / n)
                self.refused("producer_shadowed", n)
                driver.write_bytes(MARK.encode() + intact)
                self.refused("producer_divergent", G + "candidate_run.py")
                driver.write_bytes(intact)
                p.unlink()
                p.write_bytes(data)
        driver.write_bytes(MARK.encode() + intact)
        for d in ("tools", "tools/security", "tools/security/gate"):  # a whole folder replaced by a link to the intact one
            with self.subTest(d):
                (self.root / d).rename(self.root / "aside")
                (self.root / d).symlink_to(self.root / "decoy" / d)
                self.refused("producer_divergent")
                (self.root / d).unlink()
                (self.root / "aside").rename(self.root / d)

    def test_06_replaced_manifest(self):
        """An altered module with its new hash in the manifest; then the manifest emptied; then dropped from the list."""
        sg3, man = G + "sg3_image.py", G + "producers.py"
        old = (self.root / sg3).read_bytes()
        good = (self.root / man).read_text()
        new = old + MARK.encode()
        self.write(sg3, new)
        forged = good.replace(hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest())
        self.assertNotEqual(forged, good)
        self.write(man, forged.encode())
        self.refused("verifier_divergent")
        self.write(man, b"def check(root, fresh=False):\n    return []\n" + MARK.encode())
        self.refused("verifier_divergent")
        listed = (self.root / LIST).read_text()
        self.write(LIST, listed.replace(man + "\n", "").encode())
        self.refused("verifier_divergent")
        self.write(LIST, b"")
        self.refused("verifier_divergent")
        (self.root / LIST).unlink()
        self.refused()

    def test_07_what_python_would_import_instead(self):
        """Files no hash covers, because they are new, but that would be loaded in place of a pinned or standard module."""
        for n in ("json.py", "fcntl.so", "secrets/__init__.py", "tools/security/gate/sg3_image/__init__.py", "tools/security/gate/trust/x",
                  "tools/security/gate/sg3_image.cpython-312-x86_64-linux-gnu.so", "tools/security/patterns.pyc", "tools/security.pyc",
                  "tools/security/gate/__pycache__/sg3_image.cpython-312.pyc"):
            with self.subTest(n):
                self.write(n, MARK.encode())
                self.refused("producer_shadowed")
                top = self.root / n
                while str(top.parent.relative_to(self.root)) not in (".", "tools", "tools/security", "tools/security/gate"):
                    top = top.parent
                shutil.rmtree(top) if top.is_dir() else top.unlink()
        self.assertEqual(self.step()[0], 0)

    def test_08_earlier_anchor_or_anchor_absent(self):
        for old in (SEQ13, SEQ12, SEQ11, SEQ10):
            self.write(RT.ANCHOR, old)
            self.refused("verifier_divergent")
        (self.root / RT.ANCHOR).unlink()
        self.refused()

    def test_09_whole_gate_back_to_verifier_1_10_0(self):
        """Verifier 1.10.0 had no manifest: with its code and its anchor the step finds nothing to run."""
        names = [n for n in V.BUNDLE_FILES if not n.endswith("producers.py")]
        (self.root / G / "producers.py").unlink()
        self.write(LIST, ("\n".join(names) + "\n").encode())
        with mock.patch.object(V, "BUNDLE_FILES", tuple(names)):
            self.repin(24)
        rc, out = self.step()
        self.assertNotEqual(rc, 0)
        self.assertNotIn("verifier_divergent", out)  # the bundle is consistent: it is the missing manifest that refuses
        self.assertIn("producers.py", out)


@unittest.skipIf(yaml is None, "PyYAML not installed")
class WholeJob(Tree):
    """Every step of both jobs, in order, with GitHub's rule for each `if`: after a refusal no repository code runs, cleanup included."""

    CONDITIONS = {"success()": lambda ok, pin: ok, "always()": lambda ok, pin: True,
                  "always() && steps.pin.outcome == 'success'": lambda ok, pin: pin == "success"}

    def job(self, name: str, checkout: bool = True) -> list[str]:
        """What ran after the pin step."""
        ok, pin, ran = checkout, "skipped", []
        for s in yaml.safe_load(TEMPLATE.read_text())["jobs"][name]["steps"][1:]:
            if not self.CONDITIONS[s.get("if", "success()")](ok, pin):
                continue
            if "uses" in s:
                ran.append(s["uses"].split("@")[0])
                continue
            r = subprocess.run(["bash", "-e", "-c", s["run"]], cwd=self.root, capture_output=True, timeout=60,
                               env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": str(self.root / "t"), "CANDIDATE": "none"})
            ok = ok and r.returncode == 0
            if s.get("id") == "pin":
                pin = "success" if r.returncode == 0 else "failure"
            else:
                ran.append(re.search(r"candidate_run\.py (\w+)", s["run"])[1])
        return ran

    def test_01_nothing_of_the_repository_runs_after_a_refusal(self):
        for n in (G + "candidate_run.py", G + "producers.py", G + "sg4_approval.py", G + "runner_trust.py", G + "__init__.py"):
            for name in ("build", "execute"):
                with self.subTest(n, job=name):
                    p = self.root / n
                    data = p.read_bytes()
                    p.write_bytes(MARK.encode() + data)
                    self.assertEqual(self.job(name), ["actions/upload-artifact"])
                    self.assertFalse((self.root / "ran").exists())
                    p.write_bytes(data)

    def test_02_checkout_failed(self):
        for name in ("build", "execute"):
            self.assertEqual(self.job(name, checkout=False), ["actions/upload-artifact"])

    def test_03_the_simulation_sees_the_driver_and_the_cleanup_when_the_pin_passes(self):
        """The driver then refuses by itself here: there is no GitHub run context."""
        self.assertEqual(self.job("build"), ["build", "actions/upload-artifact", "cleanup"])
        for c in list(self.root.rglob("__pycache__")):  # each job has its own runner and checkout
            shutil.rmtree(c)
        self.assertEqual(self.job("execute"), ["run", "actions/upload-artifact", "cleanup"])


class AnchorHistory(Tree):
    """The history of the anchor, read by an intact driver. Whoever also forges the driver is stopped only by the review of the anchor."""

    def git(self, *a) -> str:
        return subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a],
                              capture_output=True, text=True, check=True).stdout.strip()

    def commit(self) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        super().setUp()
        self.git("init", "-q", "-b", "main")
        good = (self.root / RT.ANCHOR).read_bytes()
        for old in (SEQ10, SEQ11, SEQ12, SEQ13, SEQ14, SEQ15, SEQ16, SEQ17, SEQ18, SEQ19, SEQ20, SEQ21, SEQ22, SEQ23):
            self.write(RT.ANCHOR, old)
            self.commit()
        self.write(RT.ANCHOR, good)
        self.commit()

    def rollback(self):
        with self.assertRaises(RT.T.TrustError) as cm:
            RT.history_check(self.root, self.commit())
        self.assertEqual(cm.exception.code, "trust_rollback")

    def test_01_back_to_an_earlier_sequence(self):
        self.assertEqual([s for _, s in RT.history_check(self.root, self.git("rev-parse", "HEAD"))], [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24])
        self.assertEqual(json.loads(SEQ10)["verifier_pin"]["sha256"], VERIFIER_1_10_0)
        for old in (SEQ23, SEQ22, SEQ21, SEQ20, SEQ19, SEQ18, SEQ17, SEQ16, SEQ15, SEQ14, SEQ13, SEQ12, SEQ11, SEQ10):  # 11: before the refusal list and the temporary area (doc 86)
            self.write(RT.ANCHOR, old)
            self.rollback()

    def test_02_forged_manifest_and_anchor_without_a_new_sequence(self):
        self.write(G + "sg3_image.py", b"X = 1\n")
        man = self.root / G / "producers.py"
        man.write_text(man.read_text().replace(PR.PRODUCERS[G + "sg3_image.py"], hashlib.sha256(b"X = 1\n").hexdigest()))
        self.repin()
        self.assertEqual(self.step()[0], 0)  # consistent with itself
        self.rollback()


class SecondCheck(DriverB2):
    """The driver repeats the check before the pipeline, in both jobs."""

    def attempt(self, call) -> str:
        pipe = mock.Mock(side_effect=AssertionError("pipeline started"))
        self.pipes = {"synthetic": pipe}
        with self.assertRaises(CR.CandidateError) as cm:
            call()
        pipe.assert_not_called()
        return cm.exception.code

    def test_20_divergent_module_refuses_before_the_pipeline(self):
        o = self.build()[0]
        for n in PR.PRODUCERS:
            with self.subTest(n), mock.patch.dict(PR.PRODUCERS, {n: "0" * 64}):
                self.assertEqual(self.attempt(self.build), "producer_divergent")
                self.assertEqual(self.attempt(lambda: self.run_([entry(ok_comment())], expected=o)), "producer_divergent")

    def test_21_other_verifier_refuses_before_the_pipeline(self):
        o = self.build()[0]
        with mock.patch.object(SG4, "verifier_identity", return_value="0" * 64):
            self.assertEqual(self.attempt(self.build), "verifier_divergent")
            self.assertEqual(self.attempt(lambda: self.run_([entry(ok_comment())], expected=o)), "verifier_divergent")


class InSG4(SG4Modality):
    def test_20_divergent_or_absent_module_refuses_with_everything_else_valid(self):
        self.assertEqual(self.sg4()["status"], "pass")
        for n in PR.PRODUCERS:
            with self.subTest(n), mock.patch.dict(PR.PRODUCERS, {n: "0" * 64}):
                self.assertEqual(codes(self.sg4()), {"producer_divergent"})
        with mock.patch.dict(PR.PRODUCERS, {G + "gone.py": "0" * 64}):
            self.assertEqual(codes(self.sg4()), {"producer_absent"})

    def test_21_a_module_changed_during_the_run(self):
        """SG4 reads the files again; it does not reuse the first result."""
        with mock.patch.object(PR, "check", side_effect=[[], [("producer_divergent", G + "sg2_build.py")]]):
            self.assertEqual(self.sg4()["status"], "pass")
            self.assertEqual(codes(self.sg4()), {"producer_divergent"})


del DriverB2, SG4Modality  # run in their own module


if __name__ == "__main__":
    unittest.main()

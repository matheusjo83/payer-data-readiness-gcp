"""CI-CRYPTO (doc 79): CI fails when `cryptography` is absent or when any of the four cryptographic tests did not run and pass; the
lock is complete, and its generator refuses altered metadata. Offline: PyPI is a fake here. Needs no third-party package."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "requirements"))

import lock_crypto as L  # noqa: E402
from tools.checks import check_crypto_tests as CT  # noqa: E402

CI = (ROOT / ".github/workflows/ci.yml").read_text()
CHECK = "python tools/checks/check_crypto_tests.py"
INSTALL = "python -m pip install --disable-pip-version-check --require-hashes --no-deps --only-binary :all: -r tools/requirements/crypto.txt"
# runs the real check in a new process, after changing something first
RUN = ("import sys; sys.path[:0] = [{root!r}, {root!r} + '/tests']\n{before}\n"
       "from tools.checks import check_crypto_tests as c\nsys.exit(c.main())")


def run_check(before: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", RUN.format(root=str(ROOT), before=before)], capture_output=True, text=True, timeout=120)


class _Cases(unittest.TestCase):
    """Material for the negative tests; `load_tests` keeps it out of the suite."""

    def ok(self):
        pass

    def skips(self):
        self.skipTest("no reason")

    def fails(self):
        self.fail("x")

    @unittest.expectedFailure
    def expected(self):
        self.fail("x")

    @unittest.expectedFailure
    def unexpected(self):
        pass

    def skipped_subtest(self):
        with self.subTest():
            self.skipTest("part of it")

    def failed_subtest(self):
        with self.subTest():
            self.fail("x")


class TheCheck(unittest.TestCase):
    def test_01_dependency_absent_fails(self):
        r = run_check("sys.modules['cryptography'] = None")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stdout.count("skipped: needs the cryptography package"), 4)
        self.assertIn("0 of 4 passed", r.stdout)

    def test_02_skipped_or_removed_tests_fail(self):
        """Even with the package installed: the four, one of them, or one that no longer exists."""
        cls = "import unittest, test_image_signature as t\n"
        for name, before, n in (
                ("class", cls + "t.Cryptographic = unittest.skip('x')(t.Cryptographic)", 4),
                ("one", cls + "t.Cryptographic.test_02_altered_documents = unittest.skip('x')(t.Cryptographic.test_02_altered_documents)", 1),
                ("removed", cls + "del t.Cryptographic.test_03_another_signer_digest_or_an_expired_root", 1)):
            with self.subTest(name):
                r = run_check(before)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertGreaterEqual(r.stdout.count("NOT RUN OR NOT PASSED"), n)

    def test_03_only_a_plain_success_counts(self):
        def bad(*names):
            return CT.problems([f"{__name__}._Cases.{n}" for n in names], stream=io.StringIO())
        self.assertEqual(bad("ok"), [])
        for n in ("skips", "fails", "expected", "unexpected", "skipped_subtest", "failed_subtest"):
            with self.subTest(n):
                self.assertTrue(bad(n))
                self.assertTrue(bad("ok", n))
        self.assertTrue(bad())  # nothing to run is not a success

    def test_04_the_list_is_every_cryptographic_test(self):
        tree = ast.parse((ROOT / f"tests/{CT.MODULE}.py").read_text())
        cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Cryptographic")
        names = [f"{CT.MODULE}.Cryptographic.{f.name}" for f in cls.body if isinstance(f, ast.FunctionDef) and f.name.startswith("test")]
        self.assertEqual(sorted(CT.REQUIRED), sorted(names))
        self.assertEqual(len(names), 4)


class TheWorkflow(unittest.TestCase):
    def job(self) -> str:
        return CI[CI.index("\n  python:\n"):CI.index("\n  terraform:\n")]  # `python` is a required check of `main`

    def test_01_installed_from_the_lock_then_checked(self):
        j = self.job()
        for cmd in (INSTALL, "python -m pip check", CHECK):
            self.assertEqual(j.count(cmd + "\n"), 1, cmd)
        self.assertLess(j.index(INSTALL), j.index(CHECK))

    def test_02_nothing_lets_the_job_go_on_after_a_failure(self):
        self.assertNotRegex(self.job(), r"continue-on-error|\|\|\s*(true|:|exit 0)|set \+e|\n\s+(- )?if:")
        self.assertRegex(self.job(), rf"(?m)^        run: {re.escape(CHECK)}$")


class FakePyPI:
    """PyPI with small wheels; `change(kind, name, value)` alters one answer."""

    def __init__(self, change=lambda kind, name, value: value):
        self.files, self.meta = {}, {}
        for name, (version, wheels, deps) in L.PACKAGES.items():
            urls = []
            for w in wheels:
                b = io.BytesIO()
                with zipfile.ZipFile(b, "w") as z:
                    lines = [f"Name: {name}", f"Version: {version}", *(f"Requires-Dist: {d}" for d in change("requires", name, list(deps)))]
                    z.writestr(f"{name}-{version}.dist-info/METADATA", "\n".join(lines) + "\n\n")
                data = b.getvalue()
                url = f"https://files.pythonhosted.org/{w}"
                urls.append({"filename": w, "url": url, "size": len(data), "yanked": change("file-yanked", name, False),
                             "digests": {"sha256": hashlib.sha256(data).hexdigest()}})
                self.files[url] = change("bytes", name, data)
            self.meta[name, version] = {"info": {"version": version, "yanked": change("yanked", name, False)},
                                        "vulnerabilities": change("vulnerabilities", name, []), "urls": change("urls", name, urls)}
        self.meta[L.CONTROL] = {"info": {}, "vulnerabilities": change("control", "", [{"id": "X"}]), "urls": []}

    def __call__(self, url: str) -> bytes:
        m = re.fullmatch(r"https://pypi\.org/pypi/([^/]+)/([^/]+)/json", url)
        return json.dumps(self.meta[m[1], m[2]]).encode() if m else self.files[url]


class TheLock(unittest.TestCase):
    def test_01_pins_are_the_reviewed_set(self):
        text = L.OUT.read_text()
        self.assertEqual(dict(re.findall(r"^([a-z]+)==(\S+)", text, re.M)), {n: v[0] for n, v in L.PACKAGES.items()})
        self.assertEqual(text.count("--hash=sha256:"), sum(len(v[1]) for v in L.PACKAGES.values()))
        self.assertEqual((L.HERE / "crypto.in").read_text().strip(), f"cryptography=={L.PACKAGES['cryptography'][0]}")

    def test_02_a_clean_index_gives_a_lock(self):
        self.assertEqual(L.lock(FakePyPI()).count("--hash=sha256:"), 4)

    def test_03_altered_answers_are_refused(self):
        def only(kind, name, new):
            return lambda k, n, v: new(v) if (k, n) == (kind, name) else v
        for kind, name, new in (("requires", "cryptography", lambda v: [*v, "other>=1"]), ("requires", "pycparser", lambda v: ["other"]),
                                ("requires", "cffi", lambda v: []), ("bytes", "cffi", lambda v: v + b"x"), ("yanked", "cffi", lambda v: True),
                                ("file-yanked", "pycparser", lambda v: True), ("vulnerabilities", "cryptography", lambda v: [{"id": "X"}]),
                                ("vulnerabilities", "pycparser", lambda v: None), ("urls", "cryptography", lambda v: []),
                                ("control", "", lambda v: [])):
            with self.subTest(kind=kind, name=name), self.assertRaises(L.Refused):
                L.lock(FakePyPI(only(kind, name, new)))

    def test_04_only_pypi_is_read(self):
        for url in ("https://example.invalid/x", "http://pypi.org/x", "https://pypi.org.example.invalid/x"):
            with self.assertRaises(L.Refused):
                L.fetch(url)

    def test_05_generator_neither_runs_programs_nor_calls_the_blocked_script(self):
        src = (ROOT / "tools/requirements/lock_crypto.py").read_text()
        names = {a.name for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse(names & {"subprocess", "os", "importlib", "ctypes", "runpy"})
        self.assertIn("guard refuse requirements-lock", (ROOT / "tools/requirements/lock.sh").read_text())  # still blocked

    def test_06_a_different_committed_lock_is_reported(self):
        with mock.patch.object(L, "lock", lambda: "other\n"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(L.main([]), 1)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(loader.loadTestsFromTestCase(c) for c in (TheCheck, TheWorkflow, TheLock))


if __name__ == "__main__":
    unittest.main()

"""A24A-SIGN.1.2 (B5): adversarial tests of the S-02 protected-set content check.

Every scenario runs on a synthetic git repository in a temporary directory (local git only, no
network, no container). The real evidence and protected files are never modified.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.checks import protected_set as PS  # noqa: E402

SCOPE = ("prot/a", "prot/b")
MAN = "tests/fixtures/m.sha256"
GIT_ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"}
PRE = b"line one\nkeep\nold call\n"
POST = b"line one\nkeep\nnew call\nnew guard\n"
PINNED = ["+new call", "+new guard", "-old call"]


def git(repo, *a):
    env = {**os.environ, **GIT_ENV}
    return subprocess.run(["git", *a], cwd=repo, env=env, capture_output=True, text=True, check=True).stdout.strip()


def manifest_for(repo: Path, paths) -> bytes:
    return "".join(f"{hashlib.sha256((repo / p).read_bytes()).hexdigest()}  {p}\n" for p in sorted(paths)).encode()


class Fixture(unittest.TestCase):
    """Repository with a pre-gate commit and an authorized change to prot/a/cases.txt."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        self.write("prot/a/cases.txt", PRE)
        self.write("prot/a/tool.sh", b"#!/bin/sh\necho ok\n", mode=0o755)
        self.write("prot/b/evidence.json", b'{"k": 1}\n')
        self.write("other/free.txt", b"outside the scope\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "pre-gate")
        self.pre_gate = git(self.repo, "rev-parse", "HEAD")
        self.write("prot/a/cases.txt", POST)
        self.files = ["prot/a/cases.txt", "prot/a/tool.sh", "prot/b/evidence.json"]
        self.write(MAN, manifest_for(self.repo, self.files))
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "gate")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data, mode=None):
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        if mode:
            p.chmod(mode)

    def verify(self, repo=None):
        return PS.verify(repo or self.repo, MAN, SCOPE)

    def history(self, repo=None, pinned=PINNED):
        return PS.pre_gate_diff(repo or self.repo, self.pre_gate, "prot/a/cases.txt", pinned, scope=SCOPE)

    def clone(self, depth=None):
        dest = self.base / ("shallow" if depth else "full")
        args = ["clone", "-q", "--no-hardlinks"] + (["--depth", str(depth)] if depth else [])
        git(self.base, *args, ("file://" if depth else "") + str(self.repo), str(dest))
        return dest


class Scenarios(Fixture):
    def assertFails(self, errors, fragment):
        self.assertTrue(errors, "expected a failure")
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_01_intact(self):
        self.assertEqual(self.verify(), [])
        self.assertEqual(self.history(), [])

    def test_02_modified_file(self):
        self.write("prot/b/evidence.json", b'{"k": 2}\n')
        errors = self.verify()
        self.assertFails(errors, "prot/b/evidence.json: content changed")
        self.assertNotIn('"k"', " ".join(errors))  # paths and hash prefixes only, never content

    def test_02b_mode_change_only_is_not_content(self):
        (self.repo / "prot/a/tool.sh").chmod(0o644)
        self.assertEqual(self.verify(), [])  # the check pins bytes; modes are out of scope (documented)

    def test_03_removed_file(self):
        git(self.repo, "rm", "-q", "prot/b/evidence.json")
        self.assertFails(self.verify(), "prot/b/evidence.json: protected file no longer tracked (removed)")

    def test_03b_deleted_from_disk_only(self):
        (self.repo / "prot/b/evidence.json").unlink()
        self.assertFails(self.verify(), "tracked but missing from the checkout")

    def test_04_tracked_file_added(self):
        self.write("prot/b/new.json", b"{}\n")
        self.assertEqual(self.verify(), [])  # untracked files are outside the check (documented)
        git(self.repo, "add", "prot/b/new.json")
        self.assertFails(self.verify(), "prot/b/new.json: tracked under the protected scope but not in the manifest")

    def test_05_manifest_missing(self):
        (self.repo / MAN).unlink()
        self.assertFails(self.verify(), "is missing")

    def test_06_malformed_manifest(self):
        good = (self.repo / MAN).read_bytes()
        bad = {
            "empty": b"",
            "no final newline": good[:-1],
            "CRLF": good.replace(b"\n", b"\r\n"),
            "one space": good.replace(b"  prot/a/cases.txt", b" prot/a/cases.txt"),
            "uppercase hex": good[:64].upper() + good[64:],
            "comment line": b"# header\n" + good,
            "non-ASCII": good.replace(b"prot/b/evidence.json", "prot/b/évidence.json".encode()),
            "unsorted": b"".join(sorted(good.splitlines(keepends=True), key=lambda l: l[66:], reverse=True)),
            "too large": good + b"x" * PS.MAX_MANIFEST_BYTES,
        }
        for name, data in bad.items():
            with self.subTest(name):
                (self.repo / MAN).write_bytes(data)
                self.assertFails(self.verify(), "invalid")

    def test_07_duplicate_entry(self):
        good = (self.repo / MAN).read_bytes()
        line = next(l for l in good.splitlines(keepends=True) if l.endswith(b"prot/a/tool.sh\n"))
        (self.repo / MAN).write_bytes(good.replace(line, line + line))
        self.assertFails(self.verify(), "duplicate entry")

    def test_08_invalid_hash(self):
        good = (self.repo / MAN).read_bytes()
        for name, digest in {"short": b"ab" * 31, "non-hex": b"g" * 64, "long": b"a" * 65}.items():
            with self.subTest(name):
                (self.repo / MAN).write_bytes(digest + good[64:])
                self.assertFails(self.verify(), "invalid")
        # A well-formed but wrong hash is a content mismatch.
        (self.repo / MAN).write_bytes(b"0" * 64 + good[64:])
        self.assertFails(self.verify(), "content changed")

    def test_09_path_outside_scope_or_ambiguous(self):
        good = (self.repo / MAN).read_bytes()
        digest = good[:64]
        for path in (b"other/free.txt", b"/prot/a/cases.txt", b"prot/a/../b/evidence.json", b"prot/a//cases.txt",
                     b"./prot/a/cases.txt", b"prot\\a\\cases.txt", b"prot/a/ cases.txt", b"prota/x"):
            with self.subTest(path=path):
                (self.repo / MAN).write_bytes(digest + b"  " + path + b"\n")
                self.assertFails(self.verify(), "invalid")

    def test_10_symbolic_link(self):
        # A symlink committed in place of a protected file (git mode 120000).
        target = self.repo / "other/free.txt"
        p = self.repo / "prot/b/evidence.json"
        p.unlink()
        p.symlink_to(target)
        git(self.repo, "add", "prot/b/evidence.json")
        self.assertFails(self.verify(), "unexpected git file type (mode 120000)")
        # A symlink only in the checkout, the index still says regular file.
        git(self.repo, "reset", "-q", "--", "prot/b/evidence.json")
        self.assertFails(self.verify(), "symbolic link in the checkout")

    def test_10b_symlinked_directory(self):
        d = self.repo / "prot/b"
        real = self.base / "elsewhere"
        d.rename(real)
        d.symlink_to(real, target_is_directory=True)
        self.assertTrue(self.verify())  # fail-closed: never follows a link out of the checkout

    def test_10c_not_a_git_checkout(self):
        plain = self.base / "plain"
        plain.mkdir()
        (plain / "tests/fixtures").mkdir(parents=True)
        (plain / MAN).write_bytes((self.repo / MAN).read_bytes())
        self.assertFails(self.verify(plain), "git ls-files failed")

    def test_11_shallow_checkout_without_pre_gate(self):
        shallow = self.clone(depth=1)
        self.assertFalse(PS.history_has(shallow, self.pre_gate))
        self.assertEqual(self.history(shallow), PS.NOT_APPLICABLE)  # complementary check not applicable
        self.assertEqual(self.verify(shallow), [])  # mandatory check runs in full
        (shallow / "prot/a/cases.txt").write_bytes(PRE)
        self.assertFails(self.verify(shallow), "prot/a/cases.txt: content changed")

    def test_12_full_checkout_with_pre_gate(self):
        full = self.clone()
        self.assertTrue(PS.history_has(full, self.pre_gate))
        self.assertEqual(self.history(full), [])
        self.assertEqual(self.verify(full), [])

    def test_13_cases_divergence(self):
        self.write("prot/a/cases.txt", POST + b"extra\n")
        self.assertFails(self.verify(), "prot/a/cases.txt: content changed")
        self.assertFails(self.history(), "differ from the pinned gate diff")

    def test_13b_other_file_changed_since_pre_gate(self):
        self.write("prot/b/evidence.json", b'{"k": 3}\n')
        self.write(MAN, manifest_for(self.repo, self.files))  # manifest rewritten in the same change
        self.assertEqual(self.verify(), [])  # documented limit: the manifest is not a signature
        self.assertFails(self.history(), "outside the authorized change")  # the history check still sees it

    def test_14_gate_diff_divergence(self):
        self.assertFails(self.history(pinned=PINNED[:-1]), "differ from the pinned gate diff")
        self.assertFails(self.history(pinned=PINNED + ["+unexpected"]), "differ from the pinned gate diff")


class RealManifest(unittest.TestCase):
    """Static properties of the committed manifest (no regeneration here or in CI)."""

    def test_scope_count_and_kit(self):
        entries = PS.parse_manifest((ROOT / PS.MANIFEST).read_bytes())
        self.assertEqual(len(entries), 150)
        self.assertEqual({p.split("/")[0] for p in entries}, {"tools", "docs", "eef", "dist"})
        self.assertIn("dist/eef/KIT-MANIFEST.json", entries)

    def test_module_never_writes_the_manifest(self):
        import re
        src = (ROOT / "tools/checks/protected_set.py").read_text()
        for bad in (r"write_bytes", r"write_text", r"(?<![.\w])open\(", r"O_WRONLY", r"O_RDWR", r"O_CREAT"):
            self.assertIsNone(re.search(bad, src), bad)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""The cryptographic tests really ran (CI-CRYPTO; doc 79).

    python3 tools/checks/check_crypto_tests.py

A skipped test does not fail unittest, so a green suite does not show that these ran. This check runs them by name and exits 1
unless **every one passes**: a missing package, a skip for any reason, an expected failure, a removed or renamed test, or a
failure is an error. CI runs it in the required job `python`.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = "test_image_signature"
REQUIRED = tuple(f"{MODULE}.Cryptographic.{t}" for t in (
    "test_01_signature_and_three_attestations_of_both_digests", "test_02_altered_documents",
    "test_03_another_signer_digest_or_an_expired_root", "test_04_each_binding_refuses_by_itself"))


class _Passed(unittest.TextTestResult):
    """Counts only plain successes: a test with a failed or skipped subtest never reaches addSuccess."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.passed: list[str] = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test.id())


def problems(names=REQUIRED, stream=None) -> list[str]:
    """One line per required test that did not pass; empty only when all of them did."""
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    r = unittest.TextTestRunner(stream=stream or sys.stderr, verbosity=2, resultclass=_Passed).run(suite)
    why = {t.id(): f"skipped: {w}" for t, w in r.skipped}
    out = [f"{n}: {why.get(n, 'did not pass')}" for n in names if r.passed.count(n) != 1 or n in why]
    if not out and (not names or not r.wasSuccessful() or r.testsRun != len(names)):
        out.append("the run is not a plain success")
    return out


def main() -> int:
    for p in (ROOT, ROOT / "tests"):
        sys.path.insert(0, str(p))
    bad = problems()
    for b in bad:
        print(f"NOT RUN OR NOT PASSED  {b}")
    try:
        from importlib.metadata import version
        v = version("cryptography")
    except Exception:  # noqa: BLE001  (absent: already reported above)
        v = "absent"
    print(f"cryptographic tests: {len(REQUIRED) - len(bad)} of {len(REQUIRED)} passed; cryptography {v}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

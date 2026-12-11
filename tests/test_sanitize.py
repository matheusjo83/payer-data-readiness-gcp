"""Sanitizer (backlog 0.2-11): planted GCP values are removed, counted and replaced stably; every
kind the repository check refuses has a replacement rule. Planted values are built by
concatenation so this file holds none literally."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.checks import check_repo  # noqa: E402
from tools.security import patterns  # noqa: E402
from tools.security.sanitize import Sanitizer, main  # noqa: E402

NUMBER = "4" * 4 + "5" * 4 + "6" * 4
SA = "pdr-deploy" + "@" + "pdr-control-x7" + ".iam.gserviceaccount.com"
PLANTED = (
    f"projects/{NUMBER}/locations/global/workloadIdentityPools/p\n"
    f"number {NUMBER} again {NUMBER}\n"
    f"impersonating {SA} and {SA}\n"
    "socket pdr-campaign-x7" + ":us-central1:" + "pdr-c1-legacy\n"
    "api https://pdr-c1-api-" + "abcdefghij" + "-uc.a.run.app/fhir\n"
    "token " + "ya29." + "a0AfB_" + "x" * 40 + "\n"
    "key " + "AIza" + "S" * 35 + "\n"
    "hmac " + "GOOG1" + "E" * 24 + "\n"
    '"private_key_id": "' + "0123456789abcdef" * 2 + '"\n'
    "billing " + "0A1B2C" + "-" + "3D4E5F" + "-" + "6A7B8C" + "\n"
    "url https://storage.googleapis.com/b/o?X-Goog-Algorithm=x&X-Goog-Signature=" + "ab12" * 8 + "\n"
    "jwt " + "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl" + "\n"
    "gh " + "ghs_" + "a" * 36 + "\n"
    "owner " + "someone" + "@" + "mail.example-isp.com" + "\n"
)


class SanitizeTest(unittest.TestCase):
    def test_planted_values_are_removed(self):
        s = Sanitizer()
        out = s.text(PLANTED)
        self.assertEqual(check_repo.sensitive_findings("log.txt", out), [])
        for value in (NUMBER, SA, "pdr-campaign-x7:", "a.run.app", "ya29.", "AIza", "GOOG1", "X-Goog-Signature=ab",
                      "mail.example-isp.com", "ghs_"):
            self.assertNotIn(value, out)

    def test_placeholders_are_stable_and_counted(self):
        s = Sanitizer()
        out = s.text(PLANTED)
        self.assertEqual(out.count("<service-account-1>"), 2)
        self.assertNotIn("<service-account-2>", out)
        self.assertEqual(s.report()["distinct_values"]["service-account"], 1)
        self.assertEqual(s.text(f"later {SA}"), "later <service-account-1>")

    def test_every_detected_kind_has_a_replacement(self):
        covered = {label for _, label in patterns.REPLACE.values()}
        self.assertEqual(set(patterns.DETECT) - covered, set())

    def test_synthetic_and_placeholder_values_survive(self):
        text = "project 000000000000 deployment c1-smoke-20261211 region us-central1 x@example.com\n"
        self.assertEqual(Sanitizer().text(text), text)

    def test_cli_in_place_with_report(self):
        with tempfile.TemporaryDirectory() as d:
            p, rep = Path(d) / "run.log", Path(d) / "report.json"
            p.write_text(PLANTED)
            (Path(d) / "blob.bin").write_bytes(b"\xff\xfe\x00")
            self.assertEqual(main([str(p), str(Path(d) / "blob.bin"), "--report", str(rep)]), 0)
            self.assertEqual(check_repo.sensitive_findings("run.log", p.read_text()), [])
            report = json.loads(rep.read_text())
            self.assertGreater(report["replacements"]["project-number"], 0)
            self.assertEqual(len(report["binary_files_not_sanitized"]), 1)


if __name__ == "__main__":
    unittest.main()

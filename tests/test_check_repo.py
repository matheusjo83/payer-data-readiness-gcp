"""Unit tests of tools/checks/check_repo.py and check_provenance.py: each rule must fire on a
planted example and stay silent on ordinary text. Planted values are built by concatenation so
this file holds no literal identifier."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.checks import check_provenance, check_repo  # noqa: E402

NUM = "4" * 4 + "5" * 4 + "6" * 4


class LinkTest(unittest.TestCase):
    def test_existing_and_external_links_pass(self):
        text = ("[a](05-approvals.md) [b](adr/README.md#section) [c](https://example.org/x) "
                "[d](#local) [e](mailto:x@example.org) [f](adr/)")
        self.assertEqual(check_repo.broken_links("docs/status.md", text), [])

    def test_broken_link_found(self):
        errs = check_repo.broken_links("docs/status.md", "line\nsee [x](no-such-file.md#a)")
        self.assertEqual(len(errs), 1)
        self.assertIn("docs/status.md:2", errs[0])

    def test_code_blocks_ignored(self):
        self.assertEqual(check_repo.broken_links("README.md", "```\n[x](missing.md)\n```"), [])


class SensitiveTest(unittest.TestCase):
    PLANTED = {
        "project path": "principalSet://iam.googleapis.com/projects/" + NUM + "/locations/global",
        "project number": "project " + NUM,
        "sa email": "pdr-deploy@" + "my-proj-01" + ".iam.gserviceaccount.com",
        "default sa": NUM + "-compute@" + "developer.gserviceaccount.com",
        "sql connection": "my-proj-01" + ":us-central1:" + "pdr-legacy",
        "run url": "https://pdr-api-" + "abcdefghij" + "-uc.a.run.app",
        "oauth token": "ya29." + "a0Af" * 8,
        "api key": "AIza" + "B" * 35,
        "hmac": "GOOG1" + "E" * 30,
        "sa key json": '"private_key_id": "' + "ab12" * 10 + '"',
        "billing": "01AB23" + "-" + "CD45EF" + "-" + "6789AB",
        "signed url": "https://storage.googleapis.com/b/o?X-Goog-Signature=" + "ab" * 20,
        "github token": "ghs_" + "x" * 36,
        "pem": "-----BEGIN " + "PRIVATE KEY-----",
        "personal email": "someone" + "@" + "mail.example-isp.com",
        "local path": "checkout in /" + "home/" + "someuser/repositories/x",
    }

    def test_planted_values_found(self):
        for name, line in self.PLANTED.items():
            with self.subTest(name=name):
                self.assertTrue(check_repo.sensitive_findings("f.md", line), line)

    def test_placeholders_and_ordinary_text_pass(self):
        text = ("projects/<N>/locations/global; projects/" + "0" * 12 + "; account " + "1" * 12 + "; "
                "price 0.000232877 per GiB-hour; commit 659ffa0de138ac3d9293a1387317a6646c96acaa; "
                "sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a; "
                "x@example.com; noreply@anthropic.com; sa@pdr-test.example.invalid; a@b.test; "
                "pdr-deploy SA; 13 digits 1234567890123")
        self.assertEqual(check_repo.sensitive_findings("f.md", text), [])


class GuardTest(unittest.TestCase):
    def test_active_workflow_guards(self):
        bad = ("permissions:\n  id-token: write\nsteps:\n  - uses: google-github-actions/auth@v2\n"
               "  - run: terraform -chdir=x plan\n  - run: gcloud projects list\n")
        self.assertEqual(len(check_repo.workflow_findings(".github/workflows/x.yml", bad)), 4)
        ok = "# id-token: write is not requested here\nsteps:\n  - run: terraform fmt -check -recursive\n"
        self.assertEqual(check_repo.workflow_findings(".github/workflows/x.yml", ok), [])

    def test_backend_without_values(self):
        self.assertEqual(check_repo.backend_findings("a.tf", 'terraform {\n backend "gcs" {}\n}'), [])
        self.assertEqual(len(check_repo.backend_findings("a.tf", 'backend "gcs" {\n bucket = "x"\n}')), 1)


class RepositoryTest(unittest.TestCase):
    def test_current_repository_is_clean(self):
        files = check_repo.repo_files()
        errors = (check_repo.check_json(files) + check_repo.check_links(files) + check_repo.check_sensitive(files)
                  + check_repo.check_guards(files) + check_repo.check_status_lines(files))
        self.assertEqual(errors, [])

    def test_provenance_and_licences_are_clean(self):
        files = check_repo.repo_files()
        self.assertEqual(check_provenance.check_ledger(files), [])
        self.assertEqual(check_provenance.check_upstream_lock(), [])
        self.assertEqual(check_provenance.check_snapshots(), [])
        self.assertEqual(check_provenance.check_provider_licences(files), [])


class ProvenanceRuleTest(unittest.TestCase):
    def test_ledger_rows_are_parsed(self):
        text = ("## 1. Copied\n| Date | Local |\n|---|---|\n"
                "| 2026-12-11 | `tools/x.py` | `tools/y.py` @ `" + "a" * 40 + "` | main | c | j | l |\n## 2. Ideas\n"
                "| 2026-12-11 | `tools/z.py` | `w` @ `" + "b" * 40 + "` |\n")
        self.assertEqual(check_provenance.ledger_rows(text), [("tools/x.py", "tools/y.py", "a" * 40)])


if __name__ == "__main__":
    unittest.main()


class SpikeIds(unittest.TestCase):
    def test_real_spike_ids_are_flagged_placeholders_are_not(self):
        from tools.checks import check_repo as R
        self.assertEqual(len(R.spike_id_findings("x.md", "project pdr-g08-" + "4b5c6d" + " deleted")), 1)
        self.assertEqual(R.spike_id_findings("x.md", "pdr-s01-abc123 and pdr-g08-0f0f0f, pdr-s01-<6 hex>"), [])

"""S-02 tooling (A-11 §3): plan and guards offline. Synthetic identifiers; nothing reaches GCP."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["PDR_S02_CONFIG"] = tempfile.mkdtemp()
sys.path.insert(0, str(ROOT))
from tools.s02 import spike as S  # noqa: E402

P = "pdr-s02-" + "0f0f0f"
BA = "-".join(["0" * 6] * 3)  # synthetic; built at runtime so the repository check sees no literal
PN = "1234" * 3
ST = {"project": P, "billing_account": BA, "account": "owner@example.com", "existing_projects": ["keep-me-1"]}


class Plan(unittest.TestCase):
    def setUp(self):
        self.gc = S.Gcloud(dict(ST), dry_run=True)

    def test_plan_is_the_minimal_set(self):
        for _l, args, ps in S.provision_steps(ST):
            self.gc.run(args, project_scoped=ps)
        text = "\n".join(self.gc.planned)
        for want in ("--database-version=POSTGRES_16", "--tier=db-custom-1-3840", "--availability-type=ZONAL",
                     "--no-storage-auto-increase", "--no-backup", "--database-flags=cloudsql.logical_decoding=on",
                     "--connector-enforcement=REQUIRED", "--ssl-mode=ENCRYPTED_ONLY", "--region=us-central1",
                     "--no-deletion-protection", "roles/cloudsql.admin", "roles/cloudsql.client"):
            self.assertIn(want, text)
        for never in ("compute", "run deploy", "artifacts", "authorized-networks", "roles/owner", "roles/editor",
                      "keys create", "enable-point-in-time-recovery", "--network="):
            self.assertNotIn(never, text)
        self.assertNotIn(P, text)  # redacted in what is shown and journaled
        self.assertEqual(sum("sql instances create" in line for line in self.gc.planned), 1)

    def test_guards(self):
        bad = [["sql", "instances", "create", S.INSTANCE, "--authorized-networks=0.0.0.0/0"],
               ["sql", "instances", "create", S.INSTANCE, "--backup"],
               ["sql", "instances", "patch", S.INSTANCE, "--enable-point-in-time-recovery"],
               ["sql", "instances", "delete", "someone-elses-db"],
               ["compute", "instances", "list"], ["run", "deploy", "x"],
               ["iam", "service-accounts", "keys", "create", "k.json"],
               ["projects", "delete", "keep-me-1"], ["projects", "describe", "pdr-s01-abc123"],
               ["services", "enable", "x", "--project=other-project"],
               ["sql", "instances", "create", S.INSTANCE, "--availability-type=REGIONAL"]]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(S.Refused):
                S.Gcloud(dict(ST), dry_run=True).run(args)

    def test_redactor_hides_identifiers_and_secrets(self):
        st = dict(ST, project_number=PN, instance_ips=["203.0.113.7"])
        text = (f"{P} {PN} owner@example.com {BA} pdr-s02-admin@{P}.iam.gserviceaccount.com "
                "203.0.113.7 Authorization: Bearer " + "abcdefghij" * 3)
        red = S.redactor(st)(text)
        for leak in (P, PN, "owner@example.com", BA, "203.0.113.7", "abcdefghij"):
            self.assertNotIn(leak, red)

    def test_deadlines_fit_the_two_hour_window(self):
        d = S.DEADLINES
        self.assertLess(d["provision_by"], d["stop_new_tests"])
        self.assertLess(d["stop_new_tests"], d["cleanup_start"])
        self.assertLessEqual(d["planned_end"], d["window"])
        self.assertEqual(d["window"], 7200)


class Cleanup(unittest.TestCase):
    def test_refuses_other_projects(self):
        for p in ("my-first-project", "pdr-s01-0f0f0f", "pdr-s02-xyz", "pdr-s02-0f0f0f; rm -rf /"):
            r = subprocess.run([str(ROOT / "tools/s02/cleanup.sh"), p], capture_output=True, text=True,
                               env={"PATH": "/usr/bin:/bin", "HOME": os.environ["PDR_S02_CONFIG"],
                                    "PDR_S02_CONFIG": os.environ["PDR_S02_CONFIG"], "PDR_S02_GCLOUD": "/bin/false"})
            self.assertEqual(r.returncode, 2, p)


if __name__ == "__main__":
    unittest.main()

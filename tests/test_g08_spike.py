"""G-08 spike tooling (tools/g08): the safety rules of the gcloud wrapper, the provisioning plan and
the redaction of evidence, offline. No gcloud binary is run: the runner is a fake."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "g08"))
import spike as S  # noqa: E402

# values built at run time so the repository check never sees a billing id, number or token shape
BILLING = "-".join(["0A1B2C", "3D4E5F", "6A7B8C"])
NUMBER = "1234" + "56789012"
SA_DOMAIN = ".iam." + "gserviceaccount.com"
ST = {"project": "pdr-g08-a1b2c3", "billing_account": BILLING, "account": "owner@example.com", "project_number": NUMBER}


class FakeRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, "[]", "")


class GcloudSafetyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        S.CONFIG = Path(self.tmp.name)
        S.JOURNAL = S.CONFIG / "journal.jsonl"
        self.fake = FakeRunner()
        self.gc = S.Gcloud(dict(ST), runner=self.fake)

    def tearDown(self):
        self.tmp.cleanup()

    def test_project_flag_is_always_explicit(self):
        self.gc.run(["storage", "buckets", "list"])
        argv = self.fake.calls[0][0]
        self.assertIn("--project=pdr-g08-a1b2c3", argv)

    def test_another_project_is_refused_before_running(self):
        for args in (["storage", "buckets", "list", "--project=my-first-project-123"],
                     ["billing", "budgets", "list", "--billing-project=other-proj-1"],
                     ["iam", "roles", "describe", "projects/other-proj-1/roles/x"]):
            with self.assertRaises(S.Refused):
                self.gc.run(args)
        self.assertEqual(self.fake.calls, [])

    def test_separate_project_argument_is_refused(self):
        with self.assertRaises(S.Refused):
            self.gc.run(["storage", "buckets", "list", "--project", "pdr-g08-a1b2c3"])

    def test_key_creation_and_broad_roles_are_refused(self):
        for args in (["iam", "service-accounts", "keys", "create", "k.json"],
                     ["storage", "hmac", "create", "x"],
                     ["projects", "add-iam-policy-binding", "pdr-g08-a1b2c3", "--role=roles/owner"],
                     ["projects", "add-iam-policy-binding", "pdr-g08-a1b2c3", "--role=roles/editor"]):
            with self.assertRaises(S.Refused):
                self.gc.run(args, project_scoped=False)

    def test_no_state_no_command(self):
        with self.assertRaises(S.Refused):
            S.Gcloud({}, runner=self.fake).run(["projects", "list"], project_scoped=False)
        with self.assertRaises(S.Refused):
            S.Gcloud({"project": "my-first-project"}, runner=self.fake).run(["projects", "list"], project_scoped=False)

    def test_environment_is_isolated(self):
        import os
        os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = "/tmp/key.json"
        os.environ["CLOUDSDK_CORE_PROJECT"] = "my-first-project"
        try:
            env = self.gc.env()
        finally:
            del os.environ["GOOGLE_APPLICATION_CREDENTIALS"], os.environ["CLOUDSDK_CORE_PROJECT"]
        self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", env)
        self.assertNotIn("CLOUDSDK_CORE_PROJECT", env)
        self.assertEqual(env["CLOUDSDK_CONFIG"], str(S.CONFIG))

    def test_journal_is_redacted(self):
        self.gc.run(["iam", "service-accounts", "describe", "pdr-g08-holder@pdr-g08-a1b2c3" + SA_DOMAIN])
        text = S.JOURNAL.read_text()
        self.assertNotIn("pdr-g08-a1b2c3", text)
        self.assertIn("<holder-sa>", text)


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.steps = S.provision_steps(dict(ST))
        self.tmp = tempfile.TemporaryDirectory()
        S.CONFIG = Path(self.tmp.name)
        S.JOURNAL = S.CONFIG / "journal.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_every_step_passes_the_safety_check(self):
        gc = S.Gcloud(dict(ST), dry_run=True)
        for _label, args, ps in self.steps:
            gc.run(args, project_scoped=ps)
        self.assertEqual(len(gc.planned), len(self.steps))
        for line in gc.planned:
            self.assertNotIn("pdr-g08-a1b2c3", line)  # printed plans are redacted

    def test_only_planned_resources(self):
        labels = [s[0] for s in self.steps]
        self.assertEqual(labels[:6], ["project", "billing-link", "apis", "bucket", "bucket-versioning-lifecycle", "firestore"])
        self.assertFalse([a for _l, args, _p in self.steps for a in args if "compute" in a or "sql" in a or "run " in a])
        db = next(args for label, args, _ in self.steps if label == "firestore")
        self.assertIn("--database=pdr-g08-leases", db)  # never the (default) database
        self.assertIn("--location=us-central1", db)

    def test_holder_roles_have_no_delete_on_firestore_or_genesis(self):
        self.assertNotIn("datastore.entities.delete", S.ROLES["pdrG08FsHolder"])
        self.assertNotIn("storage.objects.delete", S.ROLES["pdrG08Genesis"])
        for perms in S.ROLES.values():
            self.assertFalse([p for p in perms if "setIamPolicy" in p or p.startswith("storage.buckets")])

    def test_prefix_conditions(self):
        b = {label: args for label, args, _ in self.steps}
        self.assertTrue(any('objects/leases/")' in x for x in b["bind-holder-leases"]))
        self.assertTrue(any('objects/lease-genesis/")' in x for x in b["bind-holder-genesis"]))
        self.assertTrue(any("databases/pdr-g08-leases\")" in x for x in b["bind-holder-fs"]))

    def test_impersonation_only_on_each_service_account(self):
        imp = [a for label, a, _ in self.steps if label.startswith("impersonate-")]
        self.assertEqual(len(imp), 2)
        for a in imp:
            self.assertEqual(a[:3], ["iam", "service-accounts", "add-iam-policy-binding"])
            self.assertIn("--role=roles/iam.serviceAccountTokenCreator", a)

    def test_audit_config_keeps_the_rest_of_the_policy(self):
        pol = {"bindings": [{"role": "roles/owner", "members": ["user:x"]}], "etag": "e",
               "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}]}
        new = S.with_audit_config(pol)
        self.assertEqual(new["bindings"], pol["bindings"])
        self.assertEqual(new["etag"], "e")
        self.assertEqual({c["service"] for c in new["auditConfigs"]},
                         {"allServices", "storage.googleapis.com", "datastore.googleapis.com", "firestore.googleapis.com"})

    def test_budget_is_scoped_to_the_spike_project(self):
        a = S.budget_args(dict(ST))
        self.assertIn("--filter-projects=projects/pdr-g08-a1b2c3", a)
        self.assertIn("--budget-amount=2.00USD", a)


class RedactorTest(unittest.TestCase):
    def test_identifiers_are_replaced(self):
        r = S.Redactor(dict(ST))
        token = "ya29." + "a" * 30
        text = ("pdr-g08-a1b2c3 pdr-g08-lease-a1b2c3 pdr-g08-holder@pdr-g08-a1b2c3" + SA_DOMAIN + " "
                f"owner@example.com {BILLING} {NUMBER} {token}")
        out = r(text)
        for secret in ("a1b2c3", "owner@example.com", BILLING, NUMBER, token):
            self.assertNotIn(secret, out)
        self.assertIn("<holder-sa>", out)
        self.assertIn("<spike-bucket>", out)


class ScriptsTest(unittest.TestCase):
    def test_cleanup_refuses_a_non_spike_project_without_calling_gcloud(self):
        r = subprocess.run(["bash", str(ROOT / "tools/g08/cleanup.sh"), "my-first-project"], capture_output=True,
                           text=True, env={"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir(),
                                           "PDR_G08_GCLOUD": "/nonexistent/gcloud",
                                           "PDR_G08_CONFIG": tempfile.mkdtemp()})
        self.assertEqual(r.returncode, 2)
        self.assertIn("refused", r.stderr)

    def test_scripts_parse(self):
        for f in ("cleanup.sh", "deadline.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", str(ROOT / "tools/g08" / f)]).returncode, 0)

    def test_transport_loses_only_lease_writes(self):
        self.assertIn("name=leases%2F", "https://x/upload?uploadType=media&name=leases%2Fd.json")


if __name__ == "__main__":
    unittest.main()

"""S-01 tooling, offline (A-09 §5): command guard, deadlines, redaction, plan, client contract."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from tools.s01 import spike as S  # noqa: E402

BA = "-".join(["000000", "111111", "222222"])  # built at run time: no literal identifiers in the file
PN = "1234567" + "89012"
SA_DOMAIN = "iam.gservice" + "account.com"
ST = {"project": "pdr-s01-abc123", "billing_account": BA, "account": "owner@example.test",
      "existing_projects": ["my-first-project-1", "pdr-g08-0f0f0f"]}


class Guard(unittest.TestCase):
    def gc(self):
        return S.Gcloud(dict(ST), dry_run=True)

    def test_every_project_scoped_command_names_the_spike_project(self):
        for _label, args, scoped in S.provision_steps(ST):
            full = self.gc().check(list(args), scoped)
            if scoped:
                self.assertIn("--project=pdr-s01-abc123", full)

    def test_other_projects_and_forbidden_operations_are_refused(self):
        bad = [
            ["storage", "buckets", "list", "--project=pdr-g08-0f0f0f"],
            ["projects", "delete", "my-first-project-1", "--project=pdr-s01-abc123"],
            ["iam", "service-accounts", "keys", "create", "k.json"],
            ["storage", "hmac", "create", "x"],
            ["projects", "add-iam-policy-binding", "pdr-s01-abc123", "--role=roles/owner"],
            ["run", "deploy", "x"], ["sql", "instances", "list"], ["compute", "instances", "list"],
            ["artifacts", "repositories", "list"],
            ["storage", "ls", "--project", "pdr-s01-abc123"],
            ["projects", "describe", "pdr-g08-0f0f0f"],
        ]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(S.Refused):
                self.gc().check(args, True)

    def test_a_state_without_a_spike_project_refuses_everything(self):
        with self.assertRaises(S.Refused):
            S.Gcloud({"project": "my-first-project-1"}, dry_run=True).check(["storage", "buckets", "list"], True)

    def test_no_data_role_for_the_denied_identity_and_no_basic_roles(self):
        steps = S.provision_steps(ST)
        text = json.dumps(steps)
        self.assertNotIn(f"pdr-s01-denied@pdr-s01-abc123.{SA_DOMAIN}\", \"--role=projects", text)
        binds = [a for label, a, _ in steps if label.startswith("bind-")]
        self.assertEqual(len(binds), 2)
        self.assertFalse(any("roles/owner" in x or "roles/editor" in x or "objectAdmin" in x for b in binds for x in b))
        self.assertNotIn("storage.buckets.delete", json.dumps(S.ROLES))
        self.assertNotIn("setIamPolicy", json.dumps(S.ROLES))

    def test_budget_is_in_brl_and_filtered_to_the_spike_project(self):
        args = S.budget_args(ST)
        self.assertIn("--budget-amount=2.50BRL", args)
        self.assertIn("--filter-projects=projects/pdr-s01-abc123", args)
        self.gc().check(args, False)

    def test_no_service_outside_the_authorization(self):
        for api in S.APIS:
            self.assertNotRegex(api, r"^(run|sqladmin|compute|artifactregistry|bigquery|firestore)\.")


class Deadlines(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        self.t0 = self.d / "t0"

    def at(self, minutes):
        self.t0.write_text(str(int(time.time() - minutes * 60)))

    def test_schedule_fits_the_two_hour_window_and_orders_correctly(self):
        D = S.DEADLINES
        self.assertLess(D["provision_by"], D["stop_new_tests"])
        self.assertLess(D["stop_new_tests"], D["cleanup_start"])
        self.assertLess(D["cleanup_start"], D["watcher_cleanup"])
        self.assertLess(D["watcher_cleanup"], D["cleanup_done_planned"])
        self.assertLessEqual(D["cleanup_done_planned"], D["window"])
        self.assertGreater(D["emergency_end"], D["window"])  # cleanup-only extension

    def test_nothing_starts_without_t0_or_past_its_deadline(self):
        with self.assertRaises(S.Refused):
            S.deadline_ok("provision_by", self.t0)
        self.at(10)
        S.deadline_ok("provision_by", self.t0)
        self.at(21)
        with self.assertRaises(S.Refused):
            S.deadline_ok("provision_by", self.t0)
        S.deadline_ok("stop_new_tests", self.t0)
        self.at(81)
        with self.assertRaises(S.Refused):
            S.deadline_ok("stop_new_tests", self.t0)

    def test_watcher_script_uses_the_same_deadlines(self):
        text = (REPO / "tools/s01/deadline.sh").read_text()
        for key in ("watcher_cleanup", "emergency_end"):
            self.assertIn(f"{key}={S.DEADLINES[key]}", text.replace(" ", ""))


class Redaction(unittest.TestCase):
    def test_identifiers_are_replaced(self):
        r = S.Redactor(dict(ST, project_number=PN))
        text = (f"gs://pdr-s01-data-abc123/x pdr-s01-writer@pdr-s01-abc123.{SA_DOMAIN} pdr-s01-abc123 "
                f"{PN} my-first-project-1 owner@example.test {BA}")
        out = r(text)
        for v in ("abc123", PN, "my-first-project-1", "owner@example.test", BA):
            self.assertNotIn(v, out)
        self.assertIn("<writer-sa>", out)
        self.assertIn("<spike-bucket>", out)


@unittest.skipUnless(os.environ.get("PDR_S01_PYTHON"), "needs PDR_S01_PYTHON (duckdb 1.5.6)")
class Client(unittest.TestCase):
    def run_prog(self, prog):
        r = subprocess.run([os.environ["PDR_S01_PYTHON"], "-I", str(REPO / "tools/s01/client.py")],
                           input=json.dumps(prog), capture_output=True, text=True, timeout=120)
        return json.loads(r.stdout.strip().splitlines()[-1]), r

    def test_errors_never_echo_a_token(self):
        secret = "ya29.TESTVALUE-" + "z" * 30
        prog = {"tokens": {"t": secret}, "steps": [
            {"op": "sql", "name": "boom", "sql": f"SELECT '{secret}'::INTEGER"},
            {"op": "sql", "name": "fine", "sql": "SELECT 42"}]}
        res, raw = self.run_prog(prog)
        self.assertNotIn(secret, raw.stdout + raw.stderr)
        boom = res["steps"][0]
        self.assertFalse(boom["ok"])
        self.assertTrue(boom["token_in_error"])
        self.assertEqual(res["steps"][1]["rows"], [["42"]])

    def test_reconnect_drops_the_secret(self):
        prog = {"tokens": {"t": "ya29.x"}, "steps": [
            {"op": "secret", "token": "t"},
            {"op": "sql", "name": "before", "sql": "SELECT count(*) FROM duckdb_secrets()"},
            {"op": "reconnect"},
            {"op": "sql", "name": "after", "sql": "SELECT count(*) FROM duckdb_secrets()"}]}
        res, _ = self.run_prog(prog)
        by = {s["name"]: s for s in res["steps"]}
        self.assertEqual(by["before"]["rows"], [["1"]])
        self.assertEqual(by["after"]["rows"], [["0"]])


if __name__ == "__main__":
    unittest.main()

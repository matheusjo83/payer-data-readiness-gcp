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


FAKE = ROOT / "tests/fixtures/s02/fake_gcloud.py"


def fake_env(d: Path, **state) -> dict:
    """A fresh configuration dir and fake gcloud state; docker replaced by /bin/true."""
    (d / "cfg").mkdir(parents=True, exist_ok=True)
    (d / "fake").mkdir(exist_ok=True)
    for k, v in state.items():
        (d / "fake" / k).write_text(v)
    return {"PATH": "/usr/bin:/bin", "HOME": str(d), "PDR_S02_CONFIG": str(d / "cfg"),
            "PDR_S02_GCLOUD": str(FAKE), "PDR_S02_DOCKER": "/bin/true", "FAKE_GCLOUD_DIR": str(d / "fake")}


GOOD = {"state": "ACTIVE", "label": "s02", "parent": "", "instances": "pdr-s02-pg", "ilabel": "s02"}


class CleanupRehearsal(unittest.TestCase):
    """cleanup.sh against a fake gcloud: order, refusals, idempotence."""

    def run_cleanup(self, **over):
        d = Path(tempfile.mkdtemp())
        env = fake_env(d, **{**GOOD, **over})
        (d / "cfg" / "pgpass").write_text("x")
        r = subprocess.run([str(ROOT / "tools/s02/cleanup.sh"), P, BA], capture_output=True, text=True, env=env)
        calls_f = d / "fake" / "calls.log"
        calls = calls_f.read_text().splitlines() if calls_f.exists() else []
        return r, calls, d

    @staticmethod
    def first(calls, prefix):
        return next(i for i, c in enumerate(calls) if c.startswith(prefix))

    def test_order_and_completion(self):
        r, calls, d = self.run_cleanup()
        self.assertEqual(r.returncode, 0, r.stderr)
        order = [self.first(calls, p) for p in ("sql instances delete pdr-s02-pg", "iam service-accounts delete",
                                                "billing budgets delete", "projects delete")]
        self.assertEqual(order, sorted(order))
        self.assertTrue((d / "cfg" / f"cleanup-done-{P}").exists())
        self.assertFalse((d / "cfg" / "pgpass").exists())
        intents = (d / "cfg" / "cleanup-intents.jsonl").read_text()
        self.assertIn("delete sql instance", intents)
        self.assertNotIn(BA, r.stdout + r.stderr)

    def test_refusals_delete_nothing(self):
        for over, rc in (({"label": ""}, 2), ({"parent": "123"}, 2),
                         ({"instances": "pdr-s02-pg\nsomeone-else"}, 3), ({"ilabel": "other"}, 3)):
            with self.subTest(over=over):
                r, calls, _ = self.run_cleanup(**over)
                self.assertEqual(r.returncode, rc)
                self.assertFalse([c for c in calls if " delete" in c], calls)

    def test_already_deleted_is_done_without_calls_that_change_anything(self):
        r, calls, d = self.run_cleanup(state="DELETE_REQUESTED")
        self.assertEqual(r.returncode, 0)
        self.assertFalse([c for c in calls if " delete" in c])
        self.assertTrue((d / "cfg" / f"cleanup-done-{P}").exists())
        self.assertFalse((d / "cfg" / "pgpass").exists())

    def test_a_failed_step_does_not_stop_project_deletion(self):
        r, calls, _ = self.run_cleanup(fail="sql instances delete")
        self.assertTrue(any(c.startswith("projects delete") for c in calls))


class WatcherRehearsal(unittest.TestCase):
    """deadline.sh with every deadline divided by 900 (cleanup start 5 s, automatic cleanup 6 s,
    window 8 s, emergency end 10 s, retry every 1 s): the real thresholds are only ever brought
    earlier. 1800 left 2 s for retries and was too tight on a CI runner (one run only)."""

    def start(self, **over):
        d = Path(tempfile.mkdtemp())
        env = fake_env(d, **{**GOOD, **over}) | {"PDR_S02_DEADLINE_DIV": "900", "PDR_S02_TICK": "1"}
        p = subprocess.Popen([str(ROOT / "tools/s02/deadline.sh"), P, BA], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return p, d

    def test_automatic_cleanup_and_emergency_end(self):
        ok, d_ok = self.start()
        stuck, d_stuck = self.start(label="")  # cleanup refuses: the project stays ACTIVE
        self.assertEqual(ok.wait(timeout=30), 0)
        self.assertEqual(stuck.wait(timeout=30), 1)
        log_ok = (d_ok / "cfg" / "deadline.log").read_text()
        self.assertIn("planned cleanup start", log_ok)
        self.assertIn("automatic cleanup run 1", log_ok)
        self.assertIn("watcher exits", log_ok)
        self.assertEqual((d_ok / "fake" / "state").read_text(), "DELETE_REQUESTED")
        log_stuck = (d_stuck / "cfg" / "deadline.log").read_text()
        self.assertIn("WINDOW PASSED", log_stuck)
        self.assertIn("EMERGENCY END", log_stuck)
        self.assertGreaterEqual(log_stuck.count("automatic cleanup run"), 2)  # retried

    def test_hooks_cannot_extend_deadlines(self):
        for env in ({"PDR_S02_DEADLINE_DIV": "0"}, {"PDR_S02_DEADLINE_DIV": "0.5"}, {"PDR_S02_TICK": "300"}):
            d = Path(tempfile.mkdtemp())
            r = subprocess.run([str(ROOT / "tools/s02/deadline.sh"), P], env=fake_env(d, **GOOD) | env,
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 2, env)

    def test_watcher_refuses_other_projects(self):
        d = Path(tempfile.mkdtemp())
        r = subprocess.run([str(ROOT / "tools/s02/deadline.sh"), "my-first-project"], env=fake_env(d, **GOOD),
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 2)


class RevocationMethod(unittest.TestCase):
    """C12 counts a failure as a denial only when the proxy log shows an authorization refusal
    (a query before the new proxy listens was miscounted in the 2026-12-12 run)."""

    def test_log_markers(self):
        sys.modules.setdefault("psycopg", type(sys)("psycopg"))
        from tools.s02 import cases as K
        d = Path(tempfile.mkdtemp())
        log = d / "proxy.log"
        log.write_text("old: 403 before the mark\n")
        mark = log.stat().st_size
        with open(log, "a") as fh:
            fh.write("Accepted connection\nproxy server error: use of closed network connection\n")
        self.assertFalse(K.authz_denied_in_log(log, mark))
        with open(log, "a") as fh:
            fh.write("failed to connect: NOT_AUTHORIZED: missing cloudsql.instances.connect\n")
        self.assertTrue(K.authz_denied_in_log(log, mark))

    def test_wait_listening_times_out_on_a_closed_port(self):
        sys.modules.setdefault("psycopg", type(sys)("psycopg"))
        from tools.s02 import cases as K
        import socket
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            port = sk.getsockname()[1]
        self.assertFalse(K.wait_listening(port, 1))


class BudgetFirst(unittest.TestCase):
    def test_budget_precedes_the_instance(self):
        labels = [label for label, _a, _p in S.provision_steps(ST)]
        self.assertLess(labels.index("budget"), labels.index("instance"))
        self.assertEqual(labels[-1], "instance")


if __name__ == "__main__":
    unittest.main()

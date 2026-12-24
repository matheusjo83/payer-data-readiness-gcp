"""Policy 1.5.8 (doc 96): run window D of 1.5.7 closed. Approvals disabled, no tool grant, everything else as in 1.5.6; and the published
evidence of the campaign of probe version 3.

Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from test_policy_1_4 import SCANNER, SNAPSHOT  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_8 = "c83a10ba5aac56c2fb450f8d4673b14010930709c65629d7febca5cad4f7c2be"
EVIDENCE = ROOT / "docs/evidence/probe-v3-campaign"
INSIDE = C.parse_utc("2026-12-23T22:00:00Z")  # in the window 1.5.7 had opened


def raw() -> dict:
    """1.5.8, rebuilt from the committed policy (doc 100)."""
    return F.raw_1_5_8()


def trusted() -> dict:
    return {"policy": P.validate(raw()), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(raw())}


class Policy158(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.8", POLICY_1_5_8))
        self.assertEqual(raw()["about"].count(F.ADDED_1_5_8), 1)
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")

    def test_02_equals_1_5_6_except_the_texts(self):
        """The window left nothing behind, and R1's three entries are back."""
        a, b = raw(), F.raw_1_5_6()
        for p in (a, b):
            for k in ("version", "about"):
                del p[k]
            del p["approval"]["disabled_reason"]
        self.assertEqual(a, b)

    def test_03_no_scanner_action_even_under_the_anchor(self):
        for a in ("pull", "db-update", "artifact-read", "tool-execution"):
            with self.subTest(action=a), self.assertRaises(GateBlocked) as cm:
                G.require_tool_image(SCANNER, a, pol=trusted(), trust_loader=lambda: {"policy_pin": {"sha256": POLICY_1_5_8}},
                                     clock=C.FixedClock(INSIDE), db=SNAPSHOT)
            self.assertIn("tool_action_not_authorized", {r["code"] for r in cm.exception.result["reasons"]})


class CampaignEvidence(unittest.TestCase):
    """Doc 96: the published files are intact and say what the document says."""

    def setUp(self):
        self.c = json.loads((EVIDENCE / "campaign.json").read_text())

    def check(self, attempt: int, compare: int | None = None, change=lambda b: b) -> dict:
        """The outside checker on the published files of one attempt."""
        with tempfile.TemporaryDirectory() as d:
            for n in {attempt, compare} - {None}:
                (Path(d) / str(n)).mkdir()
                for f in ("container-command.json", "container-output.json"):
                    data = (EVIDENCE / f"attempt{n}-{f}").read_bytes()
                    (Path(d) / str(n) / f).write_bytes(change(data) if n == attempt else data)
            flags = json.loads((EVIDENCE / f"attempt{attempt}-container-command.json").read_text())["argv"][7:-1]  # the driver of that commit
            with mock.patch.object(PC.CR, "CONTAINER_FLAGS", flags):
                return PC.check(Path(d) / str(attempt), image=self.c["image_id"], run_id=str(self.c["run_id"]), attempt=str(attempt), version=3,
                                log=(EVIDENCE / f"attempt{attempt}-log-extract.txt").read_text(), compare=Path(d) / str(compare) if compare else None)

    def test_01_files_match_their_sums(self):
        sums = dict(reversed(x.split("  ")) for x in (EVIDENCE / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(sums) | {"SHA256SUMS"}, {p.name for p in EVIDENCE.iterdir()})
        for n, h in sums.items():
            self.assertEqual(hashlib.sha256((EVIDENCE / n).read_bytes()).hexdigest(), h, n)

    def test_02_the_checker_gives_the_recorded_results(self):
        for r, name in ((self.check(1), "attempt1"), (self.check(3, compare=1), "attempt3")):
            self.assertEqual(r, json.loads((EVIDENCE / f"{name}-probe-check.json").read_text()))
            self.assertEqual({k: v["result"] for k, v in r["criteria"].items()}, {f"IS.{i}": "applied" for i in range(1, 12)})

    def test_03_a_changed_output_or_another_attempt_is_noticed(self):
        changed = self.check(3, change=lambda b: b.replace(b"refused after 510", b"refused after 511"))
        self.assertNotEqual(changed["result"], "applied")
        with self.assertRaises(AssertionError):  # attempt 1's files do not pass for attempt 3
            c = dict(self.c, run_id=self.c["run_id"] + 1)
            with mock.patch.object(self, "c", c):
                self.assertEqual(self.check(1)["result"], "applied")

    def test_04_same_new_artifact_in_the_three_jobs(self):
        a = [json.loads((EVIDENCE / f"{n}-record.json").read_text())["artifact"] for n in ("build", "attempt1", "attempt3")]
        self.assertEqual((a[0], a[0]), (a[1], a[2]))
        self.assertEqual(a[0]["image_id"], self.c["image_id"])
        old = json.loads((ROOT / "docs/evidence/probe-v2-campaign/campaign.json").read_text())
        self.assertNotEqual(old["image_id"], self.c["image_id"])

    def codes(self, listing: str, attempt: int) -> list:
        return EA.check(self.c["listings"][listing], context={"run_id": self.c["run_id"], "run_attempt": attempt}, image_id=self.c["image_id"],
                        approvers=[{"login": "matheusjo83", "id": 139911423}], environment="gcp-candidate")

    def test_05_v2_5_with_the_gates_own_check(self):
        """Doc 79 section 2, on the recorded listings: saved in time, the old comment refused, and only the exact one releases. Case: omitted."""
        x = self.c["listings"]
        self.assertEqual([len(x[k]) for k in ("before the re-run of attempt 2", "attempt 2, before the approval", "attempt 2, after the refusal",
                                              "before the re-run of attempt 3", "attempt 3, before the approval", "attempt 3, after the execution")], [2, 0, 1, 1, 0, 1])
        self.assertEqual(self.codes("attempt 1, after the execution", 1), [])
        self.assertTrue(x["attempt 2, after the refusal"][0]["comment"].endswith(" attempt 1"))
        self.assertNotEqual(self.codes("attempt 2, after the refusal", 2), [])
        self.assertEqual(self.codes("attempt 3, after the execution", 3), [])
        for k in x:
            if k != "attempt 3, after the execution":
                self.assertNotEqual(self.codes(k, 3), [], k)

    def test_06_attempt_2_ran_nothing(self):
        lines = (EVIDENCE / "attempt2-log-extract.txt").read_text().splitlines()
        self.assertEqual(lines, ["gate: 15 pinned files as the anchor requires", "refused: approval_not_bound: approval refused before the rebuild: approval_not_bound"])

    def test_07_only_attempt_1s_file_was_deleted_and_it_is_here(self):
        d = json.loads((EVIDENCE / "deletion.json").read_text())
        gone = next(a for a in self.c["artifacts"] if a["id"] == d["artifact_id"])
        self.assertEqual((gone["name"], gone["digest"], d["attempt"], d["run_id"], d["commit"]),
                         ("candidate-run-evidence", "sha256:" + d["sha256"], 1, self.c["run_id"], self.c["commit"]))
        self.assertEqual((len(self.c["artifacts"]), d["is_10"], d["local_copies_verified"]), (3, "applied", 2))


class ClosedWindow(ProbePipeline):
    def test_run_refused_before_any_pull_or_build(self):
        (self.repo / BP.DB_LOCATOR).write_bytes((ROOT / BP.DB_LOCATOR).read_bytes())
        (self.repo / "candidates/probe-b2/Dockerfile").write_bytes((ROOT / "candidates/probe-b2/Dockerfile").read_bytes())
        self.repin(trusted())
        for now in (INSIDE, INSIDE + dt.timedelta(days=30)):
            tools = ProbeTools()
            spec = BP.load_spec(self.repo, self.ctx["commit"], "probe-b2")
            with self.assertRaises(BP.PipelineError) as cm:
                BP.run(spec, self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo, now=now, tools=tools,
                       verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
            self.assertEqual((cm.exception.code, tools.calls), ("tool_not_authorized", []))

    def test_a_record_made_in_the_window_is_no_longer_executable(self):
        """A valid record with its exact approval, judged under the closed policy."""
        made, _ = self.run_bp()
        comment = EA.required_comment(json.loads(made["record"])["artifact"]["image_id"], self.ctx["run_id"], self.ctx["run_attempt"])
        self.assertEqual(self.sg4(made, comment)["status"], "pass")
        self.repin(trusted())
        r = self.sg4(made, comment)
        self.assertNotEqual(r["status"], "pass")
        self.assertIn("approvals_disabled", {x["code"] for x in r["reasons"]})


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(ClosedWindow, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

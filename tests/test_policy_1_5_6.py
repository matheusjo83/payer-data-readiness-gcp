"""Policy 1.5.6 (doc 93): run window C of 1.5.5 closed. Approvals disabled, no tool grant, everything else as in 1.5.4; and the published
evidence of the campaign of probe version 2, which stopped at IS.7.

Replaced by policy 1.5.7 (doc 95): these tests run on 1.5.6 rebuilt from the committed policy and checked by its digest.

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

POLICY_1_5_6 = "3a33f731247c17d062a8359ecd70fca37c85e960bfed128c7720570dfe5e563b"
EVIDENCE = ROOT / "docs/evidence/probe-v2-campaign"
INSIDE = C.parse_utc("2026-12-23T22:00:00Z")  # in the window 1.5.5 had opened


raw = F.raw_1_5_6


def trusted() -> dict:
    return {"policy": P.validate(raw()), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(raw())}


class Policy156(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.6", POLICY_1_5_6))
        self.assertEqual(raw()["about"].count(F.ADDED_1_5_6), 1)
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")

    def test_02_equals_1_5_4_except_the_texts(self):
        """The window left nothing behind, and R1's three entries are back."""
        a, b = raw(), F.raw_1_5_4()
        for p in (a, b):
            for k in ("version", "about"):
                del p[k]
            del p["approval"]["disabled_reason"]
        self.assertEqual(a, b)

    def test_03_no_scanner_action_even_under_the_anchor(self):
        for a in ("pull", "db-update", "artifact-read", "tool-execution"):
            with self.subTest(action=a), self.assertRaises(GateBlocked) as cm:
                G.require_tool_image(SCANNER, a, pol=trusted(), trust_loader=lambda: {"policy_pin": {"sha256": POLICY_1_5_6}},
                                     clock=C.FixedClock(INSIDE), db=SNAPSHOT)
            self.assertIn("tool_action_not_authorized", {r["code"] for r in cm.exception.result["reasons"]})


class CampaignEvidence(unittest.TestCase):
    """Doc 93: the published files are intact and say what the document says."""

    def setUp(self):
        self.c = json.loads((EVIDENCE / "campaign.json").read_text())

    def check(self, folder=EVIDENCE) -> dict:
        flags = json.loads((EVIDENCE / "container-command.json").read_text())["argv"][7:-1]  # the driver of that commit
        with mock.patch.object(PC.CR, "CONTAINER_FLAGS", flags):
            return PC.check(folder, image=self.c["image_id"], run_id=str(self.c["run_id"]), attempt="1", log=(EVIDENCE / "execute-log-extract.txt").read_text(),
                            version=2)  # the probe of that campaign

    def test_01_files_match_their_sums(self):
        sums = dict(reversed(x.split("  ")) for x in (EVIDENCE / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(sums) | {"SHA256SUMS"}, {p.name for p in EVIDENCE.iterdir()})
        for n, h in sums.items():
            self.assertEqual(hashlib.sha256((EVIDENCE / n).read_bytes()).hexdigest(), h, n)

    def test_02_the_checker_gives_the_recorded_result_and_it_is_not_a_pass(self):
        r = self.check()
        self.assertEqual(r, json.loads((EVIDENCE / "probe-check.json").read_text()))
        self.assertEqual(r["result"], "inconclusive")
        self.assertEqual({k for k, v in r["criteria"].items() if v["result"] != "applied"}, {"IS.7"})
        self.assertIn("ENOENT", r["criteria"]["IS.7"]["detail"])

    def test_03_editing_the_result_is_noticed(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("container-command.json", "container-output.json"):
                (Path(d) / n).write_bytes((EVIDENCE / n).read_bytes().replace(b"inconclusive", b"applied"))
            self.assertNotEqual(self.check(Path(d))["criteria"]["IS.10"]["result"], "applied")

    def test_04_same_artifact_in_the_two_jobs(self):
        a, b = (json.loads((EVIDENCE / f"{n}-record.json").read_text()) for n in ("build", "attempt1"))
        self.assertEqual(a["artifact"], b["artifact"])
        self.assertEqual(a["artifact"]["image_id"], self.c["image_id"])

    def test_05_one_attempt_two_approvals_nothing_deleted(self):
        one = [{"login": "matheusjo83", "id": 139911423}]
        ctx = {"run_id": self.c["run_id"], "run_attempt": 1}
        kw = {"image_id": self.c["image_id"], "approvers": one, "environment": "gcp-candidate"}
        self.assertEqual(EA.check(self.c["listing_after_execute"], context=ctx, **kw), [])
        self.assertNotEqual(EA.check(self.c["listing_after_build"], context=ctx, **kw), [])
        self.assertNotEqual(EA.check(self.c["listing_after_execute"], context=dict(ctx, run_attempt=2), **kw), [])
        self.assertEqual((self.c["attempts"], len(self.c["listing_after_execute"]), len(self.c["artifacts"])), (1, 2, 2))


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

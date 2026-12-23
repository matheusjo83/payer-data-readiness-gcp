"""Policy 1.5.4 (doc 78): run window B of 1.5.3 closed. Approvals disabled, no tool grant, everything else unchanged; and the
published evidence of the probe campaign.

Superseded by policy 1.5.5 (doc 92): these tests run on 1.5.4 rebuilt from the committed policy and checked by its digest.
Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from test_policy_1_4 import ADDED_1_5_4, SCANNER, SNAPSHOT  # noqa: E402
from test_policy_1_4 import raw_1_5_2  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_4 = "ca8f4ebdf8fa994f43b8b87b97800a48f6dea82b1b1faa3732598192a6d82da4"
EVIDENCE = ROOT / "docs/evidence/probe-b2-campaign"
INSIDE = C.parse_utc("2026-12-23T18:00:00Z")  # in the window 1.5.3 had opened


raw = F.raw_1_5_4


def trusted() -> dict:
    return {"policy": P.validate(raw()), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(raw())}


class Policy154(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.4", POLICY_1_5_4))
        self.assertEqual(raw()["about"].count(ADDED_1_5_4), 1)
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")

    def test_02_equals_1_5_2_except_the_texts(self):
        """The window left nothing behind: only version, description and the reason text differ from 1.5.2."""
        a, b = raw(), raw_1_5_2()
        for p in (a, b):
            for k in ("version", "about"):
                del p[k]
            del p["approval"]["disabled_reason"]
        self.assertEqual(a, b)

    def test_03_no_scanner_action_even_under_the_anchor(self):
        for a in ("pull", "db-update", "artifact-read", "tool-execution"):
            with self.subTest(action=a), self.assertRaises(GateBlocked) as cm:
                G.require_tool_image(SCANNER, a, pol=trusted(), trust_loader=lambda: {"policy_pin": {"sha256": POLICY_1_5_4}},
                                     clock=C.FixedClock(INSIDE), db=SNAPSHOT)
            self.assertIn("tool_action_not_authorized", {r["code"] for r in cm.exception.result["reasons"]})


class CampaignEvidence(unittest.TestCase):
    """Doc 78: the published files are intact and say what the document says. It does not re-validate V1 or V2."""

    def setUp(self):
        self.c = json.loads((EVIDENCE / "campaign.json").read_text())
        self.rec = {n: json.loads((EVIDENCE / f"{n}-record.json").read_text()) for n in ("run1-build", "run1-attempt4", "run2-build")}

    def test_01_files_match_their_sums(self):
        sums = dict(reversed(x.split("  ")) for x in (EVIDENCE / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(sums) | {"SHA256SUMS"}, {p.name for p in EVIDENCE.iterdir()})
        for n, h in sums.items():
            self.assertEqual(hashlib.sha256((EVIDENCE / n).read_bytes()).hexdigest(), h, n)

    def test_02_same_artifact_three_times_and_only_scan_hashes_differ(self):
        a, b, c = self.rec.values()
        self.assertTrue(a["artifact"] == b["artifact"] == c["artifact"])
        self.assertEqual(a["artifact"]["image_id"], self.c["image_id"])
        for x, y in ((a, b), (a, c), (b, c)):
            self.assertEqual({k for k in x["evidence"] if x["evidence"][k] != y["evidence"][k]},
                             {"compiled_scan_sha256", "conventional_scan_sha256", "stages"})
            self.assertEqual({k for k, v in x["evidence"]["stages"].items() if v != y["evidence"]["stages"][k]}, {"SG1"})

    def test_03_recorded_listings_give_the_recorded_decision(self):
        """The gate's own check, on the listing each attempt had: only run 1, attempt 4 is bound."""
        got = {}
        for run in self.c["runs"]:
            for a in run["attempts"]:
                r = EA.check(a["listing"], image_id=self.c["image_id"], context={"run_id": run["run_id"], "run_attempt": a["attempt"]},
                             approvers=[{"login": "matheusjo83", "id": 139911423}], environment="gcp-candidate")
                got[run["run_id"], a["attempt"]] = [x[0] for x in r]
                self.assertEqual(a["result"].startswith("run: pass"), not r)
        no = ["approval_not_bound"]
        self.assertEqual(got, {(51365456453, 1): no, (51365456453, 2): no, (51365456453, 3): no, (51365456453, 4): [], (51371076332, 1): no})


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

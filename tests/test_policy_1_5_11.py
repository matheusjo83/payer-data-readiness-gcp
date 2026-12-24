"""Policy 1.5.11 (doc 103): run window E of 1.5.10 closed. Approvals disabled, no tool grant, everything else as in 1.5.9; the two temporary
triages gone; and the published evidence of the campaign of probe version 4.

Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from test_policy_1_4 import SCANNER  # noqa: E402
import test_probe_high_triage as HT  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_11 = "0b24a3a08ecd78414ac7e3e84c443ae79c9ffe848dcec4fb6dddfc30a12ae0ff"
EVIDENCE = ROOT / "docs/evidence/probe-v4-campaign"
DOC = (ROOT / "docs/103-policy-1-5-11-window-e-closed.md").read_text()
INSIDE = C.parse_utc("2026-12-24T14:00:00Z")  # in the window 1.5.10 had opened
SQLITE = ("CVE-2026-154739", "CVE-2026-154740")


def raw() -> dict:
    return json.loads((ROOT / P.POLICY_PATH).read_text())


def trusted() -> dict:
    return {"policy": P.validate(raw()), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(raw())}


class Policy1511(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.11", POLICY_1_5_11))
        self.assertEqual(raw()["about"].count(F.ADDED_1_5_11), 1)
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")
        self.assertIn(POLICY_1_5_11, DOC)

    def test_02_equals_1_5_9_except_the_texts(self):
        """The window left nothing behind, and R1's three entries are back."""
        a, b = raw(), F.raw_1_5_9()
        for p in (a, b):
            for k in ("version", "about"):
                del p[k]
            del p["approval"]["disabled_reason"]
        self.assertEqual(a, b)

    def test_03_no_scanner_action_even_under_the_anchor(self):
        for a in ("pull", "db-update", "artifact-read", "tool-execution"):
            with self.subTest(action=a), self.assertRaises(GateBlocked) as cm:
                G.require_tool_image(SCANNER, a, pol=trusted(), trust_loader=lambda: {"policy_pin": {"sha256": POLICY_1_5_11}},
                                     clock=C.FixedClock(INSIDE), db=F.DB_E)
            self.assertIn("tool_action_not_authorized", {r["code"] for r in cm.exception.result["reasons"]})


class TemporaryTriages(unittest.TestCase):
    def test_01_no_trace_in_what_the_gate_reads(self):
        for f in (ROOT / "security").rglob("*"):
            if f.is_file():
                self.assertFalse([c for c in SQLITE if c in f.name or c in f.read_text()], f)

    def test_02_both_findings_block_again(self):
        for c in SQLITE:
            self.assertEqual(HT.Gate.sg1(None, [*HT.KNOWN, HT.finding(c, c, ("sqlite-libs", "3.55.0-r0"), "High")]), ("block", {"high_not_evaluated"}))

    def test_03_the_record_says_what_was_used(self):
        r = json.loads((EVIDENCE / "triage-of-the-window.json").read_text())
        self.assertEqual({k.split("|")[0] for k in r["entries"]}, set(SQLITE))
        rec = json.loads((EVIDENCE / "execute-record.json").read_text())
        for e in r["entries"].values():
            self.assertEqual(e["valid_until"], "2026-12-24T15:00:00Z")
            self.assertEqual((e["bound_to"]["recipe"], e["bound_to"]["probe"]),
                             (rec["artifact"]["build"]["dockerfile_sha256"], rec["artifact"]["components"]["opt/probe/probe.py"]))
        ran = json.loads((ROOT / "docs/evidence/window-e/static-reach-sqlite.json").read_text())["program_sha256"]
        self.assertEqual(ran, rec["artifact"]["components"]["opt/probe/probe.py"])  # the analysis was of the program that ran


class CampaignEvidence(unittest.TestCase):
    """Doc 103: the published files are intact and say what the document says."""

    def setUp(self):
        self.c = json.loads((EVIDENCE / "campaign.json").read_text())
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def check(self, name: str = "", change=lambda b: b, **kw) -> dict:
        """The outside checker on the published files; `change` alters the one called `name`."""
        for f in EVIDENCE.iterdir():
            (self.dir / f.name.removeprefix("execute-")).write_bytes(change(f.read_bytes()) if f.name == name else f.read_bytes())
        return PC.check(self.dir, **dict(dict(image=self.c["image_id"], run_id=str(self.c["run_id"]), attempt="1", version=4,
                                              log=(self.dir / "log-extract.txt").read_text(), summary=self.dir / "build-summary.txt"), **kw))

    def test_01_files_match_their_sums(self):
        sums = dict(reversed(x.split("  ")) for x in (EVIDENCE / "SHA256SUMS").read_text().splitlines())
        self.assertEqual(set(sums) | {"SHA256SUMS"}, {p.name for p in EVIDENCE.iterdir()})
        for n, h in sums.items():
            self.assertEqual(hashlib.sha256((EVIDENCE / n).read_bytes()).hexdigest(), h, n)

    def test_02_the_checker_gives_the_recorded_result(self):
        r = self.check()
        self.assertEqual(r, json.loads((EVIDENCE / "probe-check.json").read_text()))
        self.assertEqual({k: v["result"] for k, v in r["criteria"].items()},
                         dict.fromkeys([*(f"IS.{i}" for i in range(1, 12)), "HC.1", "HC.2", "EV.1", "EV.2"], "applied"))

    def test_03_a_change_or_another_run_is_noticed(self):
        for name, a, b in (("execute-container-output.json", b"refused after 510", b"refused after 511"),
                           ("execute-container-command.json", b'"--no-healthcheck", ', b""),
                           ("execute-what-runs.txt", b"DISABLED by the gate", b"enabled by the gate"),
                           ("build-summary.txt", b"hidden: not classified as safe to show", b'"' + PC.HIDDEN_VALUE.encode() + b'"')):
            with self.subTest(name):
                self.assertIn(a, (EVIDENCE / name).read_bytes())
                self.assertNotEqual(self.check(name, lambda d, a=a, b=b: d.replace(a, b))["result"], "applied")
        self.assertNotEqual(self.check(run_id=str(self.c["run_id"] + 1))["result"], "applied")

    def test_04_same_new_artifact_in_both_jobs(self):
        a, b = [json.loads((EVIDENCE / f"{n}-record.json").read_text()) for n in ("build", "execute")]
        self.assertEqual((a["artifact"], a["policy"], a["verifier"]), (b["artifact"], b["policy"], b["verifier"]))
        self.assertEqual((a["artifact"]["image_id"], a["policy"]["version"]), (self.c["image_id"], "1.5.10"))
        for old in ("probe-v2-campaign", "probe-v3-campaign"):
            self.assertNotEqual(json.loads((ROOT / f"docs/evidence/{old}/campaign.json").read_text())["image_id"], self.c["image_id"])

    def test_05_one_attempt_two_approvals_with_the_exact_comments(self):
        x, ctx = self.c["listings"], {"run_id": self.c["run_id"], "run_attempt": 1}
        self.assertEqual((self.c["run_attempt"], [len(v) for v in x.values()]), (1, [0, 1, 2]))
        self.assertEqual({a["environments"][0]["name"]: a["comment"] for a in x["after the execution"]},
                         {"gcp-candidate-build": f"build probe-b2 run {ctx['run_id']} attempt 1", "gcp-candidate": EA.required_comment(self.c["image_id"], ctx["run_id"], 1)})
        self.assertEqual(x["after the build"], [a for a in x["after the execution"] if a["environments"][0]["name"] == "gcp-candidate-build"])
        codes = lambda k: EA.check(x[k], context=ctx, image_id=self.c["image_id"], approvers=[{"login": "matheusjo83", "id": 139911423}], environment="gcp-candidate")  # noqa: E731
        self.assertEqual(codes("after the execution"), [])
        self.assertNotEqual(codes("after the build"), [])  # approval 1 does not release the execution

    def test_06_the_pin_step_came_first_and_the_cleanup_ran(self):
        self.assertEqual(set(self.c["jobs"]), {"build", "execute"})
        for n, j in self.c["jobs"].items():
            at = lambda t: next(i for i, s in enumerate(j["steps"]) if t in s[1])  # noqa: E731,B023
            self.assertEqual({s[2] for s in j["steps"]}, {"success"}, n)
            self.assertTrue(at("GATE-PIN") < at("Build and evaluate" if n == "build" else "Rebuild, verify") < at("Cleanup"), n)
            self.assertEqual((EVIDENCE / f"{n}-log-extract.txt").read_text().splitlines()[0], "gate: 16 pinned files as the anchor requires")

    def test_07_inside_the_window_and_the_hidden_value_is_nowhere(self):
        t = [C.parse_utc(self.c["dispatched_at"]), *(C.parse_utc(j[k]) for j in self.c["jobs"].values() for k in ("started_at", "completed_at"))]
        self.assertTrue(C.parse_utc("2026-12-24T11:30:00Z") < min(t) and max(t) < C.parse_utc("2026-12-24T13:45:00Z"))
        for f in EVIDENCE.iterdir():
            self.assertFalse([x for x in PC.forms(PC.HIDDEN_VALUE) if x in f.read_text().casefold()], f.name)

    def test_08_the_document_keeps_the_limits(self):
        for x in ("It does not show that Docker would have run the check without the option", "V2.3 stays not passed", "R1 stays blocked", str(self.c["run_id"])):
            self.assertIn(x, DOC)


class ClosedWindow(ProbePipeline):
    def test_run_refused_before_any_pull_or_build(self):
        (self.repo / BP.DB_LOCATOR).write_bytes((ROOT / BP.DB_LOCATOR).read_bytes())
        (self.repo / "candidates/probe-b2/Dockerfile").write_bytes((ROOT / "candidates/probe-b2/Dockerfile").read_bytes())
        self.repin(trusted())
        for now in (INSIDE, INSIDE + dt.timedelta(days=30)):
            tools = ProbeTools()
            with self.assertRaises(BP.PipelineError) as cm:
                BP.run(BP.load_spec(self.repo, self.ctx["commit"], "probe-b2"), self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo,
                       now=now, tools=tools, verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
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

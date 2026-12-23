"""Policy 1.5.7 (doc 95): run window D, for version 3 of the B2 probe only. Policy 1.5.6 plus approvals and four grants, and without the
three entries that would let R1 be pulled or built.

Closed by policy 1.5.8 (doc 96): these tests run on 1.5.7 rebuilt from the committed policy and checked by its digest.

Clocks are fixed, so the result does not depend on the day. Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from test_policy_1_4 import SCANNER, SNAPSHOT  # noqa: E402
from test_policy_1_5 import BASE  # noqa: E402
from test_policy_1_5_6 import POLICY_1_5_6  # noqa: E402
from test_probe_high_triage import COLLECTED, EVIDENCE, KNOWN, TRIAGE  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate import unknown_severity as US  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_7 = "ac7f2a54defb65b5a0b54c05c10d3eb3ca615267fb669b64499c1cecac84b43b"
START, END = C.parse_utc("2026-12-23T21:45:00Z"), C.parse_utc("2026-12-24T06:20:00Z")
SECOND, JOB_LIMIT = dt.timedelta(seconds=1), dt.timedelta(hours=4)
ACTIONS = ("pull", "db-update", "artifact-read", "tool-execution")
PINNED = {"policy_pin": {"sha256": POLICY_1_5_7}}
DOC = ROOT / "docs" / "95-policy-1-5-7-run-window-d.md"


raw = F.raw_1_5_7


def trusted(p: dict | None = None) -> dict:
    p = p or raw()
    return {"policy": P.validate(p), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(p)}


def codes(call) -> set:
    try:
        call()
    except GateBlocked as e:
        return {r["code"] for r in e.result["reasons"]}
    return set()


def tool(action, at=START, *, loader=lambda: PINNED, db=SNAPSHOT, ref=SCANNER) -> set:
    return codes(lambda: G.require_tool_image(ref, action, pol=trusted(), trust_loader=loader, clock=C.FixedClock(at), db=db))


class Policy157(unittest.TestCase):
    def test_01_digest_and_version(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.7", POLICY_1_5_7))
        self.assertEqual(raw()["about"].count(F.ADDED_1_5_7), 1)

    def test_02_nothing_but_the_run_window_and_the_absence_of_r1(self):
        self.assertEqual(P.digest(F.raw_1_5_6()), POLICY_1_5_6)
        a, b = raw(), F.raw_1_5_6()
        self.assertEqual({k for k in a if a[k] != b[k]}, {"version", "about", "approval", "tool_grants", "build_authorizations", "pull_authorizations"})
        self.assertEqual({k for k in b["approval"] if a["approval"].get(k) != b["approval"][k]}, {"enabled", "disabled_reason"})
        for k, gone in (("build_authorizations", F.R1_BUILDS), ("pull_authorizations", F.R1_PULLS)):  # removals only
            self.assertEqual([x for x in b[k] if x not in gone], a[k])
        for k in ("severity", "kev", "high", "required_scans", "vulnerability_db"):  # rule A
            self.assertEqual(a[k], b[k])

    def test_03_exactly_four_grants_of_the_scanner(self):
        self.assertEqual(F.committed_state(P.validate(raw())), "run-window")
        self.assertEqual(raw()["tool_grants"], [
            {"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64", "valid_from": C.fmt_utc(START),
             "valid_until": C.fmt_utc(END), "network": a in ("pull", "db-update"), "db": SNAPSHOT if a == "tool-execution" else None} for a in ACTIONS])

    def test_04_window_inside_every_validity(self):
        self.assertLessEqual(END - START, dt.timedelta(hours=24))
        self.assertLessEqual(END, C.parse_utc(SNAPSHOT["built"]) + dt.timedelta(hours=raw()["vulnerability_db"]["max_age_hours_at_execution"]))
        with mock.patch.object(BP, "git_bytes", return_value=(ROOT / BP.DB_LOCATOR).read_bytes()):
            loc = BP.load_db_locator(ROOT, "HEAD")
        self.assertEqual({k: loc[k] for k in ("sha256", "built")}, SNAPSHOT)
        self.assertLess(END, COLLECTED + US.MAX_AGE)
        for at in (START, END):
            why, got = US.check([F.scan(*KNOWN)], TRIAGE, EVIDENCE, block={"Critical"}, now=at)
            self.assertEqual((why, len(got["accepted"])), ([], 3))

    def test_05_edges_and_another_snapshot(self):
        for a in ACTIONS:
            self.assertEqual((tool(a), tool(a, END - SECOND)), (set(), set()), a)
            self.assertEqual((tool(a, START - SECOND), tool(a, END)), ({"tool_grant_expired"}, {"tool_grant_expired"}), a)
        self.assertEqual(tool("tool-execution", db=dict(SNAPSHOT, sha256="0" * 64)), {"db_mismatch"})

    def test_06_nothing_without_the_runner_anchor_and_only_the_scanner(self):
        for a in ACTIONS:
            self.assertEqual(tool(a, loader=lambda: None), {"trust_root_not_configured"}, a)
            self.assertIn("policy_not_pinned", tool(a, loader=lambda: {"policy_pin": {"sha256": POLICY_1_5_6}}), a)  # another pin
        syft = next(t["reference"] for t in raw()["tool_authorizations"] if t["role"] == "sbom")
        self.assertEqual(tool("pull", ref=syft), {"tool_action_not_authorized"})

    def test_07_only_the_probe_can_be_pulled_or_built(self):
        found = {}
        for d in sorted((ROOT / "candidates").glob("*/Dockerfile")):
            image = json.loads((ROOT / BP.SPEC_DIR / f"{d.parent.name}.json").read_text())["build"]["image"]
            for name, p in (("window", raw()), ("before", F.raw_1_5_6())):
                r = SG2.check("t", image=image, dockerfile=d.read_text(), pol=trusted(p))
                pulls = [codes(lambda ref=ref: G.require_pull(ref, pol=trusted(p), purpose="candidate-base")) for ref in SG2.external_images(d.read_text())]
                found[d.parent.name, name] = (r["status"] == "pass", all(not x for x in pulls), any(not x for x in pulls))
        self.assertEqual(found, {("probe-b2", "window"): (True, True, True), ("probe-b2", "before"): (True, True, True),
                                 ("duckdb-d", "window"): (False, False, False), ("duckdb-d", "before"): (True, True, True)})
        self.assertIsNone(json.loads((ROOT / BP.SPEC_DIR / "duckdb-d.json").read_text())["triage"])  # SG1 would refuse it too

    def test_08_the_document_says_what_the_files_say(self):
        doc = DOC.read_text()
        for f in ("candidates/probe-b2/probe.py", "candidates/probe-b2/Dockerfile", "candidates/probe-b2/inventory.json", "security/candidates/probe-b2.triage.json",
                  "tools/security/gate/producers.py", "tools/evidence/probe_check.py"):
            self.assertRegex(doc, rf"\| `{re.escape(f)}` \| `[0-9a-f]{{64}}` \|")  # a record of the campaign's commit: the files may change later
        for x in (POLICY_1_5_7, SNAPSHOT["sha256"], C.fmt_utc(START), C.fmt_utc(END)):
            self.assertIn(x, doc)
        rows = re.findall(r"^\| [^|]+ \| \**(2026-12-\d\d \d\d:\d\d)\** \| \**(2026-12-\d\d \d\d:\d\d)\** \|", doc, re.M)
        self.assertEqual(len(rows), 6)
        for utc, brasilia in rows:
            t = [dt.datetime.strptime(x, "%Y-%m-%d %H:%M") for x in (utc, brasilia)]
            self.assertEqual(t[0] - t[1], dt.timedelta(hours=3), utc)
        self.assertIn(C.fmt_utc(END - JOB_LIMIT)[:16].replace("T", " "), [r[0] for r in rows])  # last start


class ProbeVersion3(unittest.TestCase):
    """What the change of the probe affects, and that nothing of version 2 counts for version 3 (doc 95)."""
    CAMPAIGN = ROOT / "docs/evidence/probe-v2-campaign"

    def test_01_the_component_and_the_inventory_name_version_3(self):
        probe = (ROOT / "candidates/probe-b2/probe.py").read_bytes()
        inventory = json.loads((ROOT / "candidates/probe-b2/inventory.json").read_text())
        self.assertIn(b"\nVERSION = 3\n", probe)
        self.assertEqual([(a["name"], a["sha256"]) for a in inventory["artifacts"]], [("opt/probe/probe.py", hashlib.sha256(probe).hexdigest())])
        old = json.loads((self.CAMPAIGN / "build-record.json").read_text())["artifact"]["components"]
        self.assertNotEqual(old["opt/probe/probe.py"], inventory["artifacts"][0]["sha256"])

    def test_02_the_recipe_and_its_authorization_did_not_change(self):
        got = hashlib.sha256((ROOT / "candidates/probe-b2/Dockerfile").read_bytes()).hexdigest()
        self.assertEqual([b["dockerfile_sha256"] for b in raw()["build_authorizations"]], [got])
        self.assertEqual(json.loads((self.CAMPAIGN / "build-record.json").read_text())["artifact"]["build"]["dockerfile_sha256"], got)

    def test_03_the_result_of_version_2_is_refused(self):
        c = json.loads((self.CAMPAIGN / "campaign.json").read_text())
        flags = json.loads((self.CAMPAIGN / "container-command.json").read_text())["argv"][7:-1]
        with mock.patch.object(PC.CR, "CONTAINER_FLAGS", flags):
            r = PC.check(self.CAMPAIGN, image=c["image_id"], run_id=str(c["run_id"]), attempt="1", log=(self.CAMPAIGN / "execute-log-extract.txt").read_text())
        self.assertEqual((r["result"], r["criteria"]["IS.10"]["cause"]), ("inconclusive", "lines_malformed"))
        self.assertEqual({v.get("cause") for k, v in r["criteria"].items() if k != "IS.10"}, {"not_checked"})  # not one criterion is taken over

    def test_04_the_document_names_the_image_of_version_2_as_a_stop(self):
        self.assertIn(json.loads((self.CAMPAIGN / "campaign.json").read_text())["image_id"], DOC.read_text())


class ProbeWithCommittedPolicy(ProbePipeline):
    """The probe with the committed recipe, triage, policy and locator, under a synthetic anchor. The fake download is not the real database:
    inside the window the run passes every authorization and stops at the archive's hash."""

    def attempt(self, now: dt.datetime):
        (self.repo / BP.DB_LOCATOR).write_bytes((ROOT / BP.DB_LOCATOR).read_bytes())
        (self.repo / "candidates/probe-b2/Dockerfile").write_bytes((ROOT / "candidates/probe-b2/Dockerfile").read_bytes())
        self.repin(trusted())
        tools = ProbeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            BP.run(BP.load_spec(self.repo, self.ctx["commit"], "probe-b2"), self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo,
                   now=now, tools=tools, verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
        return cm.exception.code, tools.calls

    def test_inside_the_window_authorized_up_to_the_database_hash(self):
        for now in (START, END - JOB_LIMIT, END - SECOND):
            code, calls = self.attempt(now)
            self.assertEqual((code, [c[0] for c in calls]), ("db_mismatch", ["pull", "pull", "build", "load", "db-fetch"]))
            self.assertEqual({c[1] for c in calls if c[0] == "pull"}, {BASE, SCANNER})

    def test_outside_the_window_refused_before_any_pull_or_build(self):
        for now in (START - SECOND, END, END + dt.timedelta(days=30)):
            self.assertEqual(self.attempt(now), ("tool_not_authorized", []))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(ProbeWithCommittedPolicy, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

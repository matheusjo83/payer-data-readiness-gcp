"""Policy 1.5.3 (doc 77): policy 1.5.2 plus run window B, for the B2 probe, and the identity of the modules that produce the
evidence of its campaign (SG3 included), which the anchor does not pin.

Clocks are fixed, so the result does not depend on the day. Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import ast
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
from test_policy_1_4 import ADDED_1_5_3, SCANNER, SNAPSHOT, raw_1_5_2  # noqa: E402
from test_policy_1_5 import BASE  # noqa: E402
from test_policy_1_5_2 import POLICY_1_5_2  # noqa: E402
from test_probe_high_triage import COLLECTED, EVIDENCE, KNOWN, TRIAGE  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402
from tools.security.gate import unknown_severity as US  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_3 = "bb566e9fe57b5f5a82f10f0f4265b2e69fc88dba910decde63e2bfd6a8f9a8ad"
START, END = C.parse_utc("2026-12-23T15:05:00Z"), C.parse_utc("2026-12-24T06:20:00Z")
SECOND, JOB_LIMIT = dt.timedelta(seconds=1), dt.timedelta(hours=4)
ACTIONS = ("pull", "db-update", "artifact-read", "tool-execution")
PINNED = {"policy_pin": {"sha256": POLICY_1_5_3}}

DOC = ROOT / "docs" / "77-policy-1-5-3-run-window-b.md"


def raw() -> dict:
    return json.loads((ROOT / P.POLICY_PATH).read_text())


def outside_the_verifier() -> set:
    """Every repository module `candidate_run.py` imports, directly or not, that the anchor's verifier pin does not cover."""
    seen, todo = set(), ["tools/security/gate/candidate_run.py"]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        for n in ast.walk(ast.parse((ROOT / f).read_text())):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                [n.module, *(f"{n.module}.{a.name}" for a in n.names)] if isinstance(n, ast.ImportFrom) and n.module else []
            todo += [p for m in names if m.split(".")[0] == "tools"
                     for p in (m.replace(".", "/") + ".py", m.replace(".", "/") + "/__init__.py") if (ROOT / p).is_file()]
    return seen - set(V.BUNDLE_FILES)


def trusted() -> dict:
    return {"policy": P.validate(raw()), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(raw())}


def tool(action, at=START, *, loader=lambda: PINNED, db=SNAPSHOT, ref=SCANNER) -> set:
    try:
        G.require_tool_image(ref, action, pol=trusted(), trust_loader=loader, clock=C.FixedClock(at), db=db)
    except GateBlocked as e:
        return {r["code"] for r in e.result["reasons"]}
    return set()


class Policy153(unittest.TestCase):
    def test_01_digest_and_version(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.3", POLICY_1_5_3))
        self.assertEqual(raw()["about"].count(ADDED_1_5_3), 1)

    def test_02_nothing_but_the_run_window(self):
        self.assertEqual(P.digest(raw_1_5_2()), POLICY_1_5_2)
        a, b = raw(), raw_1_5_2()
        self.assertEqual({k for k in a if a[k] != b[k]}, {"version", "about", "approval", "tool_grants"})
        self.assertEqual({k for k in b["approval"] if a["approval"].get(k) != b["approval"][k]}, {"enabled", "disabled_reason"})

    def test_03_exactly_four_grants_of_the_scanner(self):
        self.assertEqual(F.committed_state(P.validate(raw())), "run-window")
        self.assertEqual(raw()["tool_grants"], [
            {"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64", "valid_from": C.fmt_utc(START),
             "valid_until": C.fmt_utc(END), "network": a in ("pull", "db-update"), "db": SNAPSHOT if a == "tool-execution" else None} for a in ACTIONS])

    def test_04_window_inside_every_validity(self):
        """The owner's limit (06:20Z), the snapshot's 24 h and the 7 days of the official records."""
        self.assertLessEqual(END, C.parse_utc("2026-12-24T06:20:00Z"))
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
        syft = next(t["reference"] for t in raw()["tool_authorizations"] if t["role"] == "sbom")
        self.assertEqual(tool("pull", ref=syft), {"tool_action_not_authorized"})

    def test_07_r1_has_no_triage(self):
        """The window does not clear R1: SG1 refuses its base's High findings, none of which is evaluated (docs 69, 73)."""
        self.assertIsNone(json.loads((ROOT / BP.SPEC_DIR / "duckdb-d.json").read_text())["triage"])

    def test_08_campaign_modules_are_the_reviewed_ones(self):
        """Doc 77 section 3: a change in any of them while this window is open fails here, and needs a new review."""
        listed = dict(re.findall(r"^\| `(tools/[a-z0-9_/]+\.py)` \| `([0-9a-f]{64})` \|$", DOC.read_text(), re.M))
        self.assertEqual(set(listed), outside_the_verifier())
        for f, h in listed.items():
            self.assertEqual(hashlib.sha256((ROOT / f).read_bytes()).hexdigest(), h, f)
        self.assertEqual(listed["tools/security/gate/sg3_image.py"], SG3.MODULE_SHA256)


class ProbeWithCommittedPolicy(ProbePipeline):
    """The probe with the committed recipe, triage, policy and locator, under a synthetic anchor. The fake download is not the
    real database: inside the window the run passes every authorization and stops at the archive's hash."""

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


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only
    setattr(ProbeWithCommittedPolicy, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

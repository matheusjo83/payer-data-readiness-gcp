"""Policy 1.4.1 (doc 66): policy 1.4.0 plus one run window. Approvals enabled and four grants of the pinned scanner,
bound to the database snapshot the committed locator names, all expiring 24 h after it was built.

The clocks are fixed times inside and outside the window, so these tests do not depend on the day they run.
Offline: no Docker, no registry, no network, no database.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from test_policy_1_4 import ADDED_1_4_1, POLICY_1_4_0  # noqa: E402
from test_policy_1_4 import raw as raw_1_4_0  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_4_1 = "f4c1607163b8aed472cbe51cd1a0dd3d5e2fc74e67362e903a2ec5cfe3211628"
SCANNER = "anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"
SNAPSHOT = {"sha256": "f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77", "built": "2026-12-23T06:20:21Z"}
BUILT = C.parse_utc(SNAPSHOT["built"])
START, END = C.parse_utc("2026-12-23T12:00:00Z"), C.parse_utc("2026-12-24T06:20:21Z")
SECOND = dt.timedelta(seconds=1)


def raw() -> dict:
    return json.loads((ROOT / P.POLICY_PATH).read_text())


def trusted() -> dict:
    return dict(P.load_untrusted(ROOT / P.POLICY_PATH), trusted=True)


def codes(fn) -> set:
    try:
        fn()
    except GateBlocked as e:
        return {r["code"] for r in e.result["reasons"]}
    return set()


class Policy141(unittest.TestCase):
    def test_01_digest_and_version(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.4.1", POLICY_1_4_1))
        self.assertEqual(raw()["about"].count(ADDED_1_4_1), 1)

    def test_02_nothing_but_the_run_window(self):
        # without its version, sentence, approval switch and grants it is policy 1.4.0 exactly
        self.assertEqual(P.digest(raw_1_4_0()), POLICY_1_4_0)

    def test_03_exactly_four_grants_of_the_scanner(self):
        self.assertEqual(F.committed_state(P.validate(raw())), "run-window")
        want = [{"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64",
                 "valid_from": C.fmt_utc(START), "valid_until": C.fmt_utc(END), "network": a in ("pull", "db-update"),
                 "db": SNAPSHOT if a == "tool-execution" else None}
                for a in ("pull", "db-update", "artifact-read", "tool-execution")]
        self.assertEqual(raw()["tool_grants"], want)
        self.assertEqual(END, BUILT + dt.timedelta(hours=24))

    def test_04_locator_names_the_granted_snapshot(self):
        data = (ROOT / BP.DB_LOCATOR).read_bytes()
        with mock.patch.object(BP, "git_bytes", return_value=data):
            loc = BP.load_db_locator(ROOT, "HEAD")
        self.assertEqual({k: loc[k] for k in ("sha256", "built")}, SNAPSHOT)
        # the archive name ends with the build time in Unix seconds (doc 65 §1)
        self.assertEqual(int(loc["path"].rsplit("_", 1)[1].split(".")[0]), int(BUILT.timestamp()))

    def test_05_grants_authorize_nothing_without_the_runner_anchor(self):
        # the images workflow and local scripts have no trust configuration: scanner still refused inside the window
        for a in ("pull", "db-update", "artifact-read", "tool-execution"):
            got = codes(lambda: G.require_tool_image(SCANNER, a, pol=trusted(), trust_loader=lambda: None,
                                                     clock=C.FixedClock(START), db=SNAPSHOT))
            self.assertEqual(got, {"trust_root_not_configured"}, a)
        syft = next(t["reference"] for t in raw()["tool_authorizations"] if t["role"] == "sbom")
        pinned = {"policy_pin": {"sha256": POLICY_1_4_1}}
        self.assertEqual(codes(lambda: G.require_tool_image(syft, "pull", pol=trusted(), trust_loader=lambda: pinned,
                                                            clock=C.FixedClock(START))), {"tool_action_not_authorized"})

    def test_06_grant_window_edges(self):
        pinned = {"policy_pin": {"sha256": POLICY_1_4_1}}

        def at(t, db=SNAPSHOT):
            return codes(lambda: G.require_tool_image(SCANNER, "tool-execution", pol=trusted(), trust_loader=lambda: pinned,
                                                      clock=C.FixedClock(t), db=db))
        self.assertEqual((at(START), at(END - SECOND)), (set(), set()))
        self.assertEqual((at(START - SECOND), at(END)), ({"tool_grant_expired"}, {"tool_grant_expired"}))
        self.assertEqual(at(START, dict(SNAPSHOT, sha256="0" * 64)), {"db_mismatch"})

    def test_07_half_open_states_are_refused_by_the_invariant(self):
        def off(p): p["approval"]["enabled"] = False
        def three(p): p["tool_grants"].pop(0)
        def late(p):
            for g in p["tool_grants"]:
                g.update(valid_from=C.fmt_utc(START + dt.timedelta(hours=1)), valid_until=C.fmt_utc(END + SECOND))
        def longer(p): p["tool_grants"][0]["valid_from"] = "2026-12-23T11:00:00Z"
        def none(p): p["tool_grants"] = []
        for change in (off, three, late, longer, none):
            p = raw()
            change(p)
            with self.subTest(change=change.__name__), self.assertRaises(AssertionError):
                F.committed_state(P.validate(p))


class ProbeWithCommittedPolicy(ProbePipeline):
    """The probe with the committed policy and locator, pinned by a synthetic anchor. The fake download is not the real
    database, so a run inside the window goes through every authorization and stops at the archive's hash."""

    def attempt(self, now: dt.datetime):
        (self.repo / BP.DB_LOCATOR).write_bytes((ROOT / BP.DB_LOCATOR).read_bytes())  # committed with the anchor by repin
        self.repin(trusted())
        tools = ProbeTools()
        spec = BP.load_spec(self.repo, self.ctx["commit"], "probe-b2")
        with self.assertRaises(BP.PipelineError) as cm:
            BP.run(spec, self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo, now=now, tools=tools,
                   verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
        return cm.exception.code, [c[0] for c in tools.calls]

    def test_inside_the_window_authorized_up_to_the_database_hash(self):
        for now in (START, END - SECOND):
            code, calls = self.attempt(now)
            self.assertEqual((code, calls), ("db_mismatch", ["pull", "pull", "build", "load", "db-fetch"]))

    def test_outside_the_window_refused_before_any_pull_or_build(self):
        for now in (START - SECOND, END, END + dt.timedelta(days=30)):
            self.assertEqual(self.attempt(now), ("tool_not_authorized", []))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(ProbeWithCommittedPolicy, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

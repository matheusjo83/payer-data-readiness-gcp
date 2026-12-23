"""Policy 1.4.0 (doc 64): policy 1.3.0 plus declarative entries only. One build authorization for the B2 probe, and pull
authorizations, by digest and for candidate builds only, for exactly the external images of the authorized
candidate Dockerfiles. No grant, approvals disabled. Offline: no Docker, no registry, no network.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_phase0_pulls_probe import PROBE_DOCKERFILE, PROBE_DOCKERFILE_SHA256, ProbePipeline, ProbeTools  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_3_0 = "f18f1eba07b037667a5113f87c739a8ea2f08a21d10d4339a664548dfe05d28e"
POLICY_1_4_0 = "37a3632a87fdf09daa002dfa7ee8da59bd4e80ae180eb16c4739414ef1c81d14"
ADDED = " 1.4.0 (owner, 2026-12-21; doc 64):"


ADDED_1_4_1 = " 1.4.1 (owner, 2026-12-22; doc 66):"
DISABLED_REASON = ("signed authorizations are verifiable by the protected verifier (A24A-SIGN.1/2, docs 46 and"
                   " 48) but no trust root or rollback state is installed, the operational boundary (doc 48 §2"
                   ") is not decided, and the owner has not enabled approvals; real authorization stays blocke"
                   "d")


ADDED_1_4_2 = " 1.4.2 (owner, 2026-12-23; doc 70):"
ADDED_1_5_0 = " 1.5.0 (owner, 2026-12-23; doc 72):"
ADDED_1_5_1 = " 1.5.1 (owner, 2026-12-23; doc 74):"
ADDED_1_5_2 = " 1.5.2 (owner, 2026-12-23; doc 75):"
ADDED_1_5_3 = " 1.5.3 (owner, 2026-12-23; doc 77):"
ADDED_1_5_4 = " 1.5.4 (owner, 2026-12-23; doc 78):"
RUNTIME_BASE_1_4 = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
SCANNER = "anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"
SNAPSHOT = {"sha256": "f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77", "built": "2026-12-23T06:20:21Z"}


def raw_1_5_3() -> dict:
    """Policy 1.5.3 (doc 77), the closed run window B: the committed 1.5.4 with the approvals and the four grants put back.
    `test_policy_1_5_3` checks the digest."""
    p = json.loads((ROOT / P.POLICY_PATH).read_text())
    if p["version"] == "1.5.4":
        p["version"], p["about"] = "1.5.3", p["about"][:p["about"].index(ADDED_1_5_4)]
        p["approval"]["enabled"] = True
        del p["approval"]["disabled_reason"]
        p["tool_grants"] = [{"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64",
                             "valid_from": "2026-12-23T15:05:00Z", "valid_until": "2026-12-24T06:20:00Z",
                             "network": a in ("pull", "db-update"), "db": SNAPSHOT if a == "tool-execution" else None}
                            for a in ("pull", "db-update", "artifact-read", "tool-execution")]
    return p


def raw_1_5_2() -> dict:
    """Policy 1.5.2 (doc 75): 1.5.3 without its run window B (doc 77). `test_policy_1_5_2` checks the digest."""
    p = raw_1_5_3()
    if p["version"] == "1.5.3":
        p["version"], p["about"] = "1.5.2", p["about"][:p["about"].index(ADDED_1_5_3)]
        p["approval"].update(enabled=False, disabled_reason="run window A of policy 1.5.1 is closed (doc 75): SG3 refused the probe image, and R1 stays"
                                                            " blocked; a new window needs a new policy and anchor approved by the owner")
        p["tool_grants"] = []
    return p


def raw_1_5_1() -> dict:
    """Policy 1.5.1 (doc 74), the closed run window A: 1.5.2 with the approvals and the four grants put back.
    `test_policy_1_5_1` checks the digest."""
    p = raw_1_5_2()
    if p["version"] == "1.5.2":
        p["version"], p["about"] = "1.5.1", p["about"][:p["about"].index(ADDED_1_5_2)]
        p["approval"]["enabled"] = True
        del p["approval"]["disabled_reason"]
        p["tool_grants"] = [{"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64",
                             "valid_from": "2026-12-23T14:30:00Z", "valid_until": "2026-12-24T06:20:00Z",
                             "network": a in ("pull", "db-update"), "db": SNAPSHOT if a == "tool-execution" else None}
                            for a in ("pull", "db-update", "artifact-read", "tool-execution")]
    return p


def raw_1_5_0() -> dict:
    """Policy 1.5.0 (doc 72): 1.5.1 without its run window (doc 74). `test_policy_1_5` checks the digest."""
    p = raw_1_5_1()
    if p["version"] == "1.5.1":
        p["version"], p["about"] = "1.5.0", p["about"][:p["about"].index(ADDED_1_5_1)]
        p["approval"].update(enabled=False, disabled_reason="the probe and R1 are not cleared to run (docs 69 and 72) and no run window is open; a window"
                                                            " needs a new policy and anchor approved by the owner")
        p["tool_grants"] = []
    return p


def raw_1_4_2() -> dict:
    """Policy 1.4.2 (doc 70): 1.5.0 with the probe's previous base put back. `test_policy_1_4_2` checks
    the digest, so every other entry of the committed policy is 1.4.2's."""
    p = raw_1_5_0()
    if p["version"] == "1.5.0":
        p["version"], p["about"] = "1.4.2", p["about"][:p["about"].index(ADDED_1_5_0)]
        p["approval"]["disabled_reason"] = ("the run window of policy 1.4.1 is closed (doc 70): the probe and R1 are blocked by findings of their"
                                            " base image (doc 69); a new window needs a new policy and anchor approved by the owner")
        for b in p["build_authorizations"]:
            if b["image"] == "pdr-candidate/probe-b2:1":
                b.update(dockerfile_sha256=PROBE_DOCKERFILE_SHA256, reason="B2 validation probe (doc 63 §3): synthetic, no third-party payload, no build step. Authorizes the build only, never an execution")
        p["pull_authorizations"] = [a for a in p["pull_authorizations"] if not a["reference"].startswith("cgr.dev/")]
        for a in p["pull_authorizations"]:
            if a["reference"] == RUNTIME_BASE_1_4:
                a["reason"] = "R1 and probe runtime base; pulled before the build, which then fetches nothing"
    return p


def raw_1_4_1() -> dict:
    """Policy 1.4.1 (doc 66), the closed run window: 1.4.2 with the approvals and the four grants put back.
    `test_policy_1_4_1` checks the digest."""
    p = raw_1_4_2()
    if p["version"] == "1.4.2":
        p["version"], p["about"] = "1.4.1", p["about"][:p["about"].index(ADDED_1_4_2)]
        p["approval"]["enabled"] = True
        del p["approval"]["disabled_reason"]
        p["tool_grants"] = [{"reference": SCANNER, "action": a, "purpose": "image-scan", "platform": "linux/amd64",
                             "valid_from": "2026-12-23T12:00:00Z", "valid_until": "2026-12-24T06:20:21Z",
                             "network": a in ("pull", "db-update"), "db": SNAPSHOT if a == "tool-execution" else None}
                            for a in ("pull", "db-update", "artifact-read", "tool-execution")]
    return p


def raw() -> dict:
    """Policy 1.4.0: 1.4.1 without its run window (doc 66). `test_01` checks the digest, so every other entry of the
    committed policy is 1.4.0's, byte for byte in canonical form."""
    p = raw_1_4_1()
    if p["version"] == "1.4.1":
        p["version"], p["about"] = "1.4.0", p["about"][:p["about"].index(ADDED_1_4_1)]
        p["approval"].update(enabled=False, disabled_reason=DISABLED_REASON)
        p["tool_grants"] = []
    return p


def trusted() -> dict:
    p = raw()
    return {"policy": P.validate(p), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(p)}


def codes(fn) -> set:
    try:
        fn()
    except GateBlocked as e:
        return {r["code"] for r in e.result["reasons"]}
    return set()


class Policy14(unittest.TestCase):
    def test_01_digest_and_version(self):
        p = raw()
        self.assertEqual(p["version"], "1.4.0")
        self.assertEqual(P.digest(p), POLICY_1_4_0)

    def test_02_nothing_but_the_declarative_additions(self):
        # removing the 1.4.0 additions gives back policy 1.3.0 exactly (its digest), so nothing else changed
        p = raw()
        about = p["about"]
        self.assertEqual(about.count(ADDED), 1)
        back = dict(copy.deepcopy(p), version="1.3.0", about=about[:about.index(ADDED)], pull_authorizations=[],
                    build_authorizations=[b for b in p["build_authorizations"] if b["image"] != "pdr-candidate/probe-b2:1"])
        self.assertEqual(P.digest(back), POLICY_1_3_0)

    def test_03_pull_authorizations_are_exactly_the_candidate_external_images(self):
        p = raw()
        authorized = {b["dockerfile_sha256"] for b in p["build_authorizations"]}
        dockerfiles = [(ROOT / "candidates/duckdb-d/Dockerfile").read_bytes(), PROBE_DOCKERFILE]  # the probe's recipe of 1.4.x
        needed = set()
        for d in dockerfiles:
            self.assertIn(hashlib.sha256(d).hexdigest(), authorized)
            needed |= set(SG2.external_images(d.decode()))
        self.assertEqual({a["reference"] for a in p["pull_authorizations"]}, needed)
        self.assertEqual(len(p["pull_authorizations"]), len(needed))
        for a in p["pull_authorizations"]:
            self.assertEqual(set(a), {"reference", "purpose", "reason"})
            self.assertEqual(a["purpose"], "candidate-base")
            self.assertRegex(a["reference"], r"^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")

    def test_04_probe_build_authorization(self):
        mine = [b for b in raw()["build_authorizations"] if b["image"] == "pdr-candidate/probe-b2:1"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["dockerfile_sha256"], PROBE_DOCKERFILE_SHA256)
        self.assertEqual(hashlib.sha256(PROBE_DOCKERFILE).hexdigest(), PROBE_DOCKERFILE_SHA256)
        self.assertEqual(mine[0]["reviewed"], [])  # SG2 finds nothing to review in it
        r = SG2.check("t", image="pdr-candidate/probe-b2:1", dockerfile=PROBE_DOCKERFILE.decode(), pol=trusted())
        self.assertEqual(r["status"], "pass", r["reasons"])
        # one byte different, or another image name: refused
        r = SG2.check("t", image="pdr-candidate/probe-b2:1", dockerfile=PROBE_DOCKERFILE.decode() + "\n", pol=trusted())
        self.assertIn("build_not_authorized", {x["code"] for x in r["reasons"]})
        r = SG2.check("t", image="pdr-candidate/probe-b2:2", dockerfile=PROBE_DOCKERFILE.decode(), pol=trusted())
        self.assertIn("build_not_authorized", {x["code"] for x in r["reasons"]})

    def test_05_nothing_operational(self):
        p = raw()
        self.assertFalse(p["approval"]["enabled"])
        self.assertEqual((p["tool_grants"], p["prebuilt_images"], p["host_load_approved"]), ([], [], []))
        self.assertTrue(all(t["actions"] == [] for t in p["tool_authorizations"]))

    def test_06_no_widening_of_other_pull_paths(self):
        pol = trusted()
        for a in pol["policy"]["pull_authorizations"]:
            ref = a["reference"]
            self.assertEqual(G.require_pull(ref, pol=pol, purpose="candidate-base"), ref)
            # the images workflow's path (`build_and_scan.py`, default purpose) stays refused for the same digest
            self.assertEqual(codes(lambda: G.require_pull(ref, pol=pol)), {"pull_not_authorized"})
            # an untrusted copy authorizes nothing
            self.assertIn("policy_not_trusted", codes(lambda: G.require_pull(ref, pol=dict(pol, trusted=False), purpose="candidate-base")))
        other = "python:3.12-slim@sha256:" + "0" * 64  # same name, other digest
        self.assertEqual(codes(lambda: G.require_pull(other, pol=pol, purpose="candidate-base")), {"pull_not_authorized"})
        for f in ("tools/security/gate/ci_images.py", ".github/workflows/images.yml"):
            self.assertNotIn("pull_authorizations", (ROOT / f).read_text(), f)
        self.assertIn("pull(guard.require_pull(s[\"ref\"]))", (ROOT / "tools/images/build_and_scan.py").read_text())


class Policy140RunsNothing(ProbePipeline):
    """The probe with policy 1.4.0 (trusted, pinned by the anchor): refused before any pull or build."""

    def test_refused_before_any_pull_or_build(self):
        pol = trusted()
        self.repin(pol)
        tools = ProbeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=tools)
        self.assertEqual(cm.exception.code, "tool_not_authorized")
        self.assertEqual(tools.calls, [])


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(Policy140RunsNothing, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

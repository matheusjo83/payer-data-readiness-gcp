"""Policy 1.5.0 (doc 72): the new base of the B2 probe. Its build authorization names the proposed Dockerfile, one more
candidate base may be pulled by digest, and nothing else changes: approvals disabled, no tool grant.

The Dockerfile is quoted here and in doc 72 so that its hash can be checked; the file was committed by the next change (doc 73).
Followed by policy 1.5.1 (doc 74): these tests run on 1.5.0 rebuilt from the committed policy and checked by its digest.
Offline: no Docker, no registry, no network.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import PROBE_DOCKERFILE, ProbePipeline, ProbeTools, git, probe_policy  # noqa: E402
from test_policy_1_4 import raw_1_4_2  # noqa: E402
from test_policy_1_4 import raw_1_5_0 as raw  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import ci_images as CI  # noqa: E402
from tools.security.gate import guard as G  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402

POLICY_1_5_0 = "e0dd75951144980e0a8ef7624115ee96f04b9f4f14c411e9215a6ee1a15e90ff"
IMAGE = "pdr-candidate/probe-b2:1"
INDEX = "sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f"
MANIFEST_AMD64 = "sha256:4bdbf00670dc1b4a4f1060149d8e098fd1ce06583686a89d17a58a43686a566a"
BASE = f"cgr.dev/chainguard/python:latest@{INDEX}"
DOCKERFILE = (f"FROM {BASE}\n"
              "COPY probe.py inventory.json /opt/probe/\n"
              "USER 10001\n"
              'ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]\n')
DOCKERFILE_SHA256 = "6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506"
R1_IMAGE = "pdr-candidate/duckdb-d:1.5.6"


def trusted(p: dict | None = None) -> dict:
    p = p or raw()
    return {"policy": P.validate(p), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(p)}


def codes(fn) -> set:
    try:
        fn()
    except GateBlocked as e:
        return {r["code"] for r in e.result["reasons"]}
    return set()


class Policy15(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.0", POLICY_1_5_0))
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")
        self.assertEqual((raw()["prebuilt_images"], raw()["host_load_approved"], raw()["tool_grants"]), ([], [], []))

    def test_02_only_the_probe_base_differs_from_1_4_2(self):
        new, old = raw(), raw_1_4_2()
        for p in (new, old):
            for k in ("version", "about"):
                del p[k]
            del p["approval"]["disabled_reason"]
        self.assertEqual({k for k in new if new[k] != old[k]}, {"build_authorizations", "pull_authorizations"})
        self.assertEqual(set(new), set(old))
        self.assertEqual([b for b in new["build_authorizations"] if b["image"] != IMAGE], [b for b in old["build_authorizations"] if b["image"] != IMAGE])
        pin = lambda p: {(a["reference"], a["purpose"]) for a in p["pull_authorizations"]}  # noqa: E731
        self.assertEqual(pin(new) - pin(old), {(BASE, "candidate-base")})
        self.assertEqual(pin(old) - pin(new), set())  # R1's two bases, unchanged

    def test_03_the_exact_dockerfile_and_no_other(self):
        self.assertEqual(hashlib.sha256(DOCKERFILE.encode()).hexdigest(), DOCKERFILE_SHA256)
        self.assertIn(DOCKERFILE, (ROOT / "docs/72-policy-1-5-0-probe-base.md").read_text())
        mine = [b for b in raw()["build_authorizations"] if b["image"] == IMAGE]
        self.assertEqual([(b["dockerfile_sha256"], b["reviewed"]) for b in mine], [(DOCKERFILE_SHA256, [])])
        run = lambda text, image=IMAGE: SG2.check("t", image=image, dockerfile=text, pol=trusted())  # noqa: E731
        self.assertEqual(run(DOCKERFILE)["status"], "pass")
        a = SG2.analyse(DOCKERFILE, raw())
        self.assertEqual((a["block"], a["review"], a["runs"]), (0, 0, []))
        for text, image in ((DOCKERFILE + "\n", IMAGE), (DOCKERFILE.replace("USER 10001", "USER 0"), IMAGE), (DOCKERFILE.replace(INDEX, "sha256:" + "0" * 64), IMAGE),
                            (DOCKERFILE.replace(INDEX, MANIFEST_AMD64), IMAGE), (DOCKERFILE, "pdr-candidate/probe-b2:2"), (DOCKERFILE, R1_IMAGE),
                            (PROBE_DOCKERFILE.decode(), IMAGE)):  # the last one: the recipe on the blocked base
            self.assertEqual({r["code"] for r in run(text, image)["reasons"]}, {"build_not_authorized"})

    def test_04_pull_scope(self):
        self.assertEqual(SG2.external_images(DOCKERFILE), [BASE])
        self.assertEqual(G.require_pull(BASE, pol=trusted(), purpose="candidate-base"), BASE)
        self.assertEqual(codes(lambda: G.require_pull(BASE, pol=trusted())), {"pull_not_authorized"})  # not for the images workflow
        self.assertIn("policy_not_trusted", codes(lambda: G.require_pull(BASE, pol=dict(trusted(), trusted=False), purpose="candidate-base")))
        for ref in (BASE.replace(":latest", ""), BASE.replace("latest", "latest-dev"), BASE.replace(INDEX, "sha256:" + "0" * 64), "cgr.dev/chainguard/python:latest"):
            self.assertIn("pull_not_authorized", codes(lambda: G.require_pull(ref, pol=trusted(), purpose="candidate-base")), ref)
        # every authorized base belongs to an authorized recipe
        r1 = (ROOT / "candidates/duckdb-d/Dockerfile").read_text()
        self.assertEqual({a["reference"] for a in raw()["pull_authorizations"]}, set(SG2.external_images(r1)) | {BASE})

    def test_05_platform(self):
        spec = BP.parse_spec((ROOT / BP.SPEC_DIR / "probe-b2.json").read_bytes(), "probe-b2")
        self.assertEqual(spec["platform"], {"os": "linux", "architecture": "amd64", "variant": None})
        entry = next(a for a in raw()["pull_authorizations"] if a["reference"] == BASE)
        self.assertIn(f"linux/amd64 manifest is {MANIFEST_AMD64}", entry["reason"])
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            return SimpleNamespace(returncode=0, stdout=json.dumps([f"cgr.dev/chainguard/python@{INDEX}"]).encode(), stderr=b"")
        BP.Tools(runner=runner).pull(BASE, "linux/amd64")
        self.assertEqual(calls[0], ["docker", "pull", "--quiet", "--platform=linux/amd64", BASE])

    def test_06_the_committed_recipes_are_exactly_the_authorized_ones(self):
        got = {hashlib.sha256(f.read_bytes()).hexdigest() for f in (ROOT / "candidates").glob("*/Dockerfile")}
        self.assertEqual(got, {b["dockerfile_sha256"] for b in raw()["build_authorizations"]})
        self.assertEqual((ROOT / "candidates/probe-b2/Dockerfile").read_text(), DOCKERFILE)


class NextRecipe(ProbePipeline):
    """The recipe committed to a synthetic repository, judged by this policy."""

    def recipe(self) -> None:
        (self.repo / "candidates/probe-b2/Dockerfile").write_text(DOCKERFILE)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "recipe")

    def go(self, pol):
        self.repin(pol)
        tools = ProbeTools()
        try:
            return self.run_bp(tools=tools)[0], tools.calls
        except BP.PipelineError as e:
            return e.code, tools.calls

    def window(self) -> dict:
        """This policy with the synthetic run window of the phase 0 tests, never committed."""
        p, w = copy.deepcopy(raw()), probe_policy()["policy"]
        p["approval"], p["tool_grants"], p["tool_authorizations"] = w["approval"], w["tool_grants"], w["tool_authorizations"]
        return trusted(p)

    def test_refused_without_a_window(self):
        self.recipe()
        for days in (0, 30):
            self.repin(trusted())
            tools = ProbeTools()
            with self.assertRaises(BP.PipelineError) as cm:
                BP.run(BP.load_spec(self.repo, self.ctx["commit"], "probe-b2"), self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo,
                       now=F.NOW + dt.timedelta(days=days), tools=tools, verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
            self.assertEqual((cm.exception.code, tools.calls), ("tool_not_authorized", []))

    def test_a_window_would_pull_exactly_the_new_base(self):
        self.recipe()
        made, calls = self.go(self.window())
        self.assertIsInstance(made, dict, made)
        self.assertEqual([c[1:] for c in calls if c[0] == "pull"][0], (BASE, "linux/amd64"))
        self.assertEqual(json.loads(made["record"])["artifact"]["build"], {"image": IMAGE, "dockerfile_sha256": DOCKERFILE_SHA256})

    def test_the_recipe_on_the_blocked_base_no_longer_builds(self):
        code, calls = self.go(self.window())
        self.assertEqual((code, calls), ("stage_refused", []))

    def test_the_images_check_will_accept_that_recipe_only(self):
        self.recipe()
        patched = mock.patch.object(CI, "REPO", self.repo)
        patched.start()
        self.addCleanup(patched.stop)
        self.assertEqual(CI.candidate_recipes(["candidates/probe-b2/Dockerfile"], "HEAD", trusted())[0], None)
        self.assertEqual(CI.candidate_recipes(["candidates/probe-b2/Dockerfile"], "HEAD", trusted(raw_1_4_2()))[0], "build_not_authorized")


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(NextRecipe, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

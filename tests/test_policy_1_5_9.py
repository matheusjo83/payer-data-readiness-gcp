"""Policy 1.5.9 (doc 100): the build authorization of the probe goes from the recipe of versions 1 to 3 to the one of version 4, by its hash.
Nothing else changes, and nothing can run. pdr: security-relevant
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import probe_v4_fixtures as V4  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools, git, probe_policy  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import ci_images as CI  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402

POLICY_1_5_9 = "6ff8007cb59f4e456650661fe785069f0538f4c1053a68c7711a31b20d800af2"
IMAGE = "pdr-candidate/probe-b2:1"
DOC = ROOT / "docs/100-policy-1-5-9-probe-recipe.md"
DOCKERFILE = "candidates/probe-b2/Dockerfile"
OLD_RECIPE = F.RECIPE_V3.decode()


raw = F.raw_1_5_9  # replaced by 1.5.10 (doc 102): rebuilt from the committed policy and checked by its digest


def trusted(p: dict | None = None) -> dict:
    p = raw() if p is None else p
    return {"policy": P.validate(copy.deepcopy(p)), "trusted": True, "ref": None, "commit": None, "sha256": P.digest(p)}


def differences(a, b, path="") -> dict:
    if isinstance(a, dict) and isinstance(b, dict):
        return {k: v for x in set(a) | set(b) for k, v in differences(a.get(x), b.get(x), f"{path}/{x}").items()}
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return {k: v for i, (x, y) in enumerate(zip(a, b)) for k, v in differences(x, y, f"{path}/{i}").items()}
    return {} if a == b and type(a) is type(b) else {path: (a, b)}


class Policy159(unittest.TestCase):
    def test_01_digest_version_and_inert(self):
        self.assertEqual((raw()["version"], P.digest(raw())), ("1.5.9", POLICY_1_5_9))
        self.assertEqual(raw()["about"].count(F.ADDED_1_5_9), 1)
        self.assertEqual(F.committed_state(P.validate(raw())), "inert")
        self.assertEqual((raw()["approval"]["enabled"], raw()["tool_grants"]), (False, []))
        self.assertIn(POLICY_1_5_9, DOC.read_text())

    def test_02_one_hash_and_nothing_else(self):
        d = differences(F.raw_1_5_8(), raw())
        self.assertEqual(set(d), {"/version", "/about", "/build_authorizations/1/dockerfile_sha256"})
        self.assertEqual(d["/build_authorizations/1/dockerfile_sha256"], (F.PROBE_RECIPE_V3, F.PROBE_RECIPE_V4))
        self.assertTrue(raw()["about"].startswith(F.raw_1_5_8()["about"]))
        self.assertEqual(raw()["build_authorizations"][1]["image"], IMAGE)

    def test_03_the_hash_is_of_the_reviewed_recipe(self):
        self.assertEqual(hashlib.sha256(V4.RECIPE.encode()).hexdigest(), F.PROBE_RECIPE_V4)
        self.assertEqual(PC.RECIPE_SHA256, F.PROBE_RECIPE_V4)
        self.assertEqual(hashlib.sha256(OLD_RECIPE.encode()).hexdigest(), F.PROBE_RECIPE_V3)
        self.assertIn(f"```dockerfile\n{V4.RECIPE}```", (ROOT / "docs/99-probe-version-4.md").read_text())

    def test_04_that_recipe_and_no_other(self):
        run = lambda text, image=IMAGE: SG2.check("t", image=image, dockerfile=text, pol=trusted())  # noqa: E731
        self.assertEqual(run(V4.RECIPE)["status"], "pass")
        for text, image in ((OLD_RECIPE, IMAGE), (V4.RECIPE + "\n", IMAGE), (V4.RECIPE.replace("USER 10001", "USER 0"), IMAGE), (V4.RECIPE.replace("\n", "\r\n"), IMAGE),
                            (V4.RECIPE.replace("--interval=1s", "--interval=2s"), IMAGE), (V4.RECIPE, "pdr-candidate/probe-b2:2"), (V4.RECIPE, "pdr-candidate/duckdb-d:1.5.6")):
            self.assertEqual({r["code"] for r in run(text, image)["reasons"]}, {"build_not_authorized"}, (text, image))
        self.assertEqual(SG2.external_images(V4.RECIPE), [V4.BASE])
        self.assertIn((V4.BASE, "candidate-base"), {(a["reference"], a["purpose"]) for a in raw()["pull_authorizations"]})  # as before

    def test_04b_the_committed_recipes_are_exactly_the_authorized_ones(self):
        got = {f.parent.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (ROOT / "candidates").glob("*/Dockerfile")}
        self.assertEqual(sorted(got.values()), sorted(b["dockerfile_sha256"] for b in raw()["build_authorizations"]))
        self.assertEqual(got["probe-b2"], F.PROBE_RECIPE_V4)
        self.assertIn(F.PROBE_RECIPE_V4, (ROOT / "docs/101-recipe-of-probe-version-4.md").read_text())

    def test_05_the_limit_of_the_health_check_evidence_is_written_down(self):
        text = "It does not show that Docker would have run the check without the option"
        for doc in (DOC, ROOT / "docs/99-probe-version-4.md", ROOT / "docs/101-recipe-of-probe-version-4.md"):
            self.assertIn(text, doc.read_text(), doc.name)


class NextRecipe(ProbePipeline):
    """The recipe committed to a synthetic repository, as the next change will do."""

    def recipe(self, text: str = V4.RECIPE) -> None:
        (self.repo / DOCKERFILE).write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "recipe")

    def go(self, pol: dict, now=F.NOW):
        self.repin(pol)
        tools = ProbeTools()
        try:
            made = BP.run(BP.load_spec(self.repo, self.ctx["commit"], "probe-b2"), self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo,
                          now=now, tools=tools, verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)
            return made, tools.calls
        except BP.PipelineError as e:
            return e.code, tools.calls

    def test_refused_before_any_pull_or_build(self):
        self.assertEqual((ROOT / DOCKERFILE).read_bytes(), V4.RECIPE.encode())  # the committed one is the one tried here
        for text, code in ((V4.RECIPE, "tool_not_authorized"), (OLD_RECIPE, "stage_refused")):  # the old one is no longer authorized at all
            self.recipe(text)
            for days in (0, 1, 30):
                self.assertEqual(self.go(trusted(), F.NOW + dt.timedelta(days=days)), (code, []))

    def test_in_a_synthetic_window_only_the_new_recipe_builds(self):
        p, w = raw(), probe_policy()["policy"]
        p["approval"], p["tool_grants"], p["tool_authorizations"] = w["approval"], w["tool_grants"], w["tool_authorizations"]
        self.recipe(OLD_RECIPE)
        self.assertEqual(self.go(trusted(p)), ("stage_refused", []))
        self.recipe()
        made, calls = self.go(trusted(p))
        self.assertIsInstance(made, dict, made)
        self.assertEqual(json.loads(made["record"])["artifact"]["build"], {"image": IMAGE, "dockerfile_sha256": F.PROBE_RECIPE_V4})
        self.assertEqual([c[1] for c in calls if c[0] == "pull"][0], V4.BASE)

    def test_the_images_check_will_accept_that_recipe_only(self):
        patched = mock.patch.object(CI, "REPO", self.repo)
        patched.start()
        self.addCleanup(patched.stop)
        self.recipe()
        self.assertEqual(CI.candidate_recipes([DOCKERFILE], "HEAD", trusted())[0], None)
        self.assertEqual(CI.candidate_recipes([DOCKERFILE], "HEAD", trusted(F.raw_1_5_8()))[0], "build_not_authorized")
        self.recipe(OLD_RECIPE)
        self.assertEqual(CI.candidate_recipes([DOCKERFILE], "HEAD", trusted())[0], "build_not_authorized")


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(NextRecipe, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

"""`images` check: static state for candidate Dockerfiles (doc 61). Nothing here builds or runs anything."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from tools.security.gate import ci_images  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
import gate_fixtures as F  # noqa: E402

DF = "FROM python:3.12-slim@sha256:" + "a" * 64 + "\nRUN true\n"
PATH = "candidates/demo/Dockerfile"
IMAGE = "pdr-candidate/demo:1"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def policy_with(*auths: dict) -> str:
    p = json.loads((ROOT / P.POLICY_PATH).read_text())
    p["build_authorizations"] = list(auths)
    return json.dumps(p, indent=1)


def auth(df: str = DF, image: str = IMAGE, reviewed=()) -> dict:
    return {"image": image, "dockerfile_sha256": sha(df), "reviewed": list(reviewed), "reason": "test"}


class CandidateRecipeStatic(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)
        self.n = 0

    def tearDown(self):
        self.d.cleanup()

    def decide(self, pr_files: dict, base_policy: str | None = None, base_files: dict | None = None, deletes=(), symlinks=None, executables=()) -> dict:
        self.n += 1
        repo = self.dir / f"r{self.n}"
        repo.mkdir()
        # the five project Dockerfiles as committed, so the project-image path behaves as in this repository
        project = {f: (ROOT / f).read_text() for f in ci_images.DOCKERFILES}
        files = {**project, P.POLICY_PATH: base_policy or policy_with(auth()), "README.md": "x\n",
                 "tools/security/gate/exec_paths.json": json.dumps({"schema": "x", "paths": [], "declared_without_pattern": []}),
                 **(base_files or {})}
        if base_policy == "":
            files.pop(P.POLICY_PATH)  # bootstrap: the base has no policy
        F.trusted_repo(repo, files)
        F.git(repo, "checkout", "-qb", "pr")
        for k, v in pr_files.items():
            f = repo / k
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(v)
        for k in deletes:
            (repo / k).unlink()
        for k in executables:
            (repo / k).chmod(0o755)
        for k, target in (symlinks or {}).items():
            (repo / k).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, repo / k)
        F.git(repo, "add", "-A")
        F.git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
        F.git(repo, "checkout", "-q", "main")
        F.git(repo, "-c", "core.hooksPath=/dev/null", "merge", "-q", "--no-ff", "-m", "merge", "pr")
        self.repo = repo
        old = ci_images.REPO
        ci_images.REPO = repo
        try:
            return ci_images.decide("pull_request", "HEAD^1", "HEAD")
        finally:
            ci_images.REPO = old

    def via_main(self) -> str:
        """The workflow's entry point: an exception becomes build_not_authorized (fail closed)."""
        out = self.dir / f"out{self.n}"
        old = ci_images.REPO
        try:
            with redirect_stdout(io.StringIO()):
                rc = ci_images.main(["decide", "--repo", str(self.repo), "--event", "pull_request", "--github-output", str(out)])
        finally:
            ci_images.REPO = old
        self.assertEqual(rc, 1)
        return out.read_text()

    def state(self, *a, **k) -> str:
        return self.decide(*a, **k)["state"]

    # exact match -------------------------------------------------------------------------------
    def test_01_exact_single_authorization_is_static_success_and_never_builds(self):
        rec = self.decide({PATH: DF})
        self.assertEqual(rec["state"], "candidate_recipe_static", rec)
        self.assertEqual(ci_images.CONCLUSION[rec["state"]], "success")
        self.assertEqual(rec["candidate_recipes"][0]["sha256"], sha(DF))
        out = self.dir / "out"
        with redirect_stdout(io.StringIO()):
            ci_images.emit(dict(rec), out, None)
        self.assertIn("build=false", out.read_text())
        self.assertNotIn("state=build_authorized", out.read_text())

    # hashes, absent and duplicate authorizations -----------------------------------------------
    def test_02_divergent_hash(self):
        for df in (DF + "\n", DF.replace("true", "false"), DF.replace("\n", "\r\n")):
            with self.subTest(df=df):
                self.assertEqual(self.state({PATH: df}), "build_not_authorized")

    def test_03_absent_authorization(self):
        self.assertEqual(self.state({PATH: DF}, base_policy=policy_with()), "build_not_authorized")

    def test_04_duplicate_authorizations(self):
        for dup in ((auth(), auth()), (auth(), auth(image="pdr-candidate/demo:2"))):
            with self.subTest(dup=dup):
                rec = self.decide({PATH: DF}, base_policy=policy_with(*dup))
                self.assertEqual(rec["state"], "build_not_authorized")
                self.assertIn("matching_sha256=2", rec["candidate_recipes"][0]["reasons"][0])

    def test_05_authorization_for_another_candidate_or_a_project_image(self):
        for image in ("pdr-candidate/other:1", "pdr-candidate/demo", "runtime/images/pipeline/Dockerfile", "pdr-candidate/demo:1/x"):
            with self.subTest(image=image):
                self.assertEqual(self.state({PATH: DF}, base_policy=policy_with(auth(image=image))), "build_not_authorized")

    def test_04b_other_authorizations_do_not_interfere(self):
        other = DF.replace("true", "echo")
        rec = self.decide({PATH: DF}, base_policy=policy_with(auth(other, image="pdr-candidate/other:1"), auth()))
        self.assertEqual(rec["state"], "candidate_recipe_static", rec)

    def test_06_authorization_added_by_the_same_pr_does_not_count(self):
        rec = self.decide({PATH: DF, P.POLICY_PATH: policy_with(auth())}, base_policy=policy_with())
        self.assertEqual(rec["state"], "build_not_authorized")

    def test_07b_bootstrap_base_without_policy(self):
        rec = self.decide({PATH: DF, P.POLICY_PATH: policy_with(auth())}, base_policy="")
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertEqual(rec["candidate_recipes"][0]["reasons"], ["policy_not_trusted"])

    def test_07_invalid_base_policy_fails_closed(self):
        with self.assertRaises(P.PolicyError):
            self.decide({PATH: DF}, base_files={P.POLICY_PATH: "{}"})
        self.assertIn("state=build_not_authorized", self.via_main())

    # SG2 still applies -------------------------------------------------------------------------
    def test_08_sg2_block_or_unacknowledged_review(self):
        add = DF + "ADD https://x.invalid/a /a\n"
        self.assertEqual(self.state({PATH: add}, base_policy=policy_with(auth(add))), "build_blocked")
        pm = DF + "RUN apt-get install -y x\n"
        self.assertEqual(self.state({PATH: pm}, base_policy=policy_with(auth(pm))), "build_blocked")
        self.assertEqual(self.state({PATH: pm}, base_policy=policy_with(auth(pm, reviewed=[{"code": "package-manager", "line": 3}]))),
                         "candidate_recipe_static")
        unpinned = "FROM python:3.12-slim\nRUN true\n"
        self.assertEqual(self.state({PATH: unpinned}, base_policy=policy_with(auth(unpinned))), "build_blocked")

    def test_09_blocked_image_name(self):
        image = "pdr-candidate/generator:1"
        p = "candidates/generator/Dockerfile"
        self.assertEqual(self.state({p: DF}, base_policy=policy_with(auth(image=image))), "build_blocked")

    # file shape --------------------------------------------------------------------------------
    def test_10_deleted_symlinked_or_executable(self):
        self.assertEqual(self.state({}, base_files={PATH: DF}, deletes=[PATH]), "build_not_authorized")
        # a symlink whose target string is itself "authorized": refused by its mode, not by luck of the hash
        rec = self.decide({"candidates/demo/real": DF}, symlinks={PATH: "real"}, base_policy=policy_with(auth("real")))
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertIn("not_a_regular_file", rec["candidate_recipes"][0]["reasons"][0])
        rec = self.decide({PATH: DF}, executables=[PATH])
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertIn("mode 100755", rec["candidate_recipes"][0]["reasons"][0])

    def test_11_other_names_keep_the_project_image_path(self):
        for path in ("candidates/demo/Dockerfile.dev", "candidates/demo/sub/Dockerfile", "candidates/Dockerfile",
                     "Candidates/demo/Dockerfile", "x/candidates/demo/Dockerfile", "candidates/demo/build.Dockerfile"):
            with self.subTest(path=path):
                rec = self.decide({path: DF})
                self.assertEqual(rec["state"], "build_not_authorized")
                self.assertNotIn("candidate_recipes", rec)

    # mixed pull requests -----------------------------------------------------------------------
    def test_12_mixed_with_a_project_dockerfile_keeps_its_controls(self):
        rec = self.decide({PATH: DF, "runtime/images/pipeline/Dockerfile": "FROM scratch\nRUN true\n"})
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertIn("sg2", rec)  # the project-image path ran
        rec = self.decide({PATH: DF, "runtime/pdr_step/x.py": "X = 1\n"})
        self.assertEqual(rec["state"], "build_not_authorized")

    def test_13_mixed_bad_candidate_with_project_change_fails(self):
        rec = self.decide({PATH: DF + "\n", "runtime/images/pipeline/Dockerfile": "FROM scratch\nRUN true\n"})
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertIn("candidate_recipes", rec)

    def test_14_two_candidates_one_unauthorized(self):
        rec = self.decide({PATH: DF, "candidates/other/Dockerfile": DF.replace("true", "echo")})
        self.assertEqual(rec["state"], "build_not_authorized")

    def test_15_mixed_with_docs_and_security_tooling(self):
        self.assertEqual(self.state({PATH: DF, "docs/x.md": "# x\n", "tools/security/gate/notes.py": "# pdr: security-relevant\nX = 1\n"}),
                         "candidate_recipe_static")
        self.assertEqual(self.state({PATH: DF, "tools/run.py": "import subprocess\nsubprocess.run(['docker', 'run', 'x:1'])\n"}),
                         "static_evaluation_failed")
        bad = json.loads(policy_with(auth()))
        bad["severity"]["exceptions_allowed"] = True
        self.assertEqual(self.state({PATH: DF, P.POLICY_PATH: json.dumps(bad)}), "static_evaluation_failed")

    # the real recipe ---------------------------------------------------------------------------
    def test_16_committed_policy_and_r1_dockerfile(self):
        held = Path.home() / ".cache/pdr-a24a-runs/r1/held-out/Dockerfile"
        real = ROOT / "candidates/duckdb-d/Dockerfile"
        src = real if real.is_file() else held
        if not src.is_file():
            self.skipTest("R1 Dockerfile not available in this checkout")
        df = src.read_text()
        rec = self.decide({"candidates/duckdb-d/Dockerfile": df}, base_policy=json.dumps(F.raw_1_5_7()))
        self.assertEqual(rec["state"], "build_not_authorized", rec)  # run window D was for the probe only (doc 95)
        rec = self.decide({"candidates/duckdb-d/Dockerfile": df}, base_policy=json.dumps(F.raw_1_5_10()))
        self.assertEqual(rec["state"], "build_not_authorized", rec)  # run window E was for the probe only (doc 102)
        rec = self.decide({"candidates/duckdb-d/Dockerfile": df}, base_policy=(ROOT / P.POLICY_PATH).read_text())
        self.assertEqual(rec["state"], "candidate_recipe_static", rec)
        self.assertEqual(rec["candidate_recipes"][0]["image"], "pdr-candidate/duckdb-d:1.5.6")

    def test_17_workflow_builds_only_on_build_authorized(self):
        wf = (ROOT / ".github/workflows/images.yml").read_text()
        steps = wf.split("    steps:\n", 1)[1].split("\n      - ")[1:]
        for st in steps:
            if "id: gate" in st or st.startswith("uses: actions/checkout"):
                continue
            self.assertIn("steps.gate.outputs.state == 'build_authorized'", st, st.splitlines()[0])
        self.assertNotIn("candidate_recipe_static", wf)

    def test_18_project_images_unchanged(self):
        self.assertEqual(ci_images.DOCKERFILES, ("runtime/images/api/Dockerfile", "runtime/images/generator/Dockerfile",
                                                 "runtime/images/hapi-derived/Dockerfile", "runtime/images/pipeline/Dockerfile",
                                                 "tools/equivalence/reference.Dockerfile"))
        p = copy.deepcopy(json.loads((ROOT / P.POLICY_PATH).read_text()))
        self.assertFalse(any(a["image"] in ci_images.DOCKERFILES for a in p["build_authorizations"]))


if __name__ == "__main__":
    unittest.main()

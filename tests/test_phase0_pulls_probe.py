"""Phase 0 (doc 63): explicit pulls by digest, the B2 validation probe and the definitive R1 specification.

Temporary git repositories, synthetic image archives, a fake process runner and fake tools only: no Docker, no
registry, no network, no scanner, no GitHub call, no workflow run.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from test_security_gate_b2 import entry, env_anchor  # noqa: E402
from test_security_gate_r0 import DB_ARCHIVE, DB_SHA, db_locator  # noqa: E402
from test_security_gate_sign3gh import Base, context, git  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

PROBE = ROOT / "candidates" / "probe-b2"
R1 = ROOT / "candidates" / "duckdb-d"
SPECS = ROOT / BP.SPEC_DIR
RUNTIME_BASE = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
BUILD_BASE = "python:3.12-bookworm@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7"
# held out (doc 63 §3): committed in its own PR after the policy authorizes its build, like the R1 Dockerfile
PROBE_DOCKERFILE = (
    b"# Probe B2 (doc 63): minimal synthetic candidate for the V1/V2 validation. Built only by\n"
    b"# tools/security/gate/build_pipeline.py, like any candidate: base pulled by digest beforehand, no build step.\n"
    b"FROM " + RUNTIME_BASE.encode() + b"\n"
    b"COPY probe.py inventory.json /opt/probe/\n"
    b"USER 10001\n"
    b'CMD ["python3", "-I", "/opt/probe/probe.py"]\n')
PROBE_DOCKERFILE_SHA256 = "02e2da8db74f8789a0fd3d691fd6e71158d91eff854e5476c8bbca4c01425c81"
PROBE_DOCKERFILE_BLOB = "0303c42cce39e0bc4328afdebbfc0747d21e3985"
COMMITTED_DOCKERFILE_SHA256 = "e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7"  # version 4 (doc 101)
COMMITTED_DOCKERFILE_BLOB = "9dd06717d29846f0a438c8d46d798592d4b3c1b4"
R1_DOCKERFILE_SHA256 = "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba"


# ------------------------------------------------------------------------------------------- external images
class ExternalImages(unittest.TestCase):
    def test_01_r1_and_probe(self):
        self.assertEqual(SG2.external_images((R1 / "Dockerfile").read_text()), [BUILD_BASE, RUNTIME_BASE])
        self.assertEqual(SG2.external_images(PROBE_DOCKERFILE.decode()), [RUNTIME_BASE])

    def test_02_stages_scratch_flags_and_from_sources(self):
        d = "a@sha256:" + "1" * 64
        e = "b:2@sha256:" + "2" * 64
        text = (f"FROM --platform=linux/amd64 {d} AS Build\nFROM scratch\nCOPY --from=build /x /x\nCOPY --from=0 /y /y\n"
                f"COPY --chown=1:1 --from={e} /z /z\nRUN --mount=type=bind,from=build,target=/m true\n")
        self.assertEqual(SG2.external_images(text), [d, e])
        f = "c@sha256:" + "3" * 64
        self.assertEqual(SG2.external_images(f"FROM {d}\nRUN --mount=type=cache,target=/c --mount=type=bind,from={f},target=/m true\n"),
                         sorted([d, f]))

    def test_03_unpinned_or_variable_refused(self):
        for text in ("FROM python:3.12\n", "FROM $BASE\n", f"FROM {RUNTIME_BASE}\nCOPY --from=alpine:3 /a /a\n",
                     f"FROM {RUNTIME_BASE}\nRUN --mount=type=bind,from=busybox,target=/b true\n", "FROM --platform=x\n"):
            with self.assertRaises(ValueError, msg=text):
                SG2.external_images(text)


# ------------------------------------------------------------------------------------------- pull adapter
class Runner:
    def __init__(self, *, pull_rc=0, digests=None):
        self.calls, self.pull_rc, self.digests = [], pull_rc, digests

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw.get("env")))
        if argv[:2] == ["docker", "pull"]:
            return SimpleNamespace(returncode=self.pull_rc, stdout=b"", stderr=b"")
        return SimpleNamespace(returncode=0, stdout=json.dumps(self.digests).encode(), stderr=b"")


class PullAdapter(unittest.TestCase):
    TOOL = "anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"

    def test_01_anonymous_pull_for_the_platform_then_digest_verified(self):
        r = Runner(digests=["python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"])
        BP.Tools(runner=r).pull(RUNTIME_BASE, "linux/amd64")
        (pull, env), (inspect, env2) = r.calls
        self.assertEqual(pull, ["docker", "pull", "--quiet", "--platform=linux/amd64", RUNTIME_BASE])
        self.assertEqual(inspect[:3], ["docker", "image", "inspect"])
        for e in (env, env2):  # no Docker configuration: no registry credential is ever used
            self.assertEqual(e["DOCKER_CONFIG"], "/nonexistent")
            self.assertNotIn("DOCKER_AUTH_CONFIG", e)

    def test_02_tool_reference_with_namespace_and_tag(self):
        r = Runner(digests=["anchore/grype@" + self.TOOL.split("@")[1]])
        BP.Tools(runner=r).pull(self.TOOL, "linux/amd64")

    def test_03_other_digest_or_repository_refused(self):
        for seen in (["python@sha256:" + "f" * 64], ["other@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"],
                     [], None, "not a list"):
            with self.assertRaises(BP.PipelineError) as cm:
                BP.Tools(runner=Runner(digests=seen)).pull(RUNTIME_BASE, "linux/amd64")
            self.assertEqual(cm.exception.code, "pull_unverified", seen)

    def test_04_failed_or_unpinned_pull_refused(self):
        with self.assertRaises(BP.PipelineError) as cm:
            BP.Tools(runner=Runner(pull_rc=1)).pull(RUNTIME_BASE, "linux/amd64")
        self.assertEqual(cm.exception.code, "pull_failed")
        r = Runner()
        for ref in ("python:3.12-slim", "python@sha256:abc"):
            with self.assertRaises(BP.PipelineError) as cm:
                BP.Tools(runner=r).pull(ref, "linux/amd64")
            self.assertEqual(cm.exception.code, "pull_not_authorized")
        self.assertEqual(r.calls, [])


class PullAuthorizationsShape(unittest.TestCase):
    """Checked by the guard (not the policy validator, which is part of the verifier bundle the anchor pins)."""

    def require(self, entries, purpose="candidate-base"):
        from tools.security.gate import guard as G
        raw = json.loads((ROOT / P.POLICY_PATH).read_text())
        pol = {"policy": P.validate(dict(raw, pull_authorizations=entries)), "trusted": True}
        return G.require_pull(RUNTIME_BASE, pol=pol, purpose=purpose)

    def codes(self, entries, purpose="candidate-base"):
        from tools.security.gate import contract
        with self.assertRaises(contract.GateBlocked) as cm:
            self.require(entries, purpose)
        return {r["code"] for r in cm.exception.result["reasons"]}

    def test_shape(self):
        good = {"reference": RUNTIME_BASE, "purpose": "candidate-base", "reason": "probe and R1 runtime base"}
        self.assertEqual(self.require([good]), RUNTIME_BASE)
        self.assertEqual(self.codes([]), {"pull_not_authorized"})
        self.assertEqual(self.codes([dict(good, reference=BUILD_BASE)]), {"pull_not_authorized"})
        for bad in ([dict(good, reference="python:3.12-slim"), dict(good, reference=BUILD_BASE)], [{"reference": RUNTIME_BASE, "reason": "x"}],
                    [dict(good, reason=" ")], [good, good], [dict(good, extra=1)], [dict(good, purpose="anything")]):
            self.assertEqual(self.codes(bad), {"pull_authorizations_invalid"}, bad)

    def test_purpose_does_not_carry_over(self):
        # policy 1.4.0 (doc 64): a candidate base is not an analyzed image the images workflow may pull, and the reverse
        cand = {"reference": RUNTIME_BASE, "purpose": "candidate-base", "reason": "base"}
        self.assertEqual(self.codes([cand], "analyzed-image"), {"pull_not_authorized"})
        self.assertEqual(self.codes([dict(cand, purpose="analyzed-image")], "candidate-base"), {"pull_not_authorized"})
        self.assertEqual(self.require([dict(cand, purpose="analyzed-image")], "analyzed-image"), RUNTIME_BASE)
        self.assertIn("pull_purpose_unknown", self.codes([cand], "other"))


# ------------------------------------------------------------------------------------------- probe through the pipeline
def probe_policy(*, pull_authorized=True, grants=("pull", "db-update", "artifact-read", "tool-execution")) -> dict:
    """What the phase-1 owner PR would add for the probe, on the enabled test policy."""
    base = S.enabled_policy()
    p = copy.deepcopy(base["policy"])
    p["build_authorizations"] = [{"image": "pdr-candidate/probe-b2:1", "dockerfile_sha256": PROBE_DOCKERFILE_SHA256,
                                  "reviewed": [], "reason": "B2 validation probe"}]
    p["pull_authorizations"] = [{"reference": RUNTIME_BASE, "purpose": "candidate-base", "reason": "probe runtime base"}] if pull_authorized else []
    tool = next(t["reference"] for t in p["tool_authorizations"] if t["role"] == "vulnerability-scan")
    p["tool_grants"] = [S.grant(tool, g, db={"sha256": DB_SHA, "built": F.DB["status"]["built"]} if g == "tool-execution" else None)
                        for g in grants]
    P.validate(copy.deepcopy(p))
    return dict(base, policy=p, sha256=digest(p))


class ProbeTools(BP.Tools):
    def __init__(self):
        super().__init__()
        self.calls, self.ids = [], None

    def fetch(self, url, dest):  # the probe has no acquisition
        raise AssertionError("no fetch expected")

    def containerd_store(self):  # the host's Docker is never touched by a test (test_candidate_docker_adapter)
        pass

    def pull(self, reference, platform):
        self.calls.append(("pull", reference, platform))

    def build(self, argv, epoch):
        self.calls.append(("build", tuple(argv)))
        ctx = Path(argv[-1])
        files = [("opt/probe/probe.py", "file", (ctx / "probe.py").read_bytes()),
                 ("opt/probe/inventory.json", "file", (ctx / "inventory.json").read_bytes())]
        dest = next(a.split("dest=", 1)[1].split(",", 1)[0] for a in argv if a.startswith("--output="))
        self.ids = F.oci_archive(Path(dest), [F.layer(files)])

    def load(self, archive, image):
        self.calls.append(("load", image))
        return self.ids["top"]

    def db_fetch(self, dest, path):
        self.calls.append(("db-fetch", path))
        out = Path(dest) / "db.tar.zst"
        out.write_bytes(DB_ARCHIVE)
        return out

    def db_import(self, tool, archive, db):
        self.calls.append(("db-import",))

    def scan(self, tool, target, mount, db):
        self.calls.append(("scan", target))
        if F.is_coverage(target):
            return F.coverage_answer(mount)
        return json.dumps(F.scan()).encode()


class ProbePipeline(Base):
    """The committed probe files and spec, the held-out Dockerfile, through the same pipeline and SG4 as R1."""

    def setUp(self):
        super().setUp()
        self.pol = probe_policy()
        files = {"candidates/probe-b2/Dockerfile": PROBE_DOCKERFILE,
                 "candidates/probe-b2/probe.py": (PROBE / "probe.py").read_bytes(),
                 "candidates/probe-b2/inventory.json": (PROBE / "inventory.json").read_bytes(),
                 f"{BP.SPEC_DIR}/probe-b2.json": (SPECS / "probe-b2.json").read_bytes(), BP.DB_LOCATOR: db_locator(),
                 f"{BP.SPEC_DIR}/probe-b2.triage.json": (SPECS / "probe-b2.triage.json").read_bytes()}
        files |= {str(f.relative_to(ROOT)): f.read_bytes() for f in (SPECS / "evidence" / "probe-b2").glob("*.json")}
        for name, data in files.items():
            f = self.repo / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "probe")
        self.commit_anchor(env_anchor(self.keys, self.pol))
        self.seq = 2
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()

    def repin(self, pol: dict) -> None:
        """A policy variant needs an anchor pinning it (otherwise every tool grant refuses for the pin alone)."""
        self.seq += 1
        self.pol = pol
        self.commit_anchor(env_anchor(self.keys, pol, sequence=self.seq))
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()

    def run_bp(self, pol=None, tools=None, builds=1):
        tools = tools or ProbeTools()
        spec = BP.load_spec(self.repo, self.ctx["commit"], "probe-b2")
        made = BP.run(spec, self.ctx, self.trust, pol or self.pol, self.tmp() / "work", repo=self.repo, now=F.NOW, tools=tools,
                      verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=builds)
        return made, tools

    def sg4(self, made, comment):
        from tools.security.gate import sg4_approval
        with mock.patch.object(sg4_approval, "verifier_identity", return_value=self.trust["verifier_pin"]["sha256"]):
            return sg4_approval.verify("t", kind="execution", entry_point=made["entry_point"], record=made["record"], signature=None,
                                       evidence=made["evidence"], pol=self.pol, trust=self.trust, clock=C.FixedClock(F.NOW),
                                       approval={"approvals": [entry(comment)], "context": self.ctx})

    def test_01_record_passes_sg4_only_with_the_bound_approval(self):
        made, _ = self.run_bp()
        image_id = json.loads(made["record"])["artifact"]["image_id"]
        self.assertEqual(self.sg4(made, EA.required_comment(image_id, 1001, 1))["status"], "pass")
        self.assertNotEqual(self.sg4(made, EA.required_comment(image_id, 1001, 2))["status"], "pass")  # V2: other attempt
        self.assertNotEqual(self.sg4(made, EA.required_comment("sha256:" + "e" * 64, 1001, 1))["status"], "pass")  # V1.5

    def test_02_order_pulls_before_the_build_and_nothing_else_fetched(self):
        made, tools = self.run_bp()
        kinds = [c[0] for c in tools.calls]
        self.assertEqual(kinds, ["pull", "pull", "build", "load", "db-fetch", "db-import", "scan", "scan", "scan"])
        tool = next(t for t in self.pol["policy"]["tool_authorizations"] if t["role"] == "vulnerability-scan")
        self.assertEqual(tools.calls[0][1:], (RUNTIME_BASE, "linux/amd64"))
        self.assertEqual(tools.calls[1][1:], (tool["reference"], tool["platform"]))
        argv = tools.calls[2][1]
        self.assertIn("--pull=false", argv)
        self.assertIn("--network=none", argv)
        prov = json.loads(made["evidence"]["provenance"])
        self.assertEqual(prov["pulled"], [RUNTIME_BASE, tool["reference"]])

    def test_03_record_binds_the_probe(self):
        made, _ = self.run_bp()
        a = json.loads(made["record"])["artifact"]
        self.assertEqual(a["build"], {"image": "pdr-candidate/probe-b2:1", "dockerfile_sha256": PROBE_DOCKERFILE_SHA256})
        self.assertEqual(a["components"], {"opt/probe/probe.py": hashlib.sha256((PROBE / "probe.py").read_bytes()).hexdigest()})
        self.assertEqual(a["inputs"], {})

    def test_04_base_pull_not_authorized_refuses_before_any_pull_or_build(self):
        tools = ProbeTools()
        self.repin(probe_policy(pull_authorized=False))
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=tools)
        self.assertEqual(cm.exception.code, "pull_not_authorized")
        self.assertEqual(tools.calls, [])

    def test_05_each_missing_scanner_grant_refuses_before_any_pull_or_build(self):
        for missing in ("pull", "db-update", "artifact-read", "tool-execution"):
            tools = ProbeTools()
            grants = tuple(g for g in ("pull", "db-update", "artifact-read", "tool-execution") if g != missing)
            self.repin(probe_policy(grants=grants))
            with self.assertRaises(BP.PipelineError, msg=missing) as cm:
                self.run_bp(tools=tools)
            self.assertEqual(cm.exception.code, "tool_not_authorized", missing)
            self.assertEqual(tools.calls, [], missing)

    def test_06_untrusted_policy_refuses(self):
        pol = dict(self.pol, trusted=False)
        tools = ProbeTools()
        with self.assertRaises(BP.PipelineError):
            self.run_bp(pol=pol, tools=tools)
        self.assertNotIn("build", [c[0] for c in tools.calls])


# ------------------------------------------------------------------------------------------- committed files
class CommittedFiles(unittest.TestCase):
    def test_01_probe_spec_inventory_and_held_out_dockerfile(self):
        s = BP.parse_spec((SPECS / "probe-b2.json").read_bytes(), "probe-b2")
        self.assertEqual(s["acquisitions"], [])
        self.assertEqual(s["build"]["image"], "pdr-candidate/probe-b2:1")
        inv = json.loads((PROBE / "inventory.json").read_bytes())
        self.assertEqual(inv["artifacts"], [{"name": "opt/probe/probe.py", "sha256": hashlib.sha256((PROBE / "probe.py").read_bytes()).hexdigest(),
                                             "components": []}])
        self.assertEqual(hashlib.sha256(PROBE_DOCKERFILE).hexdigest(), PROBE_DOCKERFILE_SHA256)
        self.assertEqual(hashlib.sha1(b"blob %d\0" % len(PROBE_DOCKERFILE) + PROBE_DOCKERFILE).hexdigest(), PROBE_DOCKERFILE_BLOB)
        # held out until policy 1.4.0 authorized its build (doc 64), then committed alone (PR B): the file is the
        # recorded identity, byte for byte, as a regular non-executable blob
        df = PROBE / "Dockerfile"
        self.assertTrue(df.is_file() and not df.is_symlink())
        # replaced by the recipe on the new base (docs 72 and 73), then by the one of version 4 (docs 99 to 101); the first one stays as this module's fixture
        self.assertEqual(hashlib.sha256(df.read_bytes()).hexdigest(), COMMITTED_DOCKERFILE_SHA256)
        self.assertEqual(len(df.read_bytes()), 391)
        tree = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-s", "--", "candidates/probe-b2/Dockerfile"],
                              capture_output=True, text=True, check=True).stdout.split()
        if tree:  # tracked: mode and blob as recorded
            self.assertEqual(tree[:2], ["100644", COMMITTED_DOCKERFILE_BLOB])
        pol = json.loads((ROOT / P.POLICY_PATH).read_text())
        # policy 1.5.9 (doc 100) authorizes the committed recipe, and no earlier one
        self.assertIn(COMMITTED_DOCKERFILE_SHA256, [b["dockerfile_sha256"] for b in pol["build_authorizations"]])
        for old in (F.PROBE_RECIPE_V3, PROBE_DOCKERFILE_SHA256):
            self.assertNotIn(old, [b["dockerfile_sha256"] for b in pol["build_authorizations"]])
        doc = (ROOT / "docs" / "63-phase0-pulls-probe-r1-spec.md").read_text()
        self.assertIn(PROBE_DOCKERFILE.decode(), doc)
        for v in (PROBE_DOCKERFILE_SHA256, PROBE_DOCKERFILE_BLOB):
            self.assertIn(v, doc)
        sg2 = SG2.analyse(PROBE_DOCKERFILE.decode(), json.loads((ROOT / P.POLICY_PATH).read_text()))
        self.assertEqual((sg2["block"], sg2["review"]), (0, 0))

    def test_02_probe_has_no_privileged_path(self):
        # the probe is an ordinary candidate: no gate module names it; the policy names it only in a build
        # authorization of the same shape as R1's (policy 1.4.0, doc 64)
        for f in (ROOT / "tools" / "security" / "gate").glob("*.py"):
            self.assertNotIn("probe-b2", f.read_text(), f.name)
        pol = json.loads((ROOT / P.POLICY_PATH).read_text())
        rest = dict(pol, build_authorizations=[b for b in pol["build_authorizations"] if "probe" not in json.dumps(b)])
        self.assertNotIn("probe-b2", json.dumps(rest))
        mine = [b for b in pol["build_authorizations"] if b["image"] == "pdr-candidate/probe-b2:1"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(set(mine[0]), set(pol["build_authorizations"][0]))

    def test_03_r1_spec_bound_to_the_recorded_artifacts(self):
        s = BP.parse_spec((SPECS / "duckdb-d.json").read_bytes(), "duckdb-d")
        lock = {e["name"]: e for e in json.loads((R1 / "lock.json").read_bytes())}
        self.assertEqual(sorted(a["name"] for a in s["acquisitions"]), sorted(lock))
        for a in s["acquisitions"]:
            want = {k: v for k, v in lock[a["name"]].items() if k != "role"}
            self.assertEqual({k: v for k, v in a.items() if k not in BP.ACQ_EXTRA}, want, a["name"])
            self.assertIsNone(a["image_path"])
            self.assertTrue(a["context_path"].startswith("inputs/"))
        self.assertEqual(hashlib.sha256((ROOT / s["build"]["dockerfile"]).read_bytes()).hexdigest(), R1_DOCKERFILE_SHA256)
        pol = json.loads((ROOT / P.POLICY_PATH).read_text())
        self.assertIn({"image": s["build"]["image"], "dockerfile_sha256": R1_DOCKERFILE_SHA256},
                      [{k: b[k] for k in ("image", "dockerfile_sha256")} for b in pol["build_authorizations"]])
        self.assertFalse((R1 / "spec.draft.json").exists())

    def test_04_specs_load_from_this_commit(self):
        committed = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "--name-only", "HEAD", "--", BP.SPEC_DIR + "/"],
                                   capture_output=True, text=True, check=True).stdout.split()
        if not committed:
            self.skipTest("specs not yet committed in this checkout")
        head = git(ROOT, "rev-parse", "HEAD")
        for c in ("duckdb-d", "probe-b2"):
            self.assertEqual(BP.load_spec(ROOT, head, c)["id"], c)

    def test_05_active_policy_grants_nothing_or_one_bounded_window(self):
        # 1.4.0: declarative pull authorizations (candidate bases only), no grant; 1.4.1 (doc 66): one run window
        pol = json.loads((ROOT / P.POLICY_PATH).read_text())
        self.assertIn(F.committed_state(pol), ("inert", "run-window"))
        self.assertEqual({a["purpose"] for a in pol["pull_authorizations"]}, {"candidate-base"})


if __name__ == "__main__":
    unittest.main()

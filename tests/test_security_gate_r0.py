"""R0: generic candidate build pipeline (SG0-SG3, two reproducible builds, record) and its use by the B2 driver.
Temporary git repositories, synthetic image archives and fake tools only: no Docker, no network, no scanner,
no GitHub call, no workflow run.
"""

from __future__ import annotations

import copy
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
import sign_fixtures as S  # noqa: E402
from test_security_gate_b2 import OWNER, entry, env_anchor  # noqa: E402
from test_security_gate_sign3gh import Base, Docker, context, gh_env, git  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg5_preexec as SG5  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

PAYLOAD = F.ZLIB_BYTES
PAYLOAD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
IMAGE = "pdr-candidate/synthetic:1"
DOCKERFILE = b"FROM scratch@sha256:" + b"0" * 64 + b"\nCOPY lib/libsynth.so /opt/lib/libsynth.so\nUSER 10001\n"
URL = "https://downloads.example.invalid/libsynth.so"
EPOCH = 1765843200
DB_ARCHIVE = b"synthetic scanner database archive"
DB_SHA = hashlib.sha256(DB_ARCHIVE).hexdigest()
DB_PATH = "vulnerability-db_v6.1.10_2026-12-14T00:00:00Z_1.tar.zst"


def db_locator(**changes) -> bytes:
    """The committed locator of the pinned snapshot (doc 65): the grant's sha256 and built, the archive's name."""
    d = {"schema": BP.DB_LOCATOR_SCHEMA, "path": DB_PATH, "sha256": DB_SHA, "built": F.DB["status"]["built"],
         "schema_version": "v6.1.10"}
    d.update(changes)
    return json.dumps(d).encode()


BASE = "scratch@sha256:" + "0" * 64  # the fixture's digest-pinned base: pulled like any external image (doc 63)


def spec(**changes) -> dict:
    s = {"schema": BP.SPEC_SCHEMA, "id": "synthetic", "purpose": "R0 synthetic candidate", "entry_point": "t",
         "platform": {"os": "linux", "architecture": "amd64", "variant": None},
         "build": {"image": IMAGE, "dockerfile": "candidates/synthetic/Dockerfile", "context": "candidates/synthetic",
                   "source_date_epoch": EPOCH},
         "acquisitions": [{"name": "libsynth", "type": "native-library", "url": URL, "version": "1.0", "platform": "linux_amd64",
                           "sha256": PAYLOAD_SHA, "size": len(PAYLOAD), "license": "synthetic",
                           "provenance": {"source": URL, "hash_source": "official-origin-https"},
                           "context_path": "lib/libsynth.so", "image_path": "opt/lib/libsynth.so"}],
         "inventory": {"source": "commit", "path": "candidates/synthetic/inventory.json"}, "built": [], "triage": None}
    s.update(changes)
    return s


def inventory() -> dict:
    inv = F.inventory(F.art("opt/lib/libsynth.so"))
    inv["artifacts"][0]["components"] = [F.zlib()]
    inv["artifacts"][0]["sha256"] = PAYLOAD_SHA
    return inv


def r0_policy() -> dict:
    """The enabled test policy plus what an owner decision would add for this synthetic candidate."""
    base = S.enabled_policy()
    p = copy.deepcopy(base["policy"])
    p["artifact_types"]["native-library"].update(origins=["https://downloads.example.invalid/"], min_authenticity="pinned_in_trusted_lock")
    p["build_authorizations"] = [{"image": IMAGE, "dockerfile_sha256": hashlib.sha256(DOCKERFILE).hexdigest(), "reviewed": [],
                                  "reason": "R0 synthetic test"}]
    tool = next(t["reference"] for t in p["tool_authorizations"] if t["role"] == "vulnerability-scan")
    p["pull_authorizations"] = [{"reference": BASE, "purpose": "candidate-base", "reason": "R0 synthetic base"}]
    p["tool_grants"] = [S.grant(tool, "pull"), S.grant(tool, "db-update"), S.grant(tool, "artifact-read"),
                        S.grant(tool, "tool-execution", db={"sha256": DB_SHA, "built": F.DB["status"]["built"]})]
    P.validate(copy.deepcopy(p))
    return dict(base, policy=p, sha256=digest(p))


class FakeTools(BP.Tools):
    """Builds a synthetic OCI archive from the context the pipeline prepared (reproducible unless told otherwise)."""

    def __init__(self, *, drift=False, scan=None, load_id="top"):
        super().__init__()
        self.drift, self.builds, self.calls, self.scan_doc, self.load_id = drift, 0, [], scan or F.scan(), load_id
        self.ids = None

    def fetch(self, url, dest):
        self.calls.append(("fetch", url))
        Path(dest).write_bytes(PAYLOAD)

    def containerd_store(self):  # the host's Docker is never touched by a test (test_candidate_docker_adapter)
        pass

    def pull(self, reference, platform):
        self.calls.append(("pull", reference))

    def build(self, argv, epoch):
        self.calls.append(("build", tuple(argv)))
        self.builds += 1
        ctx = Path(argv[-1])
        lib = (ctx / "lib" / "libsynth.so").read_bytes()
        files = [("opt/lib/libsynth.so", "file", lib)]
        if self.drift:
            files.append(("etc/build-id", "file", str(self.builds).encode()))
        dest = next(a.split("dest=", 1)[1].split(",", 1)[0] for a in argv if a.startswith("--output="))
        self.ids = F.oci_archive(Path(dest), [F.layer(files)])

    def load(self, archive, image):
        self.calls.append(("load", image))
        return self.ids[self.load_id]

    def db_fetch(self, dest, path):
        self.calls.append(("db-fetch", path))
        out = Path(dest) / "db.tar.zst"
        out.write_bytes(getattr(self, "db_bytes", DB_ARCHIVE))
        return out

    def db_import(self, tool, archive, db):
        self.calls.append(("db-import", tool))

    def scan(self, tool, target, mount, db):
        self.calls.append(("scan", target))
        if F.is_coverage(target):
            return F.coverage_answer(mount, self.scan_doc["descriptor"]["db"])
        return json.dumps(self.scan_doc).encode()


class Pipeline(Base):
    def setUp(self):
        super().setUp()
        self.pol = r0_policy()
        self.files = {"candidates/synthetic/Dockerfile": DOCKERFILE, "candidates/synthetic/inventory.json": json.dumps(inventory()).encode(),
                      "candidates/synthetic/README": b"synthetic build context\n",
                      f"{BP.SPEC_DIR}/synthetic.json": json.dumps(spec()).encode(), BP.DB_LOCATOR: db_locator()}
        self.commit_files(self.files)
        self.commit_anchor(env_anchor(self.keys, self.pol))
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()

    def commit_files(self, files: dict) -> None:
        for name, data in files.items():
            f = self.repo / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "candidate files")

    def run_bp(self, tools=None, s=None, **kw):
        tools = tools or FakeTools()
        made = BP.run(s or spec(), self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo, now=F.NOW, tools=tools,
                      verifier_sha256=self.trust["verifier_pin"]["sha256"], **kw)
        return made, tools

    def test_01_record_passes_sg4_with_a_bound_environment_approval(self):
        made, tools = self.run_bp()
        from tools.security.gate import sg4_approval
        image_id = json.loads(made["record"])["artifact"]["image_id"]
        approvals = [entry(EA.required_comment(image_id, 1001, 1))]
        with mock.patch.object(sg4_approval, "verifier_identity", return_value=self.trust["verifier_pin"]["sha256"]):
            r = sg4_approval.verify("t", kind="execution", entry_point="t", record=made["record"], signature=None,
                                    evidence=made["evidence"], pol=self.pol, trust=self.trust, clock=C.FixedClock(F.NOW),
                                    approval={"approvals": approvals, "context": self.ctx})
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(tools.builds, 2)

    def test_02_order_fetch_then_builds_then_load_then_scans(self):
        _, tools = self.run_bp()
        kinds = [c[0] for c in tools.calls]
        self.assertEqual(kinds, ["fetch", "pull", "pull", "build", "build", "load", "db-fetch", "db-import", "scan", "scan", "scan"])
        self.assertEqual([c[1] for c in tools.calls if c[0] == "pull"],
                         [BASE, next(t["reference"] for t in self.pol["policy"]["tool_authorizations"] if t["role"] == "vulnerability-scan")])

    def test_03_deterministic_build_arguments(self):
        _, tools = self.run_bp()
        a1, a2 = (c[1] for c in tools.calls if c[0] == "build")
        strip = lambda argv: [x for x in argv if "dest=" not in x and not x.startswith("--file=") and "/context" not in x]  # noqa: E731
        self.assertEqual(strip(a1), strip(a2))
        for flag in ("--no-cache", "--network=none", "--provenance=false", "--sbom=false", f"--build-arg=SOURCE_DATE_EPOCH={EPOCH}",
                     "--platform=linux/amd64"):
            self.assertIn(flag, a1)
        self.assertTrue(any("rewrite-timestamp=true" in x for x in a1))

    def test_04b_builds_parameter(self):
        _, tools = self.run_bp(builds=1)
        self.assertEqual(tools.builds, 1)
        with self.assertRaises(BP.PipelineError):
            self.run_bp(builds=3)
        with self.assertRaises(BP.PipelineError):
            self.run_bp(builds=0)

    def test_04_two_different_builds_refused(self):
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(FakeTools(drift=True))
        self.assertEqual(cm.exception.code, "build_not_reproducible")

    def test_05_sg2_refuses_before_any_build(self):
        self.pol["policy"]["build_authorizations"] = []
        self.pol["sha256"] = digest(self.pol["policy"])
        tools = FakeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools)
        self.assertEqual(cm.exception.code, "stage_refused")
        self.assertNotIn("build", [c[0] for c in tools.calls])

    def test_06_sg0_hash_mismatch_refused_before_any_build(self):
        s = spec()
        s["acquisitions"][0]["sha256"] = "0" * 64
        tools = FakeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools, s=s)
        self.assertEqual(cm.exception.code, "stage_refused")
        self.assertNotIn("build", [c[0] for c in tools.calls])

    def test_07_scanner_without_grant_refused_before_scanning(self):
        self.pol["policy"]["tool_grants"] = self.pol["policy"]["tool_grants"][:2]
        self.pol["sha256"] = digest(self.pol["policy"])
        self.commit_anchor(env_anchor(self.keys, self.pol, sequence=3))
        self.trust = self.load()
        tools = FakeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools)
        self.assertEqual(cm.exception.code, "tool_not_authorized")
        self.assertNotIn("scan", [c[0] for c in tools.calls])

    def test_07b_database_other_than_the_pinned_snapshot_refused_before_scanning(self):
        tools = FakeTools()
        tools.db_bytes = b"another database"
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools)
        self.assertEqual(cm.exception.code, "db_mismatch")  # doc 65: checked against the locator before the guard
        self.assertNotIn("db-import", [c[0] for c in tools.calls])
        db = copy.deepcopy(F.DB)
        db["status"]["built"] = "2026-12-14T08:00:00Z"
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(FakeTools(scan=F.scan(db=db)))
        self.assertEqual(cm.exception.code, "db_mismatch")

    def test_08_critical_finding_refused(self):
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(FakeTools(scan=F.scan(F.match("CVE-2026-0001", "libsynth", "1.0", "Critical"))))
        self.assertEqual(cm.exception.code, "stage_refused")

    def test_09_loaded_id_not_a_verified_address_refused(self):
        tools = FakeTools()
        tools.load = lambda archive, image: "sha256:" + "9" * 64
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools)
        self.assertEqual(cm.exception.code, "stage_refused")

    def test_10_context_comes_from_the_commit_not_the_working_tree(self):
        (self.repo / "candidates/synthetic/untracked.bin").write_bytes(b"local")
        (self.repo / "candidates/synthetic/README").write_bytes(b"modified locally")
        seen = {}

        class Spy(FakeTools):
            def build(self, argv, epoch):
                ctx = Path(argv[-1])
                seen["files"] = sorted(p.relative_to(ctx).as_posix() for p in ctx.rglob("*") if p.is_file())
                seen["readme"] = (ctx / "README").read_bytes()
                super().build(argv, epoch)
        self.run_bp(Spy())
        self.assertEqual(seen["files"], ["Dockerfile", "README", "inventory.json", "lib/libsynth.so"])
        self.assertEqual(seen["readme"], b"synthetic build context\n")

    def test_11_acquisition_cannot_overwrite_a_committed_file(self):
        s = spec()
        s["acquisitions"][0]["context_path"] = "README"
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(s=s)
        self.assertEqual(cm.exception.code, "spec_invalid")

    def test_12_spec_validation(self):
        good = json.dumps(spec()).encode()
        self.assertEqual(BP.parse_spec(good, "synthetic")["id"], "synthetic")
        bad = [spec(id="other"), spec(extra=1), spec(schema="x"), spec(triage="../t.json"),
               spec(platform={"os": "windows", "architecture": "amd64", "variant": None}),
               spec(build=dict(spec()["build"], source_date_epoch="0")), spec(build=dict(spec()["build"], image="Bad Name")),
               spec(build=dict(spec()["build"], context="/abs")), spec(inventory={"source": "commit", "path": "a/../../b"})]
        for s in bad:
            with self.subTest(str(s)[:60]), self.assertRaises(BP.PipelineError):
                BP.parse_spec(json.dumps(s).encode(), "synthetic")
        dup = spec()
        dup["acquisitions"].append(dict(dup["acquisitions"][0]))
        with self.assertRaises(BP.PipelineError):
            BP.parse_spec(json.dumps(dup).encode(), "synthetic")
        with self.assertRaises(BP.PipelineError):
            BP.parse_spec(b'{"schema": 1, "schema": 2}', "synthetic")

    def test_13_spec_read_from_the_commit_only(self):
        self.assertEqual(BP.load_spec(self.repo, self.ctx["commit"], "synthetic")["id"], "synthetic")
        with self.assertRaises(BP.PipelineError) as cm:
            BP.load_spec(self.repo, self.ctx["commit"], "absent")
        self.assertEqual(cm.exception.code, "pipeline_not_configured")
        (self.repo / BP.SPEC_DIR / "local.json").write_bytes(json.dumps(spec(id="local")).encode())
        with self.assertRaises(BP.PipelineError):
            BP.load_spec(self.repo, self.ctx["commit"], "local")
        with self.assertRaises(BP.PipelineError) as cm:
            BP.load_spec(self.repo, self.ctx["commit"], "../x")
        self.assertEqual(cm.exception.code, "candidate_invalid")

    def test_14_real_build_argv_shape(self):
        argv = BP.build_argv(image=IMAGE, dockerfile=Path("/w/Dockerfile1"), context=Path("/w/c"), platform=spec()["platform"],
                             epoch=EPOCH, dest=Path("/w/image1.tar"))
        self.assertEqual(argv[:3], ["docker", "buildx", "build"])
        self.assertEqual(argv[-1], "/w/c")
        self.assertNotIn("--push", argv)
        self.assertFalse(any("${{" in a for a in argv))

    def test_15_https_only_fetch_and_bounded(self):
        t = BP.Tools(opener=mock.Mock(side_effect=AssertionError("network")))
        with self.assertRaises(BP.PipelineError):
            t.fetch("http://downloads.example.invalid/x", self.tmp() / "x")

        class Resp:
            def __init__(self, url, chunks):
                self.url, self.chunks = url, list(chunks)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def geturl(self):
                return self.url

            def read(self, n):
                return self.chunks.pop(0) if self.chunks else b""
        t = BP.Tools(opener=lambda req, timeout: Resp("http://evil.invalid/x", [b"x"]))
        with self.assertRaises(BP.PipelineError) as cm:
            t.fetch(URL, self.tmp() / "y")
        self.assertEqual(cm.exception.code, "origin_not_authorized")
        with mock.patch.object(BP, "MAX_FETCH_BYTES", 3):
            t = BP.Tools(opener=lambda req, timeout: Resp(URL, [b"ab", b"cd"]))
            with self.assertRaises(BP.PipelineError) as cm:
                t.fetch(URL, self.tmp() / "z")
        self.assertEqual(cm.exception.code, "artifact_too_large")


class DriverWithPipeline(Pipeline):
    """B2 end to end on the R0 pipeline: build job, approval, execute job rebuilding the same artifact."""

    def drive(self, approvals, *, execute_tools=None):
        genv = dict(gh_env(self.ctx), GITHUB_OUTPUT=str(self.tmp() / "out"))
        kw = {"ssh_version_fn": lambda: "10.2", "allow_test_principals": True}
        made_tools = {"build": FakeTools(), "run": execute_tools or FakeTools()}
        mk = lambda phase: {"synthetic": lambda ctx, trust, pol, work: BP.run(  # noqa: E731
            spec(), ctx, trust, pol, work, repo=self.repo, now=F.NOW, tools=made_tools[phase],
            verifier_sha256=self.trust["verifier_pin"]["sha256"], builds=1)}
        with mock.patch.object(P, "load_from_commit", return_value=self.pol, create=True), \
                mock.patch.object(CR, "load_policy", return_value=self.pol):
            o = CR.build(self.repo, genv, self.tmp() / "b", candidate="synthetic", pipelines=mk("build"), **kw)
            d = Docker()
            from tools.security.gate import sg4_approval
            with mock.patch.object(sg4_approval, "verifier_identity", return_value=self.trust["verifier_pin"]["sha256"]):
                res = CR.run_approved(self.repo, genv, self.tmp() / "r", candidate="synthetic", expected_image=o["image_id"],
                                      expected_artifact=o["artifact_sha256"], fetch_approvals=lambda ctx: approvals(o),
                                      clock=C.FixedClock(F.NOW), resolver=self.resolver(o), inspect=lambda ref: o["image_id"],
                                      docker=d, pipelines=mk("run"), **kw)
        return o, res, d

    def resolver(self, o):
        return lambda i, art, layers: {"manifest_digest": art["manifest_digest"], "platform": "linux/amd64"}

    def test_01_bound_approval_runs_the_identical_rebuild(self):
        o, res, d = self.drive(lambda o: [entry(EA.required_comment(o["image_id"], 1001, 1))])
        self.assertEqual(res["status"], "pass")
        self.assertEqual(d.calls[-1][-1], o["image_id"])

    def test_02_non_reproducible_rebuild_refused(self):
        with self.assertRaises(CR.CandidateError) as cm:
            self.drive(lambda o: [entry(EA.required_comment(o["image_id"], 1001, 1))], execute_tools=FakeTools(drift=True))
        self.assertEqual(cm.exception.code, "rebuild_divergent")  # B2: the second independent build is the other job's

    def test_04_consistent_but_different_rebuild_refused_as_divergent(self):
        class Other(FakeTools):
            def build(self, argv, epoch):
                ctx = Path(argv[-1])
                dest = next(x.split("dest=", 1)[1].split(",", 1)[0] for x in argv if x.startswith("--output="))
                self.calls.append(("build", tuple(argv)))
                self.ids = F.oci_archive(Path(dest), [F.layer([("opt/lib/libsynth.so", "file", (ctx / "lib" / "libsynth.so").read_bytes()),
                                                               ("etc/other", "file", b"same in both builds of this job")])])
        with self.assertRaises(CR.CandidateError) as cm:
            self.drive(lambda o: [entry(EA.required_comment(o["image_id"], 1001, 1))], execute_tools=Other())
        self.assertEqual(cm.exception.code, "rebuild_divergent")

    def test_03_unbound_approval_refused_before_any_rebuild(self):
        execute_tools = FakeTools()
        with self.assertRaises(CR.CandidateError) as cm:
            self.drive(lambda o: [entry(EA.required_comment(o["image_id"], 1001, 2))], execute_tools=execute_tools)
        self.assertEqual(cm.exception.code, "approval_not_bound")
        self.assertEqual(execute_tools.builds, 0)

    def test_05_one_build_per_job_in_b2(self):
        execute_tools = FakeTools()
        o, res, d = self.drive(lambda o: [entry(EA.required_comment(o["image_id"], 1001, 1))], execute_tools=execute_tools)
        self.assertEqual(execute_tools.builds, 1)
        self.assertEqual(res["status"], "pass")

    def test_06_driver_asks_one_build_per_b2_job_and_two_otherwise(self):
        seen = []

        def fake(repo, builds=2):
            seen.append(builds)

            def pipe(*a, **k):
                raise BP.PipelineError("stop", "stop")
            return pipe
        with mock.patch.object(CR, "spec_pipeline", side_effect=fake):
            for kw in ({"builds": 1}, {}):
                with self.assertRaises(CR.CandidateError):
                    CR._pipeline("synthetic", None, self.ctx, self.trust, self.pol, self.tmp(), self.repo, **kw)
        self.assertEqual(seen, [1, 2])
        src = Path(CR.__file__).read_text()
        self.assertEqual(src.count("builds=1)"), 2)  # build() and run_approved(); prepare() keeps the default 2


if __name__ == "__main__":
    unittest.main()

"""Preventive security gate (A-24a-R3; doc 45): contract, policy, SG0-SG5, metrics and the 24 adversarial
scenarios of the brief (§15). Synthetic fixtures and fakes only: no container, no build, no scanner, no
image, no extension, no download; vulnerability identifiers are synthetic."""

import copy
import datetime as dt
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from tools.security.gate import CONTRACT, IMPLEMENTATION_VERSION  # noqa: E402
from tools.security.gate import ci_images, contract, guard, metrics, sg0_acquire, sg2_build, sg3_image, sg4_approval, sg5_preexec  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate.contract import GateBlocked, digest  # noqa: E402

ID_A = "sha256:" + "a" * 64
ID_B = "sha256:" + "b" * 64


def codes(res):
    return {r["code"] for r in res["reasons"]}


def passing_source(image_id):
    return None  # no signed authorization: SG5 must block (approval_absent / trust root)


class Inspect:
    """Fake `docker image inspect`: a sequence of answers; records calls (never pulls)."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, ref):
        self.calls.append(ref)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


# ------------------------------------------------------------------------------------------------
class ContractAndPolicy(unittest.TestCase):
    def test_versions_are_separate(self):
        pol = F.policy()
        self.assertEqual(CONTRACT, "pdr.security-gate/1.0")
        self.assertTrue(IMPLEMENTATION_VERSION)
        self.assertEqual(pol["policy"]["schema"], P.SCHEMA)
        self.assertTrue(pol["policy"]["version"])
        from tools.security.gate import authorization as A
        self.assertEqual(A.CONTRACT, "pdr.signed-authorization/1.3")
        self.assertEqual(IMPLEMENTATION_VERSION, "1.10.0")

    def test_result_shape_and_fail_closed(self):
        @contract.fail_closed("SGX")
        def boom(subject):
            raise ZeroDivisionError

        r = boom("s")
        self.assertEqual(r["status"], "block")
        self.assertEqual(codes(r), {"internal_error"})

        @contract.fail_closed("SGX")
        def liar(subject):
            return {"status": "pass", "reasons": [{"code": "x"}]}
        self.assertEqual(liar("s")["status"], "block")

        @contract.fail_closed("SGX")
        def junk(subject):
            return "pass"
        self.assertEqual(junk("s")["status"], "block")
        with self.assertRaises(GateBlocked):
            contract.require_pass({"status": "pass", "reasons": [{"code": "x"}]})

    def test_policy_cannot_be_relaxed(self):
        good = F.policy()["policy"]
        for path, value in (("severity", {"block": ["Critical"], "exceptions_allowed": True}), ("kev", "report"),
                            ("unidentified_relevant_component", "warn"), ("required_scans", ["conventional"]),
                            ("vulnerability_db", {"max_age_hours_at_approval": 48, "require_valid": True, "require_identity": []}),
                            ("severity", {"block": ["High"], "exceptions_allowed": False})):
            bad = copy.deepcopy(good)
            bad[path] = value
            with self.assertRaises(P.PolicyError, msg=path):
                P.validate(bad)

    def test_committed_policy_keeps_the_blocks(self):
        p = F.policy()["policy"]
        self.assertIn(F.committed_state(p), ("inert", "run-window"))  # doc 66
        # policy 1.4.0 (docs 60, 64): exactly two build authorizations by Dockerfile SHA-256, R1 DuckDB D and the B2 probe
        self.assertEqual([(b["image"], b["dockerfile_sha256"]) for b in p["build_authorizations"]], [("pdr-candidate/duckdb-d:1.5.6", "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba"), ("pdr-candidate/probe-b2:1", "02e2da8db74f8789a0fd3d691fd6e71158d91eff854e5476c8bbca4c01425c81")])
        self.assertEqual(p["host_load_approved"], [])
        self.assertLessEqual(p["vulnerability_db"]["max_age_hours_at_approval"], 24)
        names = " ".join(b["name"] for b in p["blocked_artifacts"])
        for ext in ("httpfs v1.5.6", "postgres_scanner v1.5.6", "ducklake v1.5.6", "v2.0.1"):
            self.assertIn(ext, names)
        for n in ("generator", "hapi-derived", "hapiproject/hapi", "a24a-candidate"):
            self.assertIn(n, p["blocked_image_names"])

    def test_guard_has_no_switch(self):
        for f in ("guard.py", "sg5_preexec.py", "sg4_approval.py", "policy.py", "trusted.py"):
            text = (ROOT / "tools/security/gate" / f).read_text()
            self.assertNotIn("os.environ", text, f)
            self.assertNotIn("getenv", text, f)


# ------------------------------------------------------------------------------------------------
class SG0Acquisition(unittest.TestCase):
    def entry(self, f: Path, **kw):
        e = {"name": "synthext", "type": "duckdb-extension", "version": "v0.0.1", "duckdb_version": "v0.0.0-synthetic",
             "platform": "linux_amd64", "license": "MIT", "url": "https://extensions.duckdb.org/v0.0.0/linux_amd64/synthext.duckdb_extension.gz",
             "sha256": hashlib.sha256(f.read_bytes()).hexdigest(), "size": f.stat().st_size,
             "provenance": {"source": "official repository", "hash_source": "official-origin-https"}}
        e.update(kw)
        return e

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.f = F.extension_file(Path(self.d.name) / "synthext.duckdb_extension")

    def tearDown(self):
        self.d.cleanup()

    def test_valid_from_trusted_lock_passes(self):
        r = sg0_acquire.check("x", entry=self.entry(self.f), file=self.f, pol=F.policy(), lock_trusted=True)
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(r["evidence"]["authenticity"], "pinned_in_trusted_lock")

    def test_hash_is_not_authenticity(self):
        # same bytes, same hash, but the lock is not from the trusted commit: integrity yes, authenticity no
        r = sg0_acquire.check("x", entry=self.entry(self.f), file=self.f, pol=F.policy(), lock_trusted=False)
        self.assertIn("authenticity_insufficient", codes(r))
        self.assertEqual(r["evidence"]["integrity"], "sha256 equal to the lock")
        e = self.entry(self.f, provenance={"source": "mirror", "hash_source": "same-origin-unauthenticated"})
        self.assertIn("authenticity_insufficient", codes(sg0_acquire.check("x", entry=e, file=self.f, pol=F.policy(), lock_trusted=True)))
        e = self.entry(self.f, signature={"verified": True})  # a claim without a verification record is ignored
        self.assertEqual(sg0_acquire.authenticity(e, False), "unverified")

    def test_tampered_missing_incomplete(self):
        pol = F.policy()
        self.assertIn("hash_mismatch", codes(sg0_acquire.check("x", entry=self.entry(self.f, sha256="0" * 64), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("artifact_missing", codes(sg0_acquire.check("x", entry=self.entry(self.f), file=self.f.with_name("nope"), pol=pol, lock_trusted=True)))
        self.assertIn("origin_not_authorized", codes(sg0_acquire.check("x", entry=self.entry(self.f, url="http://example.invalid/x"), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("lock_field_missing", codes(sg0_acquire.check("x", entry=self.entry(self.f, license=""), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("provenance_incomplete", codes(sg0_acquire.check("x", entry=self.entry(self.f, provenance={}), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("platform_mismatch", codes(sg0_acquire.check("x", entry=self.entry(self.f, platform="osx_arm64"), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("version_mismatch", codes(sg0_acquire.check("x", entry=self.entry(self.f, version="v9"), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("type_unknown", codes(sg0_acquire.check("x", entry=self.entry(self.f, type="exe"), file=self.f, pol=pol, lock_trusted=True)))
        self.assertIn("size_mismatch", codes(sg0_acquire.check("x", entry=self.entry(self.f, size=1), file=self.f, pol=pol, lock_trusted=True)))

    def test_blocked_artifact_hash(self):
        h = hashlib.sha256(self.f.read_bytes()).hexdigest()
        pol = F.policy(blocked_artifacts=[{"sha256": h, "name": "synthetic", "reason": "test"}])
        self.assertIn("blocked_artifact", codes(sg0_acquire.check("x", entry=self.entry(self.f), file=self.f, pol=pol, lock_trusted=True)))

    def test_corrupt_footer(self):
        self.f.write_bytes(b"x" * 600)
        self.assertIn("corrupt_metadata", codes(sg0_acquire.check("x", entry=self.entry(self.f), file=self.f, pol=F.policy(), lock_trusted=True)))


# ------------------------------------------------------------------------------------------------
class Metrics(unittest.TestCase):
    def test_a24a_shape_18_18_23(self):
        """5 Critical in a library compiled into two artifacts plus 13 in another library of one artifact."""
        inv = F.inventory(F.art("ext-http", ("libtls", "3.0", True), ("libnet", "8.0", True)), F.art("ext-pg", ("libtls", "3.0", True)))
        ms = [F.match(f"CVE-0000-{i:04d}", "libtls", "3.0", "Critical") for i in range(5)]
        ms += [F.match(f"CVE-0000-{i:04d}", "libnet", "8.0", "Critical") for i in range(100, 113)]
        from tools.security import scan_compare as SC
        fs = SC.embedded(inv, F.scan(*ms), {})["findings"]
        m = metrics.summarize(inv, fs)
        self.assertEqual(m["unique_cves"]["by_severity"]["Critical"], 18)
        self.assertEqual(m["component_cve_pairs"]["by_severity"]["Critical"], 18)
        self.assertEqual(m["occurrences_per_artifact"]["by_severity"]["Critical"], 23)
        self.assertEqual(m["occurrences_per_artifact"]["by_artifact"], {"ext-http": 18, "ext-pg": 5})

    def test_same_cve_in_two_components_is_one_unique_two_pairs(self):
        inv = F.inventory(F.art("a", ("liba", "1", True), ("libb", "2", True)))
        fs = [{"id": "CVE-0000-0001", "package": "liba", "version": "1", "severity": "High"},
              {"id": "CVE-0000-0001", "package": "libb", "version": "2", "severity": "High"}]
        m = metrics.summarize(inv, fs)
        self.assertEqual((m["unique_cves"]["total"], m["component_cve_pairs"]["total"], m["occurrences_per_artifact"]["total"]), (1, 2, 2))

    def test_coverage_counts_unidentified(self):
        inv = F.inventory(F.art("a", ("liba", "1", True), ("libx", None, False), ("liby", "2", False)))
        m = metrics.summarize(inv, [])
        self.assertEqual(m["components"]["unidentified"], 2)
        self.assertEqual(m["scanner_coverage"]["ratio_basis_points"], 3333)  # integer: stage records are strict JSON (no float)
        self.assertIn("not proof", m["scanner_coverage"]["note"])


# ------------------------------------------------------------------------------------------------
class SG1Inspection(unittest.TestCase):
    def test_clean_passes(self):
        r, _ = F.run_sg1()
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_critical_kev_and_untriaged_high_block(self):
        r, _ = F.run_sg1(compiled=F.scan(F.match("CVE-0000-0001", "libsynth", "1.0", "Critical")))
        self.assertIn("critical_present", codes(r))
        r, _ = F.run_sg1(compiled=F.scan(F.match("CVE-0000-0002", "libsynth", "1.0", "Medium", kev=True)))
        self.assertIn("kev_present", codes(r))
        r, _ = F.run_sg1(compiled=F.scan(F.match("CVE-0000-0003", "libsynth", "1.0", "High")))
        self.assertIn("high_not_evaluated", codes(r))
        r, _ = F.run_sg1(compiled=F.scan(F.match("CVE-0000-0003", "libsynth", "1.0", "High")), triage={"CVE-0000-0003|libsynth": {}})
        self.assertNotIn("high_not_evaluated", codes(r))

    def test_exception_in_image_policy_blocks(self):
        inp = F.sg1_inputs()
        r = __import__("tools.security.gate.sg1_inspect", fromlist=["x"]).check(
            "s", pol=F.policy(), triage={}, image_policy={"exceptions": [{"id": "x"}]}, conventional_target=F.CONV_TARGET, now=F.NOW, **inp)
        self.assertIn("exception_present", codes(r))


# ------------------------------------------------------------------------------------------------
class SG2Build(unittest.TestCase):
    def test_current_dockerfiles_are_analysed(self):
        p = F.policy()["policy"]
        gen = sg2_build.analyse((ROOT / "runtime/images/generator/Dockerfile").read_text(), p)
        self.assertIn("download", {f["code"] for f in gen["findings"]})
        self.assertIn("base_not_pinned", {f["code"] for f in gen["findings"]})
        pipe = sg2_build.analyse((ROOT / "runtime/images/pipeline/Dockerfile").read_text(), p)
        self.assertIn("download", {f["code"] for f in pipe["findings"]})  # pip install without --require-hashes
        hapi = sg2_build.analyse((ROOT / "runtime/images/hapi-derived/Dockerfile").read_text(), p)
        self.assertNotIn("gated-execution", {f["code"] for f in hapi["findings"]})
        ref = sg2_build.analyse((ROOT / "tools/equivalence/reference.Dockerfile").read_text(), p)
        self.assertEqual(ref["block"], 0)
        self.assertIn("pip-hashed", {f["code"] for f in ref["findings"]})

    def test_no_build_is_authorized(self):
        r = sg2_build.check("x", image="pdreq-reference:v3.10.0", dockerfile=(ROOT / "tools/equivalence/reference.Dockerfile").read_text(), pol=F.policy())
        self.assertEqual(codes(r), {"build_not_authorized"})
        r = sg2_build.check("x", image="x", dockerfile="FROM scratch\n", pol=F.policy(trusted=False))
        self.assertIn("policy_not_trusted", codes(r))

    def test_authorization_must_match_dockerfile_and_acknowledge_reviews(self):
        text = "FROM python@sha256:" + "1" * 64 + "\nRUN apt-get install -y x\n"
        h = hashlib.sha256(text.encode()).hexdigest()
        pol = F.policy(build_authorizations=[{"image": "img:1", "dockerfile_sha256": h, "reviewed": []}])
        self.assertIn("review_finding_not_acknowledged", codes(sg2_build.check("x", image="img:1", dockerfile=text, pol=pol)))
        pol = F.policy(build_authorizations=[{"image": "img:1", "dockerfile_sha256": h, "reviewed": [{"code": "package-manager", "line": 2}]}])
        self.assertEqual(sg2_build.check("x", image="img:1", dockerfile=text, pol=pol)["status"], "pass")
        self.assertIn("build_not_authorized", codes(sg2_build.check("x", image="img:1", dockerfile=text + "\n# changed\n", pol=pol)))

    def test_constructs(self):
        p = F.policy()["policy"]
        cases = {
            "FROM a:1\n": "base_not_pinned",
            "ARG B\nFROM ${B}\n": "base_not_pinned",
            "FROM scratch\nADD https://example.invalid/x /x\n": "add_url",
            "FROM scratch\nRUN curl -o /x https://example.invalid/x\n": "download",
            "FROM scratch\nRUN --network=host true\n": "run_privileged_network",
            "FROM scratch\nRUN sh ./install.sh\n": "indirect",
            "FROM scratch\nRUN <<EOF\necho hi\nEOF\n": "heredoc",
            "FROM scratch\nONBUILD RUN x\n": "onbuild",
            "FROM scratch\nENTRYPOINT [\"duckdb\", \"-c\", \"LOAD httpfs;\"]\n": "gated-execution-at-start",
            "FROM scratch\nRUN java -jar /x.jar\n": "indirect",
            "FROM scratch\nRUN python -c \"import duckdb; duckdb.connect().install_extension('httpfs')\"\n": "gated-execution",
        }
        for text, code in cases.items():
            self.assertIn(code, {f["code"] for f in sg2_build.analyse(text, p)["findings"]}, text)
        prose = "FROM scratch\nRUN printf 'Status: install ok installed\\n' > /x && echo load balancer\n"
        self.assertNotIn("gated-execution", {f["code"] for f in sg2_build.analyse(prose, p)["findings"]})
        two = "FROM a@sha256:" + "2" * 64 + " AS s1\nFROM s1\n"
        self.assertEqual(sg2_build.analyse(two, p)["block"], 0)  # a named stage is not an unpinned base


# ------------------------------------------------------------------------------------------------
class SG3Image(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)

    def tearDown(self):
        self.d.cleanup()

    def archive(self, layers, **kw):
        a = self.dir / "img.tar"
        return a, F.image_archive(a, layers, **kw)

    def test_identity_and_binaries(self):
        a, iid = self.archive([F.layer([("opt", "dir", None), ("opt/ext.bin", "file", b"ok")])])
        r = sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={"opt/ext.bin": hashlib.sha256(b"ok").hexdigest()})
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(r["evidence"]["identity"]["used_for_decisions"], "image_id")
        self.assertEqual(r["evidence"]["platform"], {"os": "linux", "architecture": "amd64"})

    def test_root_user_and_platform(self):
        a, iid = self.archive([F.layer([("x", "file", b"1")])], user="0", arch="arm64")
        r = sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={}, platform={"architecture": "amd64"})
        self.assertTrue({"runs_as_root", "platform_mismatch"} <= codes(r))

    def test_layer_digest_mismatch(self):
        a, iid = self.archive([F.layer([("x", "file", b"1")])], diff_ids=["sha256:" + "9" * 64])
        self.assertIn("layers_mismatch", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})))

    def test_limits_and_malformed(self):
        a, iid = self.archive([F.layer([(f"f{i}", "file", b"") for i in range(20)])])
        pol = F.policy()
        pol["policy"]["limits"]["max_archive_members"] = 5
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=pol, expected_image_id=iid, expected_binaries={})))
        bad = self.dir / "bad.tar"
        bad.write_bytes(b"not a tar")
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=bad, pol=F.policy(), expected_image_id=iid, expected_binaries={})))
        a, iid = self.archive([F.layer([("p", "fifo", None)])])
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})))
        deep = "/".join(["d"] * 80)
        a, iid = self.archive([F.layer([(deep, "file", b"")])])
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})))

    def test_containerd_store_identity_chain(self):
        a = self.dir / "oci.tar"
        ids = F.oci_archive(a, [F.layer([("x", "file", b"1")])], extra_platform=True)
        for expected, kind in ((ids["top"], "containerd"), (ids["config"], "classic")):
            r = sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=expected, expected_binaries={})
            self.assertEqual(r["status"], "pass", r["reasons"])
            self.assertIn(kind, r["evidence"]["identity"]["id_kind"])
        r = sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=ids["manifest"], expected_binaries={})
        self.assertIn("identity_mismatch", codes(r))  # an intermediate digest is not what Docker reports as the ID

    def test_blob_tampered_against_its_digest(self):
        a = self.dir / "oci.tar"
        ids = F.oci_archive(a, [F.layer([("x", "file", b"1")])], tamper_layer=True)
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=ids["top"], expected_binaries={})))

    def test_never_extracts(self):
        before = sorted(p.name for p in self.dir.iterdir())
        a, iid = self.archive([F.layer([("evil", "file", b"x")])])
        sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), sorted(before + ["img.tar"]))


# ------------------------------------------------------------------------------------------------
class SG4Approval(unittest.TestCase):
    """The signed-authorization verifier (A24A-SIGN.1) with disposable test keys and a **test** trust
    configuration; in the committed policy approvals are disabled and no trust root exists."""

    def setUp(self):
        self.keys = S.Keys()
        self.addCleanup(self.keys.cleanup)
        self.keys.make("owner")

    def make(self, *, image_id=ID_A, issued=F.NOW - dt.timedelta(hours=1), db_built=None, enabled=True, mutate=None):
        pol = S.enabled_policy()
        if not enabled:
            pol["policy"]["approval"]["enabled"] = False
            pol["sha256"] = digest(pol["policy"])
        db = {"status": dict(F.DB["status"], built=C.fmt_utc(db_built or issued - dt.timedelta(hours=2)))}
        art = S.artifact(image_id=image_id)
        ev = S.evidence(pol, conventional=F.scan(db=db), compiled=F.scan(db=db), art=art)
        rec = S.record(pol, ev, issued=issued, art=art)
        if mutate:
            r = json.loads(rec)
            mutate(r)
            rec = json.dumps(r).encode()
        return {"pol": pol, "ev": ev, "rec": rec, "sig": self.keys.sign("owner", S.record(pol, ev, issued=issued, art=art) if mutate else rec),
                "cfg": S.trust_cfg(self.keys, pol)}

    def verify(self, m, now=F.NOW, **kw):
        a = dict(record=m["rec"], signature=m["sig"], evidence=m["ev"], pol=m["pol"], trust=m["cfg"])
        a.update(kw)
        return sg4_approval.verify("img", kind="execution", entry_point="t", clock=C.FixedClock(now), **a)

    def sg5(self, m, inspect, ref="synthetic/app:1"):
        return sg5_preexec.check("t", reference=ref, pol=m["pol"], inspect=inspect, source=lambda i: (m["rec"], m["sig"], m["ev"]),
                                 resolver=lambda i, a, layers: {"manifest_digest": S.MANIFEST, "platform": sg5_preexec.platform_str(a["platform"])},
                                 trust=m["cfg"],
                                 clock=C.FixedClock(F.NOW))

    def test_valid_signed_record_passes(self):
        r = self.verify(self.make())
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertIn("single-use not supported", r["limits"][0])

    def test_disabled_in_policy_blocks(self):
        self.assertEqual(codes(self.verify(self.make(enabled=False))), {"approvals_disabled"})

    def test_expired(self):
        self.assertIn("expired", codes(self.verify(self.make(), now=F.NOW + dt.timedelta(days=2))))


# ------------------------------------------------------------------------------------------------
class Adversarial(unittest.TestCase):
    """The 24 scenarios of A-24a-R3 §15 (numbered as in the brief)."""

    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.dir = Path(self.d.name)

    def tearDown(self):
        self.d.cleanup()

    def sg5(self, ref, inspect, pol=None):
        return sg5_preexec.check("t", reference=ref, pol=pol or F.policy(), inspect=inspect)

    def approval_env(self):
        t = SG4Approval("test_valid_signed_record_passes")
        t.setUp()
        self.addCleanup(t.doCleanups)
        return t

    def test_01_image_replaced_after_approval(self):
        # the tag now resolves to another image: the approval (for ID_A) does not cover ID_B
        t = self.approval_env()
        m = t.make(image_id=S.ID)
        self.assertEqual(t.sg5(m, Inspect(S.ID))["status"], "pass")
        self.assertIn("approval_for_other_image", codes(t.sg5(m, Inspect(ID_B))))
        # replaced between the two inspections of the same check
        self.assertIn("artifact_changed_or_removed", codes(t.sg5(m, Inspect(S.ID, ID_B))))

    def test_02_identity_mismatch(self):
        self.assertIn("identity_mismatch", codes(self.sg5(ID_A, Inspect(ID_B))))
        a = self.dir / "i.tar"
        iid = F.image_archive(a, [F.layer([("x", "file", b"1")])])
        self.assertIn("identity_mismatch", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=ID_A, expected_binaries={})))
        self.assertNotEqual(iid, ID_A)

    def test_03_tampered_sbom(self):
        inp = F.sg1_inputs()
        inv = copy.deepcopy(inp["inventory"])
        inv["artifacts"][0]["components"].append({"name": "libhidden", "version": "1", "cpe": "cpe:2.3:a:x:libhidden:1:*:*:*:*:*:*:*", "evidence": "x"})
        from tools.security.gate import sg1_inspect
        r = sg1_inspect.check("s", inventory=inv, scans=inp["scans"], results=inp["results"], pol=F.policy(), triage={},
                              image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET, now=F.NOW)
        self.assertIn("scan_incomplete", codes(r))  # the scan was of another SBOM
        res = copy.deepcopy(inp["results"])
        res["compiled"]["matches"] = []
        res["compiled"]["descriptor"]["version"] = "0"
        r = sg1_inspect.check("s", inventory=inp["inventory"], scans=inp["scans"], results=res, pol=F.policy(), triage={},
                              image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET, now=F.NOW)
        self.assertIn("scan_result_altered", codes(r))

    def test_04_missing_scan(self):
        inp = F.sg1_inputs()
        from tools.security.gate import sg1_inspect
        for kind in ("compiled", "conventional"):
            scans = {k: v for k, v in inp["scans"].items() if k != kind}
            results = {k: v for k, v in inp["results"].items() if k != kind}
            r = sg1_inspect.check("s", inventory=inp["inventory"], scans=scans, results=results, pol=F.policy(), triage={},
                                  image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET, now=F.NOW)
            self.assertIn("scan_missing", codes(r), kind)

    def test_05_incomplete_scan(self):
        inp = F.sg1_inputs()
        from tools.security.gate import sg1_inspect
        r = sg1_inspect.check("s", inventory=inp["inventory"], scans=inp["scans"], results=inp["results"], pol=F.policy(), triage={},
                              image_policy={"exceptions": []}, conventional_target="0" * 64, now=F.NOW)
        self.assertIn("scan_incomplete", codes(r))
        scans = copy.deepcopy(inp["scans"])
        scans["conventional"]["db"]["schemaVersion"] = None
        r = sg1_inspect.check("s", inventory=inp["inventory"], scans=scans, results=inp["results"], pol=F.policy(), triage={},
                              image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET, now=F.NOW)
        self.assertIn("db_invalid", codes(r))

    def test_06_stale_db(self):
        old = {"status": dict(F.DB["status"], built=F.iso(F.NOW - dt.timedelta(hours=30)))}
        r, _ = F.run_sg1(compiled=F.scan(db=old))
        self.assertIn("db_outdated", codes(r))
        invalid = {"status": dict(F.DB["status"], valid=False)}
        r, _ = F.run_sg1(conventional=F.scan(db=invalid))
        self.assertIn("db_invalid", codes(r))
        t = self.approval_env()
        issued = F.NOW - dt.timedelta(hours=1)
        self.assertIn("db_outdated_at_issuance", codes(t.verify(t.make(issued=issued, db_built=issued - dt.timedelta(hours=25)))))

    def test_07_unknown_component(self):
        r, _ = F.run_sg1(inv=F.inventory(F.art("ext", ("libsynth", "1.0", True), ("libunknown", None, False))))
        self.assertIn("component_unidentified", codes(r))
        r, _ = F.run_sg1(inv=F.inventory(F.art("ext", ("libpartial", "2.0", False))))
        self.assertIn("component_unidentified", codes(r))  # version without CPE: partial, still blocks

    def test_08_approval_for_another_image(self):
        t = self.approval_env()
        m = t.make(image_id=ID_B)  # a valid signed authorization, but for ID_B
        self.assertIn("approval_for_other_image", codes(t.sg5(m, Inspect(ID_A))))

    def test_09_tampered_record(self):
        t = self.approval_env()
        m = t.make(mutate=lambda rec: rec.update(expires_at=C.fmt_utc(F.NOW + dt.timedelta(days=365))))
        self.assertIn("record_malformed", codes(t.verify(m)))  # not canonical any more
        m["rec"] = S.A.canonical(json.loads(m["rec"]))
        self.assertIn("bad_signature", codes(t.verify(m)))

    def test_10_premature_execution_during_build(self):
        df = "FROM scratch\nRUN python -c \"import duckdb; duckdb.connect().execute('INSTALL httpfs; LOAD httpfs;')\"\n"
        self.assertIn("gated-execution", codes(sg2_build.check("x", image="x:1", dockerfile=df, pol=F.policy())))
        # the reference image build is refused before any `docker build` argv is produced
        from tools.equivalence import reference_env as RE
        calls = []

        def fake_run(cmd, *a, **k):
            calls.append(list(cmd))
            if cmd[:3] == ["docker", "image", "inspect"]:
                return type("R", (), {"returncode": 1, "stdout": "", "stderr": ""})()
            raise AssertionError(f"unexpected subprocess: {cmd[:3]}")
        orig = RE.subprocess.run
        RE.subprocess.run = fake_run
        try:
            with self.assertRaises(GateBlocked):
                RE.step_image(self.dir)
        finally:
            RE.subprocess.run = orig
        self.assertFalse([c for c in calls if "build" in c])
        # build_and_scan: the guard call precedes the buildx call in the build loop
        src = (ROOT / "tools/images/build_and_scan.py").read_text()
        self.assertLess(src.index("guard.require_build("), src.index('"buildx", "build"'))

    def test_11_premature_execution_in_ci(self):
        wf = (ROOT / ".github/workflows/images.yml").read_text()
        steps = wf.split("    steps:\n", 1)[1].split("\n      - ")[1:]
        for st in steps:
            if "id: gate" in st or st.startswith("uses: actions/checkout"):
                continue
            self.assertIn("steps.gate.outputs.state == 'build_authorized'", st, st.splitlines()[0])
        # an image-content change in a pull request is not authorized by a policy without authorizations
        rec = self.ci_decide({"runtime/images/pipeline/Dockerfile": "FROM scratch\nRUN true\n"})
        self.assertEqual(rec["state"], "build_not_authorized")

    def ci_repo(self, base_files: dict, pr_files: dict) -> Path:
        repo = self.dir / "ci"
        repo.mkdir()
        policy_text = (ROOT / P.POLICY_PATH).read_text()
        inv_text = json.dumps({"schema": "x", "paths": [], "declared_without_pattern": []})
        files = {P.POLICY_PATH: policy_text, "tools/security/gate/exec_paths.json": inv_text, "README.md": "x\n", **base_files}
        F.trusted_repo(repo, files)
        F.git(repo, "checkout", "-qb", "pr")
        for k, v in pr_files.items():
            f = repo / k
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(v)
        F.git(repo, "add", "-A")
        F.git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
        F.git(repo, "checkout", "-q", "main")
        F.git(repo, "-c", "core.hooksPath=/dev/null", "merge", "-q", "--no-ff", "-m", "merge", "pr")
        return repo

    def ci_decide(self, pr_files: dict, base_files: dict | None = None) -> dict:
        repo = self.ci_repo(base_files or {}, pr_files)
        old = ci_images.REPO
        ci_images.REPO = repo
        try:
            return ci_images.decide("pull_request", "HEAD^1", "HEAD")
        finally:
            ci_images.REPO = old

    def test_12_default_tag_fallback(self):
        insp = Inspect(ID_A)
        for ref in ("synthetic/app", "synthetic/app:latest", "registry.invalid:5000/app"):
            self.assertIn("implicit_tag", codes(self.sg5(ref, insp)), ref)
        self.assertEqual(insp.calls, [])  # refused before any lookup
        absent = Inspect(None)
        r = self.sg5("synthetic/app:1", absent)
        self.assertEqual(codes(r), {"image_absent"})
        self.assertEqual(absent.calls, ["synthetic/app:1"])  # one local lookup, no pull, no other tag tried

    def test_13_policy_modified_by_the_pr(self):
        p = json.loads((ROOT / P.POLICY_PATH).read_text())
        df = "FROM scratch\nRUN true\n"
        p["build_authorizations"] = [{"image": "runtime/images/pipeline/Dockerfile", "dockerfile_sha256": hashlib.sha256(df.encode()).hexdigest(), "reviewed": []}]
        p["approval"]["enabled"] = True
        rec = self.ci_decide({P.POLICY_PATH: json.dumps(p), "runtime/images/pipeline/Dockerfile": df})
        self.assertEqual(rec["state"], "build_not_authorized")
        self.assertTrue(rec["policy"]["trusted"])
        self.assertIn("changed_here", rec["policy"])

    def test_14_approval_produced_by_the_pr(self):
        # a record and signature in the working tree are not an authorization source; nothing in the
        # repository is a trust root (doc 46 §6): the default guard finds no trust configuration
        with self.assertRaises(GateBlocked) as cm:
            guard.require_image("synthetic/app:1", "t", pol=S.enabled_policy())
        self.assertEqual(codes(cm.exception.result), {"trust_root_not_configured"})
        # the in-process decision (what the protected verifier runs) has no source either
        r = sg5_preexec.check("t", reference="synthetic/app:1", pol=S.enabled_policy(), inspect=Inspect(ID_A), trust=None)
        self.assertTrue({"trust_root_not_configured", "authorization_source_not_configured"} <= codes(r))

    def test_15_untrusted_approval_origin(self):
        r = sg4_approval.verify("x", kind="execution", entry_point="x", record=None, signature=None, evidence=None,
                                pol=F.policy(trusted=False), trust=None, clock=C.FixedClock(F.NOW))
        self.assertIn("untrusted_origin", codes(r))
        r = sg4_approval.verify("x", kind="execution", entry_point="x", record=None, signature=None, evidence=None,
                                pol=F.policy(), trust={"signers": []}, clock=C.FixedClock(F.NOW))
        self.assertIn("trust_not_loaded", codes(r))  # a dict is never a trust root: only a loader-built Trust
        with self.assertRaises(GateBlocked):
            guard.require_image("synthetic/app:1", "t", pol=F.policy(trusted=False))

    def test_16_internal_verifier_failure(self):
        def broken(*a, **k):
            raise RuntimeError("verifier crashed")
        self.assertIn("internal_error", codes(self.sg5("synthetic/app:1", broken)))
        t = self.approval_env()
        self.assertEqual(codes(t.verify(t.make(), runner=broken)), {"internal_error"})
        with self.assertRaises(GateBlocked) as cm:  # a verifier that crashes is a block, never a pass
            guard.require_image("synthetic/app:1", "t", pol=F.policy(), trust_loader=lambda: t.make()["cfg"], invoke=broken)
        self.assertEqual(cm.exception.result["status"], "block")

    def test_17_artifact_removed_between_check_and_execution(self):
        self.assertIn("artifact_changed_or_removed", codes(self.sg5("synthetic/app:1", Inspect(ID_A, None))))
        img = sg5_preexec.ApprovedImage(ID_A, "linux/amd64", S.MANIFEST, "auth-" + "0" * 32)
        argv = sg5_preexec.run_argv(img, ["docker", "run", "--pull=always", "--rm"], ["true"])
        self.assertEqual(argv[:5], ["docker", "run", "--pull=never", "--platform", "linux/amd64"])
        self.assertNotIn("--pull=always", argv)
        self.assertEqual(argv[-2:], [ID_A, "true"])
        with self.assertRaises(ValueError):
            sg5_preexec.run_argv(ID_A, ["docker", "run"], [])  # a bare ID carries no authorized platform
        with self.assertRaises(ValueError):
            sg5_preexec.run_argv("synthetic/app:1", ["docker", "run"], [])

    def test_18_unclassified_indirect_execution_path(self):
        from tools.security.gate import exec_paths
        inv = json.loads(exec_paths.INVENTORY.read_text())
        files = {"tools/new_helper.py": "import subprocess\nsubprocess.run(['docker', 'run', image])\n"}
        self.assertTrue(any("unclassified" in e for e in exec_paths.check(files, {"paths": [], "declared_without_pattern": []})))
        files = {"tools/x.sh": "exec podman run img\n", "tools/y.py": "duckdb.connect()\n", "tools/z.py": "c.execute('INSTALL ' + e)\n"}
        self.assertEqual(len([e for e in exec_paths.check(files, {"paths": []}) if "unclassified" in e]), 3)
        # a gated file that loses its guard call is a finding
        tree = exec_paths.load_tree()
        tree["tools/equivalence/execute.py"] = tree["tools/equivalence/execute.py"].replace("self.gate(image", "image")
        self.assertTrue(any("guard call missing" in e for e in exec_paths.check(tree, inv)))

    def test_19_security_file_moved_to_another_directory(self):
        gate_src = (ROOT / "tools/security/gate/sg5_preexec.py").read_text()
        runner = "import subprocess\nsubprocess.run(['docker', 'run', 'x:1'])\n"
        repo = self.ci_repo({"tools/security/gate/sg5_preexec.py": gate_src, "tools/run_it.py": runner}, {})
        F.git(repo, "checkout", "-q", "pr")
        (repo / "notes").mkdir()
        (repo / "misc").mkdir()
        F.git(repo, "mv", "tools/security/gate/sg5_preexec.py", "notes/preexec.txt")
        F.git(repo, "mv", "tools/run_it.py", "misc/run_it.py")
        F.git(repo, "commit", "-qm", "move")
        import os
        from tools.workflows import image_inputs
        cwd = os.getcwd()
        os.chdir(repo)
        try:
            cats = image_inputs.classify("main", "pr")
        finally:
            os.chdir(cwd)
        for p in ("tools/security/gate/sg5_preexec.py", "notes/preexec.txt", "tools/run_it.py", "misc/run_it.py"):
            self.assertEqual(cats[p], "security", p)

    def test_20_direct_host_extension_load(self):
        f = F.extension_file(self.dir / "httpfs.duckdb_extension")
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        pol = F.policy(blocked_artifacts=[{"sha256": h, "name": "synthetic", "reason": "test"}])
        with self.assertRaises(GateBlocked) as e:
            guard.require_host_load([f], pol=pol)
        self.assertIn("blocked_artifact", str(e.exception))
        with self.assertRaises(GateBlocked) as e:
            guard.require_host_load([f], pol=F.policy())
        self.assertIn("host_load_not_approved", str(e.exception))
        with self.assertRaises(GateBlocked):
            guard.require_host_load([self.dir / "absent.duckdb_extension"], pol=F.policy())
        # the real host loader refuses before importing duckdb (a subprocess with an empty HOME)
        import os
        import subprocess
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/s01/client.py")], input="{}", capture_output=True, text=True,
                           env={"HOME": str(self.dir), "PATH": os.environ.get("PATH", "")}, timeout=60, cwd=self.dir)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pdr-security-gate", r.stderr)
        self.assertNotIn("No module named 'duckdb'", r.stderr)

    def test_21_static_verification_never_starts_a_container(self):
        from tools.equivalence import reference_env as RE
        calls = []
        FORBIDDEN = {"run", "build", "buildx", "create", "start", "exec", "pull", "compose", "load", "save"}

        class R:
            def __init__(self, rc=0, out=""):
                self.returncode, self.stdout, self.stderr = rc, out, ""

        def fake_run(cmd, *a, **k):
            cmd = [str(c) for c in cmd]
            calls.append(cmd)
            if cmd[0] == "docker":
                if len(cmd) > 1 and cmd[1] in FORBIDDEN:
                    raise AssertionError(f"static mode started docker {cmd[1]}")
                env = json.dumps(["PYTHON_VERSION=" + RE.PYTHON_PATCH])
                return R(0, f"{ID_A}|{RE.P.pinned()['commit']}|linux/amd64|10001|{env}\n")
            if cmd[0] == "git":
                return R(1, "")
            raise AssertionError(f"unexpected subprocess {cmd[0]}")

        def no_popen(*a, **k):
            raise AssertionError("Popen in static mode")
        orig_run, orig_popen = RE.subprocess.run, RE.subprocess.Popen
        RE.subprocess.run, RE.subprocess.Popen = fake_run, no_popen
        import contextlib
        import io
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = RE.main(["verify", "--static", "--root", str(self.dir), "--json", str(self.dir / "o.json")])
        finally:
            RE.subprocess.run, RE.subprocess.Popen = orig_run, orig_popen
        doc = json.loads((self.dir / "o.json").read_text())
        self.assertEqual(doc["mode"], "static")
        self.assertIn(doc["static"], ("incomplete", "failed"))  # nothing prepared in the empty root
        self.assertIn(doc["functional"], ("not executed", "blocked"))
        self.assertNotEqual(rc, 0)
        self.assertTrue(any(c[:3] == ["docker", "image", "inspect"] for c in calls))
        self.assertIn("static", out.getvalue())

    def test_22_path_traversal_and_unsafe_symlink(self):
        for entries in ([("../../etc/passwd", "file", b"x")], [("/abs", "file", b"x")], [("a/../../b", "file", b"x")],
                        [("x", "hardlink", "missing-target")]):
            a = self.dir / "t.tar"
            iid = F.image_archive(a, [F.layer(entries)])
            self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})), entries)
        a = self.dir / "outer.tar"
        iid = F.image_archive(a, [F.layer([("x", "file", b"1")])], extra_members=[("../escape", b"x")])
        self.assertIn("archive_invalid", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})))
        # a symlink is recorded, never followed: a binary expected at a symlink path is not accepted
        a = self.dir / "s.tar"
        iid = F.image_archive(a, [F.layer([("opt", "dir", None), ("opt/ext.bin", "symlink", "/etc/shadow")])])
        r = sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={"opt/ext.bin": "0" * 64})
        self.assertIn("binary_not_regular", codes(r))
        self.assertFalse((self.dir / "opt").exists())

    def test_23_whiteout_changes_final_composition(self):
        good = hashlib.sha256(b"approved").hexdigest()
        l0 = F.layer([("opt", "dir", None), ("opt/ext.bin", "file", b"approved"), ("opt/lib", "dir", None), ("opt/lib/a", "file", b"a")])
        a = self.dir / "w.tar"
        iid = F.image_archive(a, [l0, F.layer([("opt/.wh.ext.bin", "file", b"")])])
        self.assertIn("binary_missing", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={"opt/ext.bin": good})))
        iid = F.image_archive(a, [l0, F.layer([("opt/ext.bin", "file", b"swapped")])])
        self.assertIn("binary_mismatch", codes(sg3_image.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={"opt/ext.bin": good})))
        iid = F.image_archive(a, [l0, F.layer([("opt/.wh..wh..opq", "file", b""), ("opt/new", "file", b"n")])])
        img = sg3_image.read_image(a, F.policy()["policy"]["limits"])
        self.assertNotIn("opt/ext.bin", img["files"])
        self.assertNotIn("opt/lib/a", img["files"])
        self.assertIn("opt/new", img["files"])
        # a blocked artifact hidden by a later whiteout is not in the final image
        bad = hashlib.sha256(b"blocked-bytes").hexdigest()
        pol = F.policy(blocked_artifacts=[{"sha256": bad, "name": "synthetic", "reason": "t"}])
        iid = F.image_archive(a, [F.layer([("b.bin", "file", b"blocked-bytes")]), F.layer([(".wh.b.bin", "file", b"")])])
        self.assertNotIn("blocked_artifact_in_image", codes(sg3_image.check("x", archive=a, pol=pol, expected_image_id=iid, expected_binaries={})))
        iid = F.image_archive(a, [F.layer([("b.bin", "file", b"blocked-bytes")])])
        self.assertIn("blocked_artifact_in_image", codes(sg3_image.check("x", archive=a, pol=pol, expected_image_id=iid, expected_binaries={})))

    def test_24_green_conventional_with_failed_complementary_scan(self):
        r, _ = F.run_sg1(conventional=F.scan(), compiled_exit=1)
        self.assertIn("scanner_failure", codes(r))
        self.assertEqual(r["status"], "block")


# ------------------------------------------------------------------------------------------------
class CiStates(unittest.TestCase):
    def setUp(self):
        self.a = Adversarial("test_11_premature_execution_in_ci")
        self.a.setUp()

    def tearDown(self):
        self.a.tearDown()

    def test_docs_only_is_not_applicable(self):
        self.assertEqual(self.a.ci_decide({"docs/x.md": "# x\n"})["state"], "not_applicable")

    def test_security_tooling_only_is_static_evaluation(self):
        rec = self.a.ci_decide({"tools/security/gate/notes.py": "# pdr: security-relevant\nX = 1\n"})
        self.assertEqual(rec["state"], "static_evaluation_completed", rec)
        self.assertIn("nothing built", rec["reason"])

    def test_static_failure_is_not_green(self):
        rec = self.a.ci_decide({"tools/run.py": "import subprocess\nsubprocess.run(['docker', 'run', 'x:1'])\n"})
        self.assertEqual(rec["state"], "static_evaluation_failed")
        self.assertEqual(ci_images.CONCLUSION[rec["state"]], "failure")

    def test_manual_and_not_merge_commit_fail_closed(self):
        self.assertEqual(ci_images.decide("workflow_dispatch", "HEAD^1", "HEAD")["state"], "build_not_authorized")

    def test_after_scan_states(self):
        d = Path(self.a.dir) / "ev"
        d.mkdir()
        self.assertEqual(ci_images.after_scan(d)["state"], "scan_failed")
        (d / "images-summary.json").write_text(json.dumps({"images": [{"name": "x", "sbom": "sbom/x.gz", "scan": {"by_severity": {}}}]}))
        self.assertEqual(ci_images.after_scan(d)["state"], "scan_incomplete")
        (d / "scan").mkdir()
        (d / "sbom").mkdir()
        (d / "scan" / "x.grype.json.gz").write_bytes(b"x")
        (d / "sbom" / "x.gz").write_bytes(b"x")
        self.assertEqual(ci_images.after_scan(d)["state"], "artifact_not_approved")
        (d / "images-summary.json").write_text(json.dumps({"images": [{"name": "x", "sbom": "sbom/x.gz", "scan": {"by_severity": {"Critical": 1}}}]}))
        self.assertEqual(ci_images.after_scan(d)["state"], "scan_rejected")

    def test_every_state_has_a_conclusion_and_no_block_is_green(self):
        for s in ("build_not_authorized", "build_blocked", "scan_incomplete", "scan_failed", "scan_rejected", "artifact_not_approved",
                  "static_evaluation_failed"):
            self.assertEqual(ci_images.CONCLUSION[s], "failure", s)


if __name__ == "__main__":
    unittest.main()

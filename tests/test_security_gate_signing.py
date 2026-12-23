"""Signed authorizations of the security gate (A24A-SIGN.1; doc 46): the 30 adversarial scenarios of the
brief (§15, numbered as there), plus contract, trust-configuration, clock and tool-image units.

Fixtures and mocks only: no container, no image, no pull, no scanner, no extension. Cryptographic tests
use disposable Ed25519 keys in an isolated temporary directory (no ~/.ssh, no SSH_AUTH_SOCK), removed
at the end of every test. Approvals stay disabled in the committed policy; `enabled_policy()` is a test
copy."""

import datetime as dt
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard, sg4_approval, sg5_preexec  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402
from tools.security.gate.contract import GateBlocked  # noqa: E402


def codes(res):
    return {r["code"] for r in res["reasons"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.keys = S.Keys()
        self.addCleanup(self.keys.cleanup)
        self.keys.make("owner")
        self.pol = S.enabled_policy()
        self.ev = S.evidence(self.pol)
        self.rec = S.record(self.pol, self.ev)
        self.sig = self.keys.sign("owner", self.rec)
        self.cfg = S.trust_cfg(self.keys, self.pol)

    def sg4(self, *, kind="execution", entry="t", rec=None, sig=None, ev=None, pol=None, cfg="default", now=F.NOW, clock=None, **kw):
        return sg4_approval.verify("t", kind=kind, entry_point=entry, record=self.rec if rec is None else rec,
                                   signature=self.sig if sig is None else sig, evidence=self.ev if ev is None else ev,
                                   pol=pol or self.pol, trust=self.cfg if cfg == "default" else cfg,
                                   clock=clock or C.FixedClock(now), **kw)

    def sg5(self, *, inspect=None, manifest=S.MANIFEST, config=S.CONFIG, plat=None, resolver="default", source="default", ref="synthetic/app:1",
            now=F.NOW, pol=None, cfg="default"):
        from tools.security.gate.oci_identity import ResolveError

        def res(i, art, layers):
            if manifest != art["manifest_digest"]:
                raise ResolveError("manifest_mismatch")
            if config != art["config_digest"]:
                raise ResolveError("config_mismatch")
            got = plat or sg5_preexec.platform_str(art["platform"])
            if got != sg5_preexec.platform_str(art["platform"]):
                raise ResolveError("platform_mismatch")
            return {"manifest_digest": manifest, "platform": got}
        return sg5_preexec.check("t", reference=ref, pol=pol or self.pol, inspect=inspect or (lambda r: S.ID),
                                 source=(lambda i: (self.rec, self.sig, self.ev)) if source == "default" else source,
                                 resolver=res if resolver == "default" else resolver,
                                 trust=self.cfg if cfg == "default" else cfg, clock=C.FixedClock(now))


# ------------------------------------------------------------------------------------------------
class Adversarial(Base):
    def test_01_valid_signature_fixture(self):
        r = self.sg4()
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(r["evidence"]["effective_bound"], "authorization")
        r5 = self.sg5()
        self.assertEqual(r5["status"], "pass", r5["reasons"])

    def test_02_invalid_signature(self):
        bad = self.sig.replace(self.sig[60:64], b"AAAA")
        self.assertIn("bad_signature", codes(self.sg4(sig=bad)))
        self.assertIn("bad_signature", codes(self.sg4(sig=b"not a signature")))

    def test_03_unknown_signer(self):
        self.keys.make("stranger")
        rec = S.record(self.pol, self.ev, principal="stranger@pdr-test.invalid")
        self.assertIn("unknown_signer", codes(self.sg4(rec=rec, sig=self.keys.sign("stranger", rec))))
        # a key not in the trust configuration signing under the owner's principal
        self.assertIn("bad_signature", codes(self.sg4(sig=self.keys.sign("stranger", self.rec))))

    def test_04_revoked_signer(self):
        # a revoked key cannot also be listed as a signer (ambiguous configuration: refused at load)
        with self.assertRaises(T.TrustError):
            S.trust_cfg(self.keys, self.pol, revoked_keys=[self.keys.pub["owner"]])
        # rotation: the owner's old key revoked, a new key listed; a record signed with the old key is refused
        self.keys.make("owner2")
        cfg = S.trust_dict(self.keys, self.pol, signer="owner2", revoked_keys=[self.keys.pub["owner"]])
        self.cfg = S.load(cfg)
        self.assertIn("bad_signature", codes(self.sg4()))
        self.assertNotIn(self.keys.pub["owner"], T.allowed_signers(self.cfg))

    def test_05_revoked_authorization(self):
        rid = json.loads(self.rec)["id"]
        self.cfg = S.trust_cfg(self.keys, self.pol, revoked_auth=[rid])
        self.assertIn("authorization_revoked", codes(self.sg4()))
        pol = S.enabled_policy(revocations={"authorizations": [rid], "images": []})
        cfg = S.trust_cfg(self.keys, pol)
        rec = S.record(pol, S.evidence(pol))
        rec2 = json.loads(rec)
        rec2["id"] = rid
        out = A.canonical(rec2)
        self.assertIn("authorization_revoked", codes(self.sg4(pol=pol, cfg=cfg, rec=out, sig=self.keys.sign("owner", out), ev=S.evidence(pol))))

    def test_06_wrong_namespace(self):
        self.assertIn("bad_signature", codes(self.sg4(sig=self.keys.sign("owner", self.rec, namespace="git"))))

    def test_07_tampered_record(self):
        r = json.loads(self.rec)
        r["expires_at"] = C.fmt_utc(F.NOW + dt.timedelta(days=365))
        self.assertIn("bad_signature", codes(self.sg4(rec=A.canonical(r))))
        self.assertIn("record_malformed", codes(self.sg4(rec=self.rec + b"\n")))  # non-canonical bytes
        self.assertIn("record_malformed", codes(self.sg4(rec=self.rec.replace(b'"kind":"execution"', b'"kind":"execution","kind":"execution"'))))

    def test_08_tampered_sbom(self):
        ev = dict(self.ev, sbom=b'{"synthetic":"other sbom"}')
        self.assertIn("evidence_mismatch", codes(self.sg4(ev=ev)))
        self.assertIn("evidence_missing", codes(self.sg4(ev={k: v for k, v in self.ev.items() if k != "sbom"})))

    def test_09_tampered_scan(self):
        # a failed scan replaced by a clean file with the same name: the signed hash differs
        ev = dict(self.ev, compiled_scan=json.dumps(F.scan()).encode() + b" ")
        self.assertIn("evidence_mismatch", codes(self.sg4(ev=ev)))
        # the signed scan itself carries a Critical: the signature never overrides the policy
        bad = S.evidence(self.pol, compiled=F.scan(F.match("CVE-0000-0001", "libsynth", "1.0", "Critical")))
        rec = S.record(self.pol, bad)
        self.assertIn("policy_violation", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=bad)))
        kev = S.evidence(self.pol, conventional=F.scan(F.match("CVE-0000-0002", "libsynth", "1.0", "Medium", kev=True)))
        rec = S.record(self.pol, kev)
        self.assertIn("policy_violation", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=kev)))

    def test_10_tampered_policy(self):
        pol = S.enabled_policy(kev="block", required_scans=["conventional", "compiled"])
        pol["policy"]["blocked_image_names"] = []
        from tools.security.gate.contract import digest
        pol["sha256"] = digest(pol["policy"])
        r = codes(self.sg4(pol=pol))
        self.assertTrue({"policy_mismatch", "policy_not_pinned"} <= r, r)

    def test_11_divergent_verifier(self):
        with tempfile.TemporaryDirectory() as d:
            for n in V.BUNDLE_FILES:
                (Path(d) / n).parent.mkdir(parents=True, exist_ok=True)
                (Path(d) / n).write_bytes((ROOT / n).read_bytes())
            (Path(d) / "tools/security/gate/sg4_approval.py").write_text("# modified verifier\n")
            self.assertIn("verifier_divergent", codes(self.sg4(verifier_root=Path(d))))

    def test_12_allowed_signers_replaced(self):
        # an agent key swapped into the configuration that judges it is refused unless that configuration
        # is the root-owned one outside the clone; a key file in the clone is never read
        self.keys.make("agent")
        rec = S.record(self.pol, self.ev, principal=S.AGENT)
        sig = self.keys.sign("agent", rec)
        self.assertIn("unknown_signer", codes(self.sg4(rec=rec, sig=sig)))
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as d:
            f = Path(d) / "trust.json"
            f.write_text(json.dumps(S.trust_dict(self.keys, self.pol, signer="agent", principal=S.AGENT, mode="production")))
            with self.assertRaises(T.TrustError):
                T.load_production(f)
        self.assertEqual(T.allowed_signers(self.cfg).count("\n"), 1)

    def test_13_approval_produced_by_the_pr(self):
        # nothing in the repository is consulted for trust: the default guard sees no trust configuration
        self.assertIsNone(T.load_production(Path("/nonexistent-pdr-test/trust.json")))
        with self.assertRaises(GateBlocked) as cm:
            guard.require_image("synthetic/app:1", "t", pol=self.pol, trust_loader=lambda: None)
        self.assertIn("trust_root_not_configured", codes(cm.exception.result))
        # a record and signature placed in the working tree are not an authorization source either
        self.assertIn("authorization_source_not_configured", codes(self.sg5(source=None)))

    def test_14_test_key_in_real_configuration(self):
        from tools.security.gate import strictjson as SJ
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "trust.json"
            f.write_bytes(SJ.canonical(S.trust_dict(self.keys, self.pol)))  # mode "test"
            self.assertNotEqual(os.lstat(f).st_uid, 0)
            with self.assertRaises(T.TrustError):
                T.load_production(f)  # not in a root-owned chain
            # ownership simulated: the temporary directory stands for the root-owned chain (owner_uid = this user)
            with self.assertRaisesRegex(T.TrustError, "mode"):
                T.load_production(f, owner_uid=os.getuid(), anchor=d)
            f.write_bytes(SJ.canonical(S.trust_dict(self.keys, self.pol, mode="production")))
            with self.assertRaisesRegex(T.TrustError, "test principal"):
                T.load_production(f, owner_uid=os.getuid(), anchor=d)

    def test_15_db_expired_at_execution(self):
        # issued at the edge of the 24 h DB window: the DB bound, not the approval, ends validity
        built = F.NOW - dt.timedelta(hours=23)
        db = {"status": dict(F.DB["status"], built=C.fmt_utc(built))}
        ev = S.evidence(self.pol, conventional=F.scan(db=db), compiled=F.scan(db=db))
        rec = S.record(self.pol, ev, issued=F.NOW - dt.timedelta(minutes=1), hours=24)
        sig = self.keys.sign("owner", rec)
        ok = self.sg4(rec=rec, sig=sig, ev=ev)
        self.assertEqual(ok["status"], "pass", ok["reasons"])
        self.assertEqual(ok["evidence"]["effective_bound"], "db")
        r = self.sg4(rec=rec, sig=sig, ev=ev, now=F.NOW + dt.timedelta(hours=2))  # authorization still valid, DB is 25 h old
        self.assertIn("expired", codes(r))
        self.assertIn("db", r["reasons"][-1]["detail"])
        old = {"status": dict(F.DB["status"], built=C.fmt_utc(F.NOW - dt.timedelta(hours=30)))}
        ev = S.evidence(self.pol, conventional=F.scan(db=old), compiled=F.scan(db=old))
        rec = S.record(self.pol, ev)
        self.assertIn("db_outdated_at_issuance", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev)))

    def test_16_expired_approval(self):
        self.assertIn("expired", codes(self.sg4(now=F.NOW + dt.timedelta(hours=12))))
        rec = S.record(self.pol, self.ev, hours=48)
        self.assertIn("validity_exceeds_policy", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec))))
        self.cfg = S.trust_cfg(self.keys, self.pol, pin_until=F.NOW + dt.timedelta(minutes=5))
        self.assertEqual(self.sg4()["evidence"]["effective_bound"], "policy_pin")
        self.cfg = S.trust_cfg(self.keys, self.pol, valid_before=F.NOW + dt.timedelta(minutes=1))
        self.assertEqual(self.sg4()["evidence"]["effective_bound"], "signer")

    def test_17_inconsistent_clock(self):
        back = C.FixedClock(F.NOW, F.NOW - dt.timedelta(minutes=10))
        self.assertIn("clock_inconsistent", codes(self.sg4(clock=back)))
        jump = C.FixedClock(F.NOW, F.NOW + dt.timedelta(hours=1))
        self.assertIn("clock_inconsistent", codes(self.sg4(clock=jump)))
        self.assertIn("internal_error", codes(self.sg4(clock=C.FixedClock(RuntimeError("no clock")))))
        self.assertIn("internal_error", codes(self.sg4(clock=C.FixedClock(dt.datetime(2026, 12, 14)))))  # naive
        with self.assertRaises(C.ClockError):
            C.sample(C.FixedClock(F.NOW, F.NOW - dt.timedelta(seconds=1)))

    def test_18_future_date(self):
        rec = S.record(self.pol, self.ev, issued=F.NOW + dt.timedelta(hours=1))
        self.assertIn("issued_in_future", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec))))
        fut = {"status": dict(F.DB["status"], built=C.fmt_utc(F.NOW + dt.timedelta(hours=2)))}
        ev = S.evidence(self.pol, conventional=F.scan(db=fut), compiled=F.scan(db=fut))
        rec = S.record(self.pol, ev)
        self.assertIn("db_after_issuance", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev)))
        for bad in ("2026-12-14T12:00:00+00:00", "2026-12-14 12:00:00Z", "2026-02-30T00:00:00Z", "2026-12-14T12:00:00.5Z"):
            with self.assertRaises(ValueError):
                C.parse_utc(bad)

    def test_19_platform_mismatch(self):
        self.assertIn("platform_mismatch", codes(self.sg5(plat="linux/arm64")))
        art = S.artifact(arch="arm64")
        self.ev = S.evidence(self.pol, art=art)
        rec = S.record(self.pol, self.ev, art=art)
        self.rec, self.sig = rec, self.keys.sign("owner", rec)
        r = self.sg5(resolver=lambda i, a, layers: {"manifest_digest": S.MANIFEST, "platform": sg5_preexec.platform_str(a["platform"])})
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(sg5_preexec.platform_args(sg5_preexec.approved(r)), ["--platform", "linux/arm64"])
        with self.assertRaises(ValueError):
            sg5_preexec.platform_args(S.ID)  # a bare ID: the daemon would choose the platform

    def test_20_manifest_mismatch(self):
        self.assertIn("manifest_mismatch", codes(self.sg5(manifest="sha256:" + "9" * 64)))
        self.assertIn("config_mismatch", codes(self.sg5(config="sha256:" + "9" * 64)))
        from tools.security.gate.oci_identity import ResolveError

        def absent(i, a, layers):
            raise ResolveError("manifest_absent")
        self.assertIn("manifest_absent", codes(self.sg5(resolver=absent)))
        self.assertIn("manifest_unverifiable", codes(self.sg5(resolver=None)))

    def test_21_artifact_removed(self):
        seq = iter([S.ID, None])
        self.assertIn("artifact_changed_or_removed", codes(self.sg5(inspect=lambda r: next(seq))))
        seq = iter([S.ID, "sha256:" + "b" * 64])
        self.assertIn("artifact_changed_or_removed", codes(self.sg5(inspect=lambda r: next(seq))))
        self.assertIn("image_absent", codes(self.sg5(inspect=lambda r: None)))
        # replaced image: another ID, the authorization is for S.ID only
        other = "sha256:" + "b" * 64
        self.assertIn("approval_for_other_image", codes(self.sg5(inspect=lambda r: other)))

    def test_22_tag_fallback(self):
        calls = []
        for ref in ("synthetic/app", "synthetic/app:latest"):
            self.assertIn("implicit_tag", codes(self.sg5(ref=ref, inspect=lambda r: calls.append(r) or S.ID)))
        self.assertEqual(calls, [])
        argv = sg5_preexec.run_argv(sg5_preexec.approved(self.sg5()), ["docker", "run", "--pull=always", "--platform=linux/arm64", "--rm"], [])
        self.assertEqual(argv[:5], ["docker", "run", "--pull=never", "--platform", "linux/amd64"])
        self.assertNotIn("--pull=always", argv)
        self.assertNotIn("--platform=linux/arm64", argv)

    def test_23_unauthorized_tool_image(self):
        syft = self.pol["policy"]["tool_images"][0]
        tl = lambda: self.cfg  # noqa: E731
        with self.assertRaises(GateBlocked) as cm:
            guard.require_tool_image(syft, "tool-execution", pol=self.pol, trust_loader=tl)  # pinned but no grant
        self.assertIn("tool_action_not_authorized", codes(cm.exception.result))
        with self.assertRaises(GateBlocked) as cm:
            guard.require_tool_image("anchore/syft:latest", "pull", pol=self.pol, trust_loader=tl)
        self.assertIn("tool_image_not_pinned_in_policy", codes(cm.exception.result))
        granted = S.enabled_policy(tool_grants=[S.grant(syft, "tool-execution")])
        cfg = S.trust_cfg(self.keys, granted)
        self.assertEqual(guard.require_tool_image(syft, "tool-execution", pol=granted, trust_loader=lambda: cfg, clock=C.FixedClock(F.NOW)), syft)
        with self.assertRaises(GateBlocked) as cm:  # same grant read from a restrict-only (candidate) policy
            guard.require_tool_image(syft, "tool-execution", pol=dict(granted, trusted=False, commit=None), trust_loader=lambda: cfg,
                                     clock=C.FixedClock(F.NOW))
        self.assertIn("policy_not_trusted", codes(cm.exception.result))
        with self.assertRaises(GateBlocked):
            guard.require_tool_image(syft, "artifact-execution", pol=granted, trust_loader=lambda: cfg, clock=C.FixedClock(F.NOW))
        with self.assertRaises(GateBlocked):
            guard.require_pull("hapiproject/hapi@sha256:" + "1" * 64, pol=self.pol)

    def test_24_build_authorization_used_for_execution(self):
        rec = S.record(self.pol, self.ev, kind="build")
        r = self.sg4(rec=rec, sig=self.keys.sign("owner", rec))
        self.assertIn("kind_mismatch", codes(r))
        self.rec, self.sig = rec, self.keys.sign("owner", rec)
        self.assertIn("kind_mismatch", codes(self.sg5()))  # SG5 always asks for `execution`

    def test_25_execution_authorization_used_for_publication(self):
        self.assertIn("kind_mismatch", codes(self.sg4(kind="publication")))
        self.assertIn("kind_mismatch", codes(self.sg4(kind="test")))

    def test_26_security_authorization_used_as_cloud_authorization(self):
        for kind in ("cloud", "budget", "iam", "campaign"):
            self.assertIn("kind_not_authorizable", codes(self.sg4(kind=kind)))
        r = json.loads(self.rec)
        self.assertEqual(r["does_not_authorize"], ["budget", "campaign", "cloud", "iam"])
        out, sig = S.resign(self.rec, self.keys, lambda x: x.update(does_not_authorize=[]))
        self.assertIn("record_malformed", codes(self.sg4(rec=out, sig=sig)))

    def test_27_reuse_out_of_scope(self):
        self.assertIn("out_of_scope", codes(self.sg4(entry="equivalence-other")))
        rec = S.record(self.pol, self.ev, reusable=False, max_uses=1)
        self.assertIn("single_use_unsupported", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec))))

    def test_28_internal_verifier_failure(self):
        def broken(*a, **k):
            raise OSError("ssh-keygen crashed")
        r = self.sg4(runner=broken)
        self.assertEqual(codes(r), {"internal_error"})
        self.assertEqual(r["status"], "block")

        class Rc:
            returncode, stdout, stderr = 0, b'Good "pdr-security-gate-authorization@v1" signature', b""

        class Silent:
            returncode, stdout, stderr = 0, b"", b""
        self.assertNotIn("bad_signature", codes(self.sg4(runner=lambda *a, **k: Rc())))  # rc 0 and "Good": the success signal
        self.assertIn("bad_signature", codes(self.sg4(runner=lambda *a, **k: Silent())))  # rc 0 alone is not enough (SIGN.2)
        self.assertIn("bad_signature", codes(self.sg4(sig=b"x", runner=lambda *a, **k: Rc())))  # malformed never reaches the tool

    def test_29_trust_configuration_absent(self):
        self.assertEqual(codes(self.sg4(cfg=None)), {"trust_root_not_configured"})
        self.assertIsNone(T.load_production(Path("/nonexistent-pdr-test/trust.json")))
        self.assertFalse(T.PRODUCTION_PATH.exists())

    def test_30_enabling_without_trust_root(self):
        # approvals enabled in a (test) trusted policy, but no trust configuration: still blocked
        with self.assertRaises(GateBlocked) as cm:
            guard.require_image("synthetic/app:1", "t", pol=self.pol)
        self.assertIn("trust_root_not_configured", codes(cm.exception.result))
        # the committed policy (1.4.1 enables approvals, doc 66) included
        with self.assertRaises(GateBlocked) as cm:
            guard.require_image("synthetic/app:1", "t", pol=dict(P.load_untrusted(ROOT / P.POLICY_PATH), trusted=True))
        self.assertIn("trust_root_not_configured", codes(cm.exception.result))


# ------------------------------------------------------------------------------------------------
class ContractUnits(Base):
    def test_canonical_and_summary_from_the_same_bytes(self):
        r = A.parse(self.rec)
        self.assertEqual(A.canonical(r), self.rec)
        s = A.summary(self.rec)
        import hashlib
        self.assertIn(hashlib.sha256(self.rec).hexdigest(), s)
        self.assertIn(r["artifact"]["manifest_digest"], s)
        self.assertIn("EXECUTION", s)
        self.assertIn(r["evidence"]["sbom_sha256"], s)

    def test_strict_parse(self):
        r = json.loads(self.rec)
        for mut in (lambda x: x.update(extra=1), lambda x: x["artifact"].update(extra=1), lambda x: x.pop("signer"),
                    lambda x: x.update(kind="deploy"), lambda x: x["scope"].update(max_uses=True),
                    lambda x: x["artifact"]["platform"].update(os="Linux"), lambda x: x.update(namespace="git"),
                    lambda x: x["scope"].update(entry_points=["b", "a"])):
            y = json.loads(json.dumps(r))
            mut(y)
            with self.assertRaises(A.AuthorizationError):
                A.parse(A.canonical(y))
        with self.assertRaises(A.AuthorizationError):
            A.parse(self.rec.replace(b'"max_uses":null', b'"max_uses":1.0'))
        with self.assertRaises(A.AuthorizationError):
            A.parse(json.dumps(r, indent=1).encode())

    def test_agent_never_signs(self):
        src = "".join((ROOT / n).read_text() for n in V.BUNDLE_FILES)
        self.assertNotIn('"-Y", "sign"', src)
        self.assertNotIn("SSH_AUTH_SOCK\"]", src)
        self.assertIn('"-Y", "verify"', (ROOT / "tools/security/gate/trust.py").read_text())

    def test_verifier_environment_is_isolated(self):
        seen = {}

        def spy(argv, **kw):
            seen.update(argv=argv, env=kw["env"])

            class R:
                returncode = 1
            return R()
        os.environ.setdefault("SSH_AUTH_SOCK", "/nonexistent")
        from unittest import mock
        with mock.patch.dict(os.environ, {"TMPDIR": "/nonexistent-agent-tmp"}):  # never used as a root of trust
            T.verify_signature(self.rec, self.sig, principal=S.OWNER, trust=self.cfg, namespace=A.NAMESPACE, at="2026-12-14T12:00:00Z", runner=spy)
        self.assertNotIn("SSH_AUTH_SOCK", seen["env"])
        self.assertFalse(any(k.startswith(("LD_", "PYTHON")) for k in seen["env"]))
        self.assertEqual(seen["env"]["PATH"], "/nonexistent")
        self.assertTrue(seen["env"]["HOME"].startswith(str(self.keys.work) + "/pdr-sshsig-"))
        self.assertTrue(seen["argv"][0].startswith("/proc/self/fd/"))  # the checked descriptor, not a path lookup
        self.assertEqual(list(self.keys.work.iterdir()), [])  # temporary files removed
        self.assertNotEqual(seen["env"]["HOME"], os.path.expanduser("~"))
        self.assertIn("-Overify-time=20261214120000Z", seen["argv"])
        self.assertEqual(seen["argv"][seen["argv"].index("-n") + 1], A.NAMESPACE)

    def test_production_trust_location_rules(self):
        with self.assertRaisesRegex(T.TrustError, "inside_forbidden_root"):
            f = ROOT / "tests" / "trust-probe.json"
            try:
                f.write_text("{}")
                T.load_production(f)
            finally:
                f.unlink(missing_ok=True)
        from tools.security.gate import strictjson as SJ
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "trust.json"
            cfg = S.trust_dict(self.keys, self.pol, mode="production", principal="owner@pdr.example")
            f.write_bytes(SJ.canonical(dict(cfg, enabled=False)))
            with self.assertRaisesRegex(T.TrustError, "disabled"):
                T.load_production(f, owner_uid=os.getuid(), anchor=d)
            os.chmod(f, 0o646)
            with self.assertRaisesRegex(T.TrustError, "writable"):
                T.load_production(f, owner_uid=os.getuid(), anchor=d)

    def test_policy_1_0_0_is_read_restrictively(self):
        # the 1.0.0 shape (main at f5a6575): the four fields added by A24A-SIGN.1 absent (no git history needed:
        # CI checks out shallow)
        raw = json.loads((ROOT / P.POLICY_PATH).read_text())
        for k in ("tool_authorizations", "pull_authorizations", "revocations", "tool_grants"):  # tool_grants: 1.2.0
            raw.pop(k)
        raw["vulnerability_db"].pop("max_age_hours_at_execution")
        p = P.validate(raw)  # main's 1.0.0 policy read by this code: the new fields default to "nothing granted"
        self.assertEqual((p["tool_authorizations"], p["tool_grants"]), ([], []))
        self.assertEqual(p["pull_authorizations"], [])
        self.assertEqual(p["revocations"], {"authorizations": [], "images": []})
        self.assertEqual(p["vulnerability_db"]["max_age_hours_at_execution"], 24)

    def test_policy_windows_cannot_be_relaxed(self):
        p = json.loads((ROOT / P.POLICY_PATH).read_text())
        for path, val in ((("vulnerability_db", "max_age_hours_at_execution"), 48), (("approval", "validity_hours"), 72)):
            q = json.loads(json.dumps(p))
            q[path[0]][path[1]] = val
            with self.assertRaises(P.PolicyError):
                P.validate(q)
        q = json.loads(json.dumps(p))
        q["tool_authorizations"][0]["runs_analyzed_artifact"] = True
        with self.assertRaises(P.PolicyError):
            P.validate(q)

    def test_committed_state(self):
        p = P.load_untrusted(ROOT / P.POLICY_PATH)["policy"]
        self.assertIn(F.committed_state(p), ("inert", "run-window"))  # doc 66
        self.assertEqual([(b["image"], b["dockerfile_sha256"]) for b in p["build_authorizations"]], [("pdr-candidate/duckdb-d:1.5.6", "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba"), ("pdr-candidate/probe-b2:1", "6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506")])  # docs 60, 72
        self.assertEqual(p["host_load_approved"], [])
        self.assertEqual({a["purpose"] for a in p["pull_authorizations"]}, {"candidate-base"})  # 1.4.0 (doc 64)
        self.assertTrue(all(t["actions"] == [] for t in p["tool_authorizations"]))
        files = sorted(str(f.relative_to(ROOT)) for f in (ROOT / "security").glob("**/*") if f.is_file()) if (ROOT / "security").exists() else []
        # doc 73: public vulnerability records of the probe's triage, data only
        records = [f for f in files if re.fullmatch(r"security/candidates/evidence/probe-b2/CVE-[0-9-]+\.(cve|nvd)\.json", f)]
        self.assertEqual(len(records), 6)
        files = [f for f in files if f not in records]
        self.assertEqual(files, ["security/candidates/duckdb-d.json", "security/candidates/probe-b2.json", "security/candidates/probe-b2.triage.json", "security/trust/gcp.json", "security/vulnerability-db.json"])  # anchor (doc 62), candidate specs (doc 63), probe triage (docs 69, 73), database locator (doc 66); no signer or key material
        tracked = __import__("subprocess").run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True).stdout.split()
        for t in tracked:
            if t.endswith((".pem", ".key")) or Path(t).name.startswith("id_") or Path(t).name == "allowed_signers":
                self.fail(f"key material tracked: {t}")


if __name__ == "__main__":
    unittest.main()

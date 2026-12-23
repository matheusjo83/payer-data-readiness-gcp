"""A24A-SIGN.2 (doc 48): adversarial tests of B1-B4 and items A-H not already covered by
tests/test_security_gate_signing.py and tests/test_security_gate.py (those are reused, not repeated).

Fixtures, temporary directories and mocks only: no container, no image, no pull, no scanner, no extension,
no write outside temporary directories, no sudo. Cryptographic tests use disposable keys (sign_fixtures).
The pinned ssh-keygen and interpreter are the real root-owned system files, read for their hash.
"""

import copy
import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard, sg4_approval, sg5_preexec  # noqa: E402
from tools.security.gate import oci_identity as O  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import protected_file as PF  # noqa: E402
from tools.security.gate import rollback as R  # noqa: E402
from tools.security.gate import source as SRC  # noqa: E402
from tools.security.gate import strictjson as SJ  # noqa: E402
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
        self.trust = S.trust_cfg(self.keys, self.pol)

    def sg4(self, *, rec=None, sig=None, ev=None, pol=None, trust="default", kind="execution", **kw):
        return sg4_approval.verify("t", kind=kind, entry_point="t", record=rec or self.rec, signature=sig or self.sig,
                                   evidence=self.ev if ev is None else ev, pol=pol or self.pol,
                                   trust=self.trust if trust == "default" else trust, clock=C.FixedClock(F.NOW), **kw)

    def signed(self, ev=None, **kw):
        ev = ev or self.ev
        rec = S.record(self.pol, ev, **kw)
        return rec, self.keys.sign("owner", rec), ev

    def tmp(self) -> Path:
        d = tempfile.mkdtemp(prefix="pdr-sign2-")
        self.addCleanup(shutil.rmtree, d, True)
        return Path(d)


# ----------------------------------------------------------------------------------------- B1: stage records
class StageBinding(Base):
    def test_01_valid_record_binds_all_four_stages(self):
        r = self.sg4()
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(r["evidence"]["stages"], {"SG0": "pass", "SG1": "pass", "SG2": "pass", "SG3": "pass"})
        self.assertIn("Stage records: SG0 pass", A.summary(self.rec))

    def test_02_stage_record_missing(self):
        for st in ("SG0", "SG2", "SG3"):
            with self.subTest(st):
                ev = dict(self.ev, stages={k: v for k, v in self.ev["stages"].items() if k != st})
                self.assertIn("stage_record_mismatch", codes(self.sg4(ev=ev)))
        ev = dict(self.ev)
        ev.pop("stages")
        self.assertIn("stage_record_mismatch", codes(self.sg4(ev=ev)))

    def test_03_stage_record_tampered_or_replaced(self):
        st = dict(self.ev["stages"])
        st["SG3"] = [st["SG3"][0].replace(b'"pass"', b'"pass" ')]
        self.assertIn("stage_record_mismatch", codes(self.sg4(ev=dict(self.ev, stages=st))))
        other = S.stage_results(self.pol, S.artifact(image_id="sha256:" + "b" * 64))
        st = dict(self.ev["stages"], SG3=other["SG3"])  # a valid record of another image
        self.assertIn("stage_record_mismatch", codes(self.sg4(ev=dict(self.ev, stages=st))))
        st = dict(self.ev["stages"], SG2=self.ev["stages"]["SG2"] * 2)  # an extra record
        self.assertIn("stage_record_mismatch", codes(self.sg4(ev=dict(self.ev, stages=st))))

    def test_04_stage_failed_is_never_approved_by_a_signature(self):
        stages = S.stage_results(self.pol)
        stages["SG2"] = [S.stage_result("SG2", self.pol, status="block", reasons=[{"code": "run_unsafe", "detail": ""}])]
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages))
        self.assertIn("stage_not_passed", codes(self.sg4(rec=rec, sig=sig, ev=ev)))
        stages = S.stage_results(self.pol)
        stages["SG0"] = [S.stage_result("SG0", self.pol, evidence={"sha256": "e" * 64}, policy_sha="0" * 64)]
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages))
        self.assertIn("stage_policy_mismatch", codes(self.sg4(rec=rec, sig=sig, ev=ev)))
        stages = S.stage_results(self.pol)
        stages["SG3"] = S.stage_results(self.pol, S.artifact(arch="arm64"))["SG3"]
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages))
        self.assertIn("stage_subject_mismatch", codes(self.sg4(rec=rec, sig=sig, ev=ev)))
        stages = S.stage_results(self.pol)
        stages["SG0"] = [S.stage_result("SG0", self.pol, evidence={"sha256": "1" * 64})]
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages))
        self.assertTrue({"stage_subject_mismatch", "stage_coverage_incomplete"} <= codes(self.sg4(rec=rec, sig=sig, ev=ev)))
        stages = S.stage_results(self.pol)
        stages["SG1"] = [stages["SG2"][0]]  # a record of another stage under SG1
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages))
        self.assertIn("stage_record_mismatch", codes(self.sg4(rec=rec, sig=sig, ev=ev)))

    def test_05_not_applicable_needs_a_verifiable_justification(self):
        na = {"status": "not_applicable", "justification": "no_gated_components"}
        stages = {k: v for k, v in S.stage_results(self.pol).items() if k != "SG0"}
        rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages), stages_override={"SG0": na})
        self.assertIn("stage_justification_invalid", codes(self.sg4(rec=rec, sig=sig, ev=ev)))  # the artifact has components
        art = dict(S.artifact(), components={})
        ev = S.evidence(self.pol, art=art, stages={k: v for k, v in S.stage_results(self.pol, art).items() if k != "SG0"})
        rec = S.record(self.pol, ev, art=art, stages_override={"SG0": na})
        r = self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev)
        self.assertEqual(r["status"], "pass", r["reasons"])  # true and allowed by the trusted policy
        for st, code in (("SG3", "no_gated_components"), ("SG1", "build_precedes_image"), ("SG2", "prebuilt_image_pinned_in_policy"),
                         ("SG2", "producer_says_so")):
            with self.subTest(st=st, code=code):
                stages = {k: v for k, v in S.stage_results(self.pol).items() if k != st}
                rec, sig, ev = self.signed(S.evidence(self.pol, stages=stages),
                                           stages_override={st: {"status": "not_applicable", "justification": code}})
                self.assertIn("stage_justification_invalid", codes(self.sg4(rec=rec, sig=sig, ev=ev)))
        pol = S.enabled_policy(stage_requirements=None)
        trust = S.trust_cfg(self.keys, pol)
        ev = S.evidence(pol)
        rec = S.record(pol, ev)
        self.assertIn("stage_requirements_absent", codes(self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev, pol=pol, trust=trust)))
        with self.assertRaises(P.PolicyError):  # SG1/SG3 can never be waived for execution
            q = json.loads((ROOT / P.POLICY_PATH).read_text())
            q["stage_requirements"]["execution"]["SG3"] = ["no_gated_components"]
            P.validate(q)

    def test_06_contract_1_0_refused(self):
        r = json.loads(self.rec)
        r["contract"] = "pdr.signed-authorization/1.0"
        with self.assertRaisesRegex(A.AuthorizationError, "1.0"):
            A.parse(A.canonical(r))


# ----------------------------------------------------------------------------------------- A: source
class Source(Base):
    def bundle(self, root: Path, rec=None, sig=None, ev=None):
        rec, sig, ev = rec or self.rec, sig or self.sig, ev or self.ev
        d = root / json.loads(rec)["id"]
        (d / "evidence").mkdir(parents=True)
        (d / "record.json").write_bytes(rec)
        (d / "record.json.sig").write_bytes(sig)
        for n in SRC.EVIDENCE_FILES:
            (d / "evidence" / f"{n}.json").write_bytes(ev[n])
        (d / "stages").mkdir()
        for st, recs in ev["stages"].items():
            (d / "stages" / st).mkdir()
            for b in recs:
                (d / "stages" / st / f"{hashlib.sha256(b).hexdigest()}.json").write_bytes(b)
        return d

    def test_07_valid_bundle_round_trip(self):
        root = self.tmp()
        self.bundle(root)
        rec, sig, ev = SRC.lookup(str(root), image_id=S.ID, kind="execution", entry_point="t")
        self.assertEqual((rec, sig), (self.rec, self.sig))
        self.assertEqual(self.sg4(rec=rec, sig=sig, ev=ev)["status"], "pass")

    def test_08_source_unavailable_absent_or_none(self):
        with self.assertRaises(SRC.SourceError) as cm:
            SRC.lookup(str(self.tmp() / "absent"), image_id=S.ID, kind="execution", entry_point="t")
        self.assertEqual(cm.exception.code, "authorization_source_unavailable")
        with self.assertRaises(SRC.SourceError) as cm:
            SRC.lookup(str(self.tmp()), image_id=S.ID, kind="execution", entry_point="t")
        self.assertEqual(cm.exception.code, "approval_absent")

    def test_09_conflicting_malformed_or_linked_bundles(self):
        root = self.tmp()
        self.bundle(root)
        rec2, sig2, _ = self.signed()
        self.bundle(root, rec=rec2, sig=sig2)
        with self.assertRaises(SRC.SourceError) as cm:
            SRC.lookup(str(root), image_id=S.ID, kind="execution", entry_point="t")
        self.assertEqual(cm.exception.code, "authorization_ambiguous")
        for breakage in ("extra", "badrecord", "symlink", "misnamed", "rename"):
            with self.subTest(breakage):
                root = self.tmp()
                d = self.bundle(root)
                if breakage == "extra":
                    (d / "notes.txt").write_text("x")
                elif breakage == "badrecord":
                    (d / "record.json").write_bytes(self.rec + b" ")
                elif breakage == "symlink":
                    (d / "evidence" / "sbom.json").unlink()
                    (d / "evidence" / "sbom.json").symlink_to(root / "elsewhere")
                elif breakage == "misnamed":
                    f = next((d / "stages" / "SG1").iterdir())
                    f.rename(f.with_name("0" * 64 + ".json"))
                else:
                    d.rename(root / ("auth-" + "0" * 32))
                with self.assertRaises(SRC.SourceError) as cm:
                    SRC.lookup(str(root), image_id=S.ID, kind="execution", entry_point="t")
                self.assertEqual(cm.exception.code, "source_malformed")


# ----------------------------------------------------------------------------------------- B2/D: configuration reading
class ConfigurationReading(Base):
    def cfg_bytes(self, **kw) -> bytes:
        return SJ.canonical(S.trust_dict(self.keys, self.pol, **kw))

    def test_10_duplicate_unknown_missing_malformed(self):
        good = self.cfg_bytes()
        bad = {
            "duplicate key": good.replace(b'"enabled":true', b'"enabled":true,"enabled":true'),
            "float": good.replace(b'"sequence":1', b'"sequence":1.0'),
            "unknown field": SJ.canonical(dict(json.loads(good), extra=1)),
            "missing field": SJ.canonical({k: v for k, v in json.loads(good).items() if k != "work_root"}),
            "wrong type": SJ.canonical(dict(json.loads(good), enabled="true")),
            "malformed": good[:-1],
            "non-ASCII": good.replace(b"trust-pdr-test", "trust-pdr-tést".encode()),
            "two policy pins": SJ.canonical(dict(json.loads(good), policy_pin=[json.loads(good)["policy_pin"]] * 2)),
            "unsorted revocations": SJ.canonical(dict(json.loads(good), revoked={"authorizations": ["auth-" + "2" * 32, "auth-" + "1" * 32],
                                                                                  "signer_keys": [], "images": []})),
            "active pin also superseded": SJ.canonical(dict(json.loads(good), superseded_policies=[self.pol["sha256"]])),
            "old ssh-keygen": SJ.canonical(dict(json.loads(good), ssh_keygen=dict(json.loads(good)["ssh_keygen"], version="8.8"))),
            "schema 1.0": SJ.canonical(dict(json.loads(good), schema="pdr.security-gate-trust/1.0")),
        }
        for name, data in bad.items():
            with self.subTest(name):
                with self.assertRaises(T.TrustError):
                    T.parse(data, mode="test")
        self.assertEqual(T.parse(good, mode="test")[0]["sequence"], 1)

    def test_11_oversized(self):
        with self.assertRaisesRegex(T.TrustError, "larger"):
            T.parse(b" " * (T.MAX_BYTES + 1), mode="test")
        d = self.tmp()
        f = d / "trust.json"
        f.write_bytes(b"{" + b" " * T.MAX_BYTES + b"}")
        with self.assertRaises(T.TrustError):
            T.load_production(f, owner_uid=os.getuid(), anchor=str(d))

    def test_12_symlink_in_file_or_ancestor_and_unexpected_types(self):
        d = self.tmp()
        (d / "real").mkdir()
        (d / "real" / "trust.json").write_bytes(self.cfg_bytes())
        (d / "link").symlink_to(d / "real")
        (d / "real" / "alias.json").symlink_to(d / "real" / "trust.json")
        os.mkfifo(d / "real" / "fifo.json")
        (d / "real" / "dir.json").mkdir()
        kw = dict(max_bytes=T.MAX_BYTES, owner_uid=os.getuid(), anchor=str(d))
        self.assertEqual(PF.read(str(d / "real" / "trust.json"), **kw), self.cfg_bytes())
        for path, code in ((d / "link" / "trust.json", "symlink_or_not_directory"), (d / "real" / "alias.json", "symlink_or_not_directory"),
                           (d / "real" / "fifo.json", "unexpected_file_type"), (d / "real" / "dir.json", "unexpected_file_type")):
            with self.subTest(path.name):
                with self.assertRaises(PF.ProtectedFileError) as cm:
                    PF.read(str(path), **kw)
                self.assertEqual(cm.exception.code, code)
        os.chmod(d / "real", 0o777)
        with self.assertRaises(PF.ProtectedFileError) as cm:
            PF.read(str(d / "real" / "trust.json"), **kw)
        self.assertEqual(cm.exception.code, "writable_by_others")
        os.chmod(d / "real", 0o755)
        with self.assertRaises(PF.ProtectedFileError) as cm:
            PF.read(str(d / "real" / "trust.json"), **dict(kw, owner_uid=os.getuid() + 1))
        self.assertEqual(cm.exception.code, "bad_owner")
        for bad in ("relative/trust.json", str(d) + "/real/../real/trust.json", str(d) + "//real/trust.json"):
            with self.assertRaises(PF.ProtectedFileError):
                PF.read(bad, **kw)
        with self.assertRaises(PF.ProtectedFileError):
            PF.read(str(ROOT / "README.md"), max_bytes=1 << 20, trusted=False, forbidden_roots=(str(ROOT),))

    def test_13_replaced_or_modified_during_read(self):
        d = self.tmp()
        f = d / "trust.json"
        f.write_bytes(self.cfg_bytes())

        def swap():
            (d / "new.json").write_bytes(self.cfg_bytes(sequence=2))
            os.replace(d / "new.json", f)

        def grow():
            with open(f, "ab") as h:
                h.write(b" ")
        for hook in (swap, grow):
            with self.subTest(hook.__name__):
                with self.assertRaises(PF.ProtectedFileError) as cm:
                    PF.read(str(f), max_bytes=T.MAX_BYTES, owner_uid=os.getuid(), anchor=str(d), _after_open=hook)
                self.assertEqual(cm.exception.code, "replaced_during_read")

    def test_14_production_location_absent_means_disabled(self):
        self.assertIsNone(T.load_production())
        self.assertFalse(T.PRODUCTION_PATH.exists())
        self.assertFalse(R.STATE_PATH.exists())
        self.assertFalse(Path(V.INSTALL_ROOT).exists())


# ----------------------------------------------------------------------------------------- B3/E: rollback
class Rollback(Base):
    def cfg(self, **kw):
        return S.trust_dict(self.keys, self.pol, **kw)

    def state(self, cfg):
        return R.state_for(cfg, hashlib.sha256(SJ.canonical(cfg)).hexdigest(), C.fmt_utc(F.NOW))

    def test_15_old_configuration_restored(self):
        v1, v2 = self.cfg(sequence=1), self.cfg(sequence=2, revoked_auth=["auth-" + "1" * 32])
        with self.assertRaises(T.TrustError) as cm:
            S.load(v1, state=self.state(v2))
        self.assertEqual(cm.exception.code, "trust_rollback")
        with self.assertRaises(T.TrustError) as cm:
            S.load(v2, state=self.state(v1))
        self.assertEqual(cm.exception.code, "trust_state_behind")

    def test_16_old_policy_restored(self):
        old_pol = S.enabled_policy(kev="block")
        old_pol["policy"]["about"] = "older policy"
        from tools.security.gate.contract import digest
        old_pol["sha256"] = digest(old_pol["policy"])
        trust = S.trust_cfg(self.keys, self.pol, superseded_policies=[old_pol["sha256"]])
        ev = S.evidence(old_pol)
        rec = S.record(old_pol, ev)
        r = self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev, pol=old_pol, trust=trust)
        self.assertIn("policy_not_pinned", codes(r))
        old = self.state(self.cfg(sequence=1, superseded_policies=[old_pol["sha256"]]))
        back = self.cfg(sequence=2)
        back["policy_pin"]["sha256"] = old_pol["sha256"]
        with self.assertRaises(T.TrustError) as cm:
            R.check_transition(old, back, initialize=False)
        self.assertEqual(cm.exception.code, "trust_rollback")

    def test_17_revocation_removed(self):
        st = self.state(self.cfg(sequence=1, revoked_auth=["auth-" + "1" * 32]))
        for cfg in (self.cfg(sequence=1), self.cfg(sequence=2)):
            with self.assertRaises(T.TrustError) as cm:
                if cfg["sequence"] == 1:
                    R.check(cfg, st["config_sha256"], st)
                else:
                    R.check_transition(st, cfg, initialize=False)
            self.assertEqual(cm.exception.code, "trust_rollback")

    def test_18_state_absent_or_inconsistent(self):
        cfg = self.cfg()
        with self.assertRaises(T.TrustError) as cm:
            S.load(cfg, state=None)
        self.assertEqual(cm.exception.code, "trust_state_absent")
        st = self.state(cfg)
        for name, mut, code in (("identity", dict(st, trust_identity="trust-other"), "trust_state_inconsistent"),
                                ("hash", dict(st, config_sha256="0" * 64), "trust_state_inconsistent"),
                                ("pin", dict(st, policy_pin="0" * 64), "trust_state_inconsistent"),
                                ("shape", dict(st, extra=1), "trust_state_invalid")):
            with self.subTest(name):
                with self.assertRaises(T.TrustError) as cm:
                    S.load(cfg, state=mut)
                self.assertEqual(cm.exception.code, code)

    def test_19_atomic_advance_interrupted_and_concurrent(self):
        d = self.tmp()
        kw = dict(at=C.fmt_utc(F.NOW), mode="test", owner_uid=os.getuid(), anchor=str(d))
        v1, v2 = self.cfg(sequence=1), self.cfg(sequence=2, revoked_auth=["auth-" + "1" * 32])
        with self.assertRaises(T.TrustError):
            R.advance(d, SJ.canonical(v1), **kw)  # no state: initialization must be explicit
        R.advance(d, SJ.canonical(v1), initialize=True, **kw)

        def crash():
            raise KeyboardInterrupt("power loss")
        with self.assertRaises(KeyboardInterrupt):
            R.advance(d, SJ.canonical(v2), _before_rename=crash, **kw)
        st = R.load_state(d / "state.json", owner_uid=os.getuid(), anchor=str(d))
        self.assertEqual(st["sequence"], 1)  # old state kept whole
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["state.json", "state.lock"])
        with self.assertRaises(T.TrustError) as cm:
            S.load(v2, state=st)
        self.assertEqual(cm.exception.code, "trust_state_behind")  # blocks until the update is repeated
        results = []

        def run():
            try:
                results.append(R.advance(d, SJ.canonical(v2), **kw)["sequence"])
            except T.TrustError as e:
                results.append(e.code)
        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(map(str, results)), ["2", "trust_rollback", "trust_rollback", "trust_rollback"])
        st = R.load_state(d / "state.json", owner_uid=os.getuid(), anchor=str(d))
        self.assertEqual(S.load(v2, state=st).cfg["sequence"], 2)


# ----------------------------------------------------------------------------------------- C/F: verifier and ssh-keygen
class ProtectedVerifier(Base):
    def copy_bundle(self, root: Path):
        for n in V.BUNDLE_FILES:
            (root / n).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / n, root / n)

    def run_entry(self, root: Path, *, flags=("-I", "-S", "-E"), env=None, cwd=None):
        req = {"schema": V.REQUEST_SCHEMA, "reference": "synthetic/app:1", "entry_point": "t",
               "policy_b64": base64.b64encode(b"{}").decode(), "source_root": "/nonexistent"}
        r = subprocess.run([sys.executable, *flags, str(root / "tools/security/gate/verifier_entry.py")], input=json.dumps(req).encode(),
                           capture_output=True, env=env if env is not None else {"LANG": "C"}, cwd=cwd or "/", timeout=60)
        return r.returncode, json.loads(r.stdout)

    def test_20_isolated_entry_and_malicious_import(self):
        root = self.tmp() / "bundle"
        self.copy_bundle(root)
        rc, out = self.run_entry(root)
        self.assertEqual(rc, 3)
        self.assertEqual(out["reasons"], ["trust_root_not_configured"])  # isolation passed; no trust root
        self.assertEqual(out["verifier_sha256"], V.bundle_sha256(root))
        evil = self.tmp()
        # `site` imports sitecustomize from sys.path whenever the interpreter is not run with -S: a shadowing
        # module that loads deterministically, whatever the host's startup imports are
        (evil / "sitecustomize.py").write_text("MARK = 'agent-planted'\n")
        rc, out = self.run_entry(root, flags=(), env={"LANG": "C", "PYTHONPATH": str(evil)})
        self.assertTrue({"interpreter_not_isolated", "foreign_path", "foreign_module"} <= set(out["reasons"]), out)
        self.assertEqual(out["status"], "block")
        # a planted stdlib name in PYTHONPATH and in the working directory: ignored only under -I -S -E
        (evil / "json.py").write_text("raise SystemExit('planted json imported')\n")
        rc, out = self.run_entry(root, env={"LANG": "C", "PYTHONPATH": str(evil), "PYTHONHOME": str(evil)}, cwd=str(evil))
        self.assertEqual(out["reasons"], ["trust_root_not_configured"])  # -I -S -E: PYTHONPATH, PYTHONHOME and cwd ignored

    def test_21_candidate_verifier_or_interpreter_substituted(self):
        root = self.tmp() / "bundle"
        self.copy_bundle(root)
        self.assertNotIn("verifier_divergent", {r["code"] for r in V.self_check(root, self.trust)})
        (root / "tools/security/gate/sg4_approval.py").write_text("# candidate verifier\n")
        self.assertIn("verifier_divergent", {r["code"] for r in V.self_check(root, self.trust)})
        bad = S.trust_cfg(self.keys, self.pol, interpreter="0" * 64)
        self.assertIn("interpreter_divergent", {r["code"] for r in V.self_check(ROOT, bad)})
        with mock.patch.object(sys, "executable", "/usr/bin/false"):
            self.assertIn("interpreter_divergent", {r["code"] for r in V.self_check(ROOT, self.trust)})
        out = V.invoke("synthetic/app:1", "t", pol=self.pol, trust=self.trust, source_root="/nonexistent")
        self.assertEqual(out["reasons"], ["verifier_not_installed"])
        out = V.invoke("synthetic/app:1", "t", pol=self.pol, trust=self.trust, source_root="/nonexistent",
                       entry=str(root / "tools/security/gate/verifier_entry.py"))
        self.assertEqual(out["reasons"], ["verifier_unprotected"])  # a copy outside a root-owned chain is never run

    def test_22_ssh_keygen_divergent_or_replaced(self):
        bad = S.trust_cfg(self.keys, self.pol, ssh_sha="0" * 64)
        self.assertIn("executable_divergent", codes(self.sg4(trust=bad)))
        d = self.tmp()
        exe = d / "ssh-keygen"
        shutil.copy2(T.SYSTEM_SSH_KEYGEN, exe)
        cfg = S.trust_dict(self.keys, self.pol)
        cfg["ssh_keygen"]["path"] = str(exe)
        trust = S.load(cfg, exec_owner_uid=os.getuid(), exec_anchor=str(d))
        marker = d / "fake-ran"

        def replace():
            (d / "fake").write_text(f"#!/bin/sh\ntouch {marker}\necho 'Good \"x\" signature'\nexit 0\n")
            os.chmod(d / "fake", 0o755)
            os.replace(d / "fake", exe)
        bad_sig = self.sig.replace(self.sig[60:64], b"AAAA")
        ok = T.verify_signature(self.rec, bad_sig, principal=S.OWNER, trust=trust, namespace=A.NAMESPACE, at=C.fmt_utc(F.NOW),
                                _after_check=replace)
        self.assertFalse(ok)  # the checked binary ran, not the replacement
        self.assertFalse(marker.exists())
        with self.assertRaises(T.TrustError) as cm:  # next call: the replacement fails the hash
            T.verify_signature(self.rec, self.sig, principal=S.OWNER, trust=trust, namespace=A.NAMESPACE, at=C.fmt_utc(F.NOW))
        self.assertEqual(cm.exception.code, "executable_divergent")

    def test_23_untrusted_work_root(self):
        w = self.tmp()
        os.chmod(w, 0o777)
        cfg = S.trust_dict(self.keys, self.pol)
        cfg["work_root"] = str(w)
        self.assertIn("work_root_invalid", codes(self.sg4(trust=S.load(cfg))))


# ----------------------------------------------------------------------------------------- B4: OCI identity
IDX, MAN, MAN_ARM, ATT, CFG = ("sha256:" + c * 64 for c in "abcde")
LAYERS = S.LAYERS


def doc(**kw):
    d = {"Id": IDX, "Descriptor": {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": IDX, "size": 856},
         "Manifests": [
             {"ID": MAN, "Descriptor": {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": MAN, "size": 1626,
                                        "platform": {"architecture": "amd64", "os": "linux"}}, "Available": True, "Kind": "image"},
             {"ID": ATT, "Descriptor": {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": ATT, "size": 837,
                                        "platform": {"architecture": "unknown", "os": "unknown"}}, "Available": True, "Kind": "attestation"}],
         "RepoDigests": [], "Os": "linux", "Architecture": "amd64", "Variant": None, "RootFS": {"Type": "layers", "Layers": LAYERS}}
    d.update(kw)
    return d


AMD = {"os": "linux", "architecture": "amd64", "variant": None}


def resolve(d, man=MAN, plat=AMD, layers=LAYERS, api="1.56", image=IDX, cfg=CFG):
    return O.resolve(d, image_id=image, manifest_digest=man, config_digest=cfg, platform=plat, layers=layers, api_version=api)


class OciIdentity(unittest.TestCase):
    def code(self, *a, **kw):
        with self.assertRaises(O.ResolveError) as cm:
            resolve(*a, **kw)
        return cm.exception.code

    def test_24_correct_manifest_and_multiplatform_index(self):
        out = resolve(doc())
        self.assertEqual((out["store"], out["manifest_digest"], out["layers"]), ("containerd", MAN, "equal to the authorized diff_ids"))
        arm = doc()
        arm["Manifests"].append({"ID": MAN_ARM, "Descriptor": {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": MAN_ARM,
                                                               "platform": {"architecture": "arm64", "os": "linux"}}, "Available": True, "Kind": "image"})
        out = resolve(arm, man=MAN_ARM, plat={"os": "linux", "architecture": "arm64", "variant": None})
        self.assertEqual(out["manifest_digest"], MAN_ARM)
        self.assertIn("another platform", out["layers"])  # inspect view is amd64: layers bound by the manifest digest

    def test_25_divergences(self):
        self.assertEqual(self.code(doc(), man=MAN_ARM), "manifest_mismatch")
        self.assertEqual(self.code(doc(), plat={"os": "linux", "architecture": "arm64", "variant": None}), "manifest_absent")
        self.assertEqual(self.code(doc(), layers=["sha256:" + "9" * 64]), "layers_mismatch")
        single = doc(Id=MAN, Descriptor={"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": MAN})
        self.assertEqual(resolve(single, image=MAN)["manifest_digest"], MAN)
        self.assertEqual(self.code(single, image=MAN, plat={"os": "linux", "architecture": "arm64", "variant": None}), "platform_mismatch")
        classic = doc(Id=CFG, Descriptor=None, Manifests=None, RepoDigests=[f"synthetic/app@{MAN}"])
        classic.pop("Descriptor")
        self.assertEqual(resolve(classic, image=CFG)["store"], "classic")
        self.assertEqual(self.code(classic, image=CFG, cfg="sha256:" + "9" * 64), "config_mismatch")
        self.assertEqual(self.code(doc(), image=MAN), "identity_mismatch")

    def test_26_unverifiable_absent_ambiguous(self):
        classic = doc(Id=CFG, RepoDigests=[])
        classic.pop("Descriptor")
        self.assertEqual(self.code(classic, image=CFG), "manifest_unverifiable")  # local build: no repository digest
        self.assertEqual(self.code(doc(), api="1.47"), "manifest_unverifiable")
        no_list = doc()
        no_list.pop("Manifests")
        self.assertEqual(self.code(no_list), "manifest_unverifiable")
        gone = doc()
        gone["Manifests"][0]["Available"] = False
        self.assertEqual(self.code(gone), "manifest_absent")
        twice = doc()
        twice["Manifests"].append(dict(twice["Manifests"][0], ID=MAN_ARM, Descriptor=dict(twice["Manifests"][0]["Descriptor"], digest=MAN_ARM)))
        self.assertEqual(self.code(twice), "identity_ambiguous")
        self.assertEqual(self.code(doc(Descriptor={"mediaType": "application/x-unknown", "digest": IDX})), "manifest_unverifiable")

    def test_27_change_between_inspections_and_engine_api(self):
        class Api:
            def __init__(self, docs):
                self.docs = list(docs)

            def version(self):
                return "1.56"

            def inspect(self, image_id, ver):
                return self.docs.pop(0)
        art = {"manifest_digest": MAN, "config_digest": CFG, "platform": AMD}
        self.assertEqual(O.resolver(Api([doc(), doc()]))(IDX, art, LAYERS)["manifest_digest"], MAN)
        moved = doc()
        moved["RootFS"] = {"Type": "layers", "Layers": ["sha256:" + "9" * 64]}
        with self.assertRaises(O.ResolveError) as cm:
            O.resolver(Api([doc(), moved]))(IDX, art, None)
        self.assertEqual(cm.exception.code, "artifact_changed_or_removed")
        # the read-only Engine API client against a synthetic local socket (no daemon): GET only, fixed paths
        d = tempfile.mkdtemp(prefix="pdr-api-")
        self.addCleanup(shutil.rmtree, d, True)
        sock = os.path.join(d, "engine.sock")
        seen = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen.append((self.command, self.path))
                body = json.dumps({"ApiVersion": "1.56"} if self.path == "/version" else
                                  {"Id": IDX} if "manifests" not in self.path else doc()).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        class UnixHTTP(HTTPServer):
            address_family = socket.AF_UNIX

            def server_bind(self):
                self.socket.bind(self.server_address)

            def get_request(self):
                req, _ = self.socket.accept()
                return req, ("local", 0)
        srv = UnixHTTP(sock, H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = O.EngineAPI(sock, timeout=5)
        with mock.patch.dict(os.environ, {"DOCKER_HOST": "tcp://attacker.invalid:2375"}):
            self.assertEqual(api.inspect_reference("synthetic/app:1"), IDX)
            self.assertEqual(O.resolver(api)(IDX, art, LAYERS)["manifest_digest"], MAN)
        self.assertTrue(all(m == "GET" for m, _ in seen))
        self.assertIn(("GET", f"/v1.56/images/{IDX}/json?manifests=1"), seen)
        with self.assertRaises(O.ResolveError):
            O.EngineAPI(os.path.join(d, "absent.sock"), timeout=1).version()


# ----------------------------------------------------------------------------------------- G: tool grants
class ToolGrants(Base):
    GRYPE = None

    def setUp(self):
        super().setUp()
        self.syft, self.grype = self.pol["policy"]["tool_images"]
        self.db = {"sha256": "6" * 64, "built": C.fmt_utc(F.NOW - dt.timedelta(hours=2))}

    def use(self, pol, ref, action, *, at=F.NOW, db=None, purpose="image-scan"):
        trust = S.trust_cfg(self.keys, pol)
        return guard.require_tool_image(ref, action, purpose=purpose, pol=pol, trust_loader=lambda: trust, clock=C.FixedClock(at), db=db)

    def blocked(self, *a, **kw):
        with self.assertRaises(GateBlocked) as cm:
            self.use(*a, **kw)
        return codes(cm.exception.result)

    def test_28_actions_are_separate_and_bound(self):
        pol = S.enabled_policy(tool_grants=[S.grant(self.syft, "tool-execution")])
        self.assertEqual(self.use(pol, self.syft, "tool-execution"), self.syft)
        for action in ("pull", "artifact-read", "result-publication", "db-update"):
            self.assertIn("tool_action_not_authorized", self.blocked(pol, self.syft, action))
        self.assertIn("tool_action_not_authorized", self.blocked(pol, self.syft, "tool-execution", purpose="other"))
        self.assertIn("tool_action_unknown", self.blocked(pol, self.syft, "artifact-execution"))
        self.assertIn("tool_grant_expired", self.blocked(pol, self.syft, "tool-execution", at=F.NOW + dt.timedelta(hours=12)))
        trust_other = S.trust_cfg(self.keys, self.pol)  # trust pinned to another policy: a merged grant alone is not enough
        with self.assertRaises(GateBlocked) as cm:
            guard.require_tool_image(self.syft, "tool-execution", pol=pol, trust_loader=lambda: trust_other, clock=C.FixedClock(F.NOW))
        self.assertIn("policy_not_pinned", codes(cm.exception.result))
        with self.assertRaises(GateBlocked) as cm:
            guard.require_tool_image(self.syft, "tool-execution", pol=pol)  # production: no trust root
        self.assertIn("trust_root_not_configured", codes(cm.exception.result))

    def test_29_db_snapshot_and_age(self):
        pol = S.enabled_policy(tool_grants=[S.grant(self.grype, "tool-execution", db=self.db)])
        self.assertEqual(self.use(pol, self.grype, "tool-execution", db=self.db), self.grype)
        self.assertIn("db_mismatch", self.blocked(pol, self.grype, "tool-execution"))
        self.assertIn("db_mismatch", self.blocked(pol, self.grype, "tool-execution", db=dict(self.db, sha256="7" * 64)))
        old = {"sha256": "6" * 64, "built": C.fmt_utc(F.NOW - dt.timedelta(hours=30))}
        pol = S.enabled_policy(tool_grants=[S.grant(self.grype, "tool-execution", db=old)])
        self.assertIn("db_outdated", self.blocked(pol, self.grype, "tool-execution", db=old))

    def test_30_invalid_grants_refused_by_the_policy(self):
        q = json.loads((ROOT / P.POLICY_PATH).read_text())
        for g in (S.grant(self.syft, "tool-execution", network=True), S.grant(self.syft, "pull", network=False),
                  S.grant(self.syft, "tool-execution", hours=48), S.grant(self.grype, "tool-execution"),
                  S.grant(self.syft, "tool-execution", db=self.db), S.grant(self.syft, "tool-execution", platform="linux/arm64"),
                  S.grant("anchore/syft:latest", "pull")):
            with self.subTest(g=g):
                with self.assertRaises(P.PolicyError):
                    P.validate(dict(q, tool_grants=[g]))


# ----------------------------------------------------------------------------------------- SG5 / verifier integration
class Integration(Source):
    def test_31_valid_authorization_through_source_resolver_and_verifier(self):
        root = self.tmp()
        self.bundle(root)

        class Api:
            def version(self):
                return "1.56"

            def inspect_reference(self, ref):
                return S.ID

            def inspect(self, image_id, ver):
                d = doc(Id=S.ID, Descriptor={"mediaType": "application/vnd.oci.image.index.v1+json", "digest": S.ID})
                d["Manifests"][0].update(ID=S.MANIFEST, Descriptor=dict(d["Manifests"][0]["Descriptor"], digest=S.MANIFEST))
                return d
        req = {"schema": V.REQUEST_SCHEMA, "reference": "synthetic/app:1", "entry_point": "t",
               "policy_b64": base64.b64encode(SJ.canonical(self.pol["policy"])).decode(), "source_root": str(root)}
        res = V.decide(req, root=ROOT, trust=self.trust, clock=C.FixedClock(F.NOW), api=Api())
        self.assertEqual(res["status"], "pass", res["reasons"])
        out = V.respond(res, trust=self.trust, root=ROOT)
        self.assertEqual(out["approved"]["image_id"], S.ID)
        self.assertEqual(out["approved"]["platform"], "linux/amd64")
        img = guard.require_image("synthetic/app:1", "t", pol=self.pol, trust_loader=lambda: self.trust, invoke=lambda *a, **k: out)
        self.assertEqual(sg5_preexec.run_argv(img, ["docker", "run"], [])[:5], ["docker", "run", "--pull=never", "--platform", "linux/amd64"])
        # another policy than the pinned one is refused by the verifier, whatever its origin
        req2 = dict(req, policy_b64=base64.b64encode(SJ.canonical(dict(self.pol["policy"], version="9.9.9"))).decode())
        self.assertIn("policy_not_pinned", codes(V.decide(req2, root=ROOT, trust=self.trust, clock=C.FixedClock(F.NOW), api=Api())))

    def test_32_committed_state_cannot_authorize(self):
        committed = P.load_untrusted(ROOT / P.POLICY_PATH)
        p = committed["policy"]
        self.assertIn(F.committed_state(p), ("inert", "run-window"))  # doc 66
        self.assertEqual({a["purpose"] for a in p["pull_authorizations"]}, {"candidate-base"})  # 1.4.0 (doc 64): no analyzed-image pull
        # policies 1.4.0 and 1.5.0 (docs 60, 64, 72): names contract 1.3 and authorizes two builds (R1, B2 probe) only. 1.4.1 (doc 66)
        # adds the run window, usable only under the runner anchor that pins it: nothing below is authorized
        self.assertEqual([(b["image"], b["dockerfile_sha256"]) for b in p["build_authorizations"]], [("pdr-candidate/duckdb-d:1.5.6", "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba"), ("pdr-candidate/probe-b2:1", "6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506")])
        self.assertEqual(p["approval"]["contract"], A.CONTRACT)
        with self.assertRaises(GateBlocked) as cm:
            guard.require_image("synthetic/app:1", "t")
        self.assertEqual(codes(cm.exception.result), {"trust_root_not_configured"})
        # even with this test trust, a disabled copy blocks inside SG4, and so does an enabled one (not the pin)
        disabled = copy.deepcopy(committed)
        disabled["policy"]["approval"]["enabled"] = False
        r = sg4_approval.verify("t", kind="execution", entry_point="t", record=self.rec, signature=self.sig, evidence=self.ev,
                                pol=dict(disabled, trusted=True, pinned=True), trust=self.trust, clock=C.FixedClock(F.NOW))
        self.assertEqual(codes(r), {"approvals_disabled"})
        enabled = copy.deepcopy(committed)
        enabled["policy"]["approval"]["enabled"] = True
        r = sg4_approval.verify("t", kind="execution", entry_point="t", record=self.rec, signature=self.sig, evidence=self.ev,
                                pol=dict(enabled, trusted=True, pinned=True), trust=self.trust, clock=C.FixedClock(F.NOW))
        self.assertIn("policy_not_pinned", codes(r))


if __name__ == "__main__":
    unittest.main()

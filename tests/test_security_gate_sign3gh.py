"""A24A-SIGN.3-GH (doc 56): runner trust anchor, run binding, signature transport, candidate driver and the
candidate workflow rules. Temporary git repositories, fixtures and fakes only: no container, no image, no network,
no GitHub call, no workflow run. Cryptographic tests use disposable keys (sign_fixtures); no real key is created.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import run_binding as RB  # noqa: E402
from tools.security.gate import runner_trust as RT  # noqa: E402
from tools.security.gate import sg4_approval  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402

try:
    import yaml  # noqa: F401
    from tools.checks import check_workflows as cw
except ImportError:  # pragma: no cover
    cw = None

REPO_NAME = "example/pdr-test"
TEMPLATE = ROOT / "infra" / "github" / "workflow-templates" / "candidate.yml"
GIT_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
           "LANG": "C", "LC_ALL": "C"}
BLOCK = b"-----BEGIN SSH SIGNATURE-----\n" + b"U1NIU0lH" * 8 + b"\n-----END SSH SIGNATURE-----"


def ATTESTED(signature: bytes, **kw) -> bool:
    """Test stand-in for sk_flags.attest (the disposable test keys are software keys, without FIDO flags)."""
    return True


def codes(res):
    return {r["code"] for r in res["reasons"]}


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@pdr-test.invalid",
                        "-c", "commit.gpgsign=false", *args], capture_output=True, env=GIT_ENV, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.decode().strip()


def anchor(keys: S.Keys, pol: dict, *, sequence=1, identity="trust-pdr-test", ssh_min="9.6", **kw) -> dict:
    d = S.trust_dict(keys, pol, sequence=sequence, **kw)
    for k in ("mode", "interpreter", "ssh_keygen", "work_root"):
        d.pop(k)
    d.update(schema=RT.SCHEMA, identity=identity, runner={"os": "ubuntu-24.04", "ssh_min_version": ssh_min},
             modality="sshsig-sk", approvers=[], environment="gcp-candidate")
    return d


def context(head: str, **changes) -> dict:
    ctx = {"repository": REPO_NAME, "repository_id": 4242, "workflow_ref": f"{REPO_NAME}/{RB.WORKFLOW}@refs/heads/main",
           "run_id": 1001, "run_attempt": 1, "commit": head, "ref": "refs/heads/main"}
    ctx.update(changes)
    return ctx


def gh_env(ctx: dict) -> dict:
    return {"GITHUB_REPOSITORY": ctx["repository"], "GITHUB_REPOSITORY_ID": str(ctx["repository_id"]),
            "GITHUB_WORKFLOW_REF": ctx["workflow_ref"], "GITHUB_RUN_ID": str(ctx["run_id"]),
            "GITHUB_RUN_ATTEMPT": str(ctx["run_attempt"]), "GITHUB_SHA": ctx["commit"], "GITHUB_REF": ctx["ref"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.keys = S.Keys()
        self.addCleanup(self.keys.cleanup)
        self.keys.make("owner")
        self.keys.make("agent")
        self.pol = S.enabled_policy()
        self.ev = S.evidence(self.pol)
        self.rec = S.record(self.pol, self.ev)
        self.repo = self.tmp()
        git(self.repo, "init", "-q", "-b", "main")
        self.head = self.commit_anchor(anchor(self.keys, self.pol), policy=True)

    def tmp(self) -> Path:
        d = tempfile.mkdtemp(prefix="pdr-sign3gh-")
        self.addCleanup(shutil.rmtree, d, True)
        return Path(d)

    def commit_anchor(self, cfg: dict | None, *, policy=False, raw: bytes | None = None) -> str:
        p = self.repo / RT.ANCHOR
        p.parent.mkdir(parents=True, exist_ok=True)
        if cfg is None and raw is None:
            git(self.repo, "rm", "-q", RT.ANCHOR)
        else:
            p.write_bytes(raw if raw is not None else json.dumps(cfg, indent=1, sort_keys=True).encode())
        if policy:
            pp = self.repo / CR.POLICY_PATH
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text(json.dumps(self.pol["policy"], sort_keys=True))
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "anchor")
        return git(self.repo, "rev-parse", "HEAD")

    def load(self, ctx=None, repo=None, **kw):
        kw.setdefault("ssh_version_fn", lambda: "10.2")
        kw.setdefault("allow_test_principals", True)
        kw.setdefault("presence_check", ATTESTED)
        return RT.load(repo or self.repo, ctx or context(git(repo or self.repo, "rev-parse", "HEAD")),
                       work_root=str(self.tmp() / "w"), **kw)

    def assertTrustCode(self, code, **kw):
        with self.assertRaises(T.TrustError) as cm:
            self.load(**kw)
        self.assertEqual(cm.exception.code, code, str(cm.exception))


# ------------------------------------------------------------------------------------- runner trust anchor
class RunnerTrust(Base):
    def test_01_anchor_on_main_loads_as_rollback_checked_trust(self):
        t = self.load()
        self.assertEqual((t.mode, t.rollback_checked), ("runner", True))
        self.assertEqual(t["ssh_keygen"]["path"], RT.SSH_KEYGEN)
        self.assertEqual(t["policy_pin"]["sha256"], self.pol["sha256"])

    def test_02_increasing_sequence_accepted(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        self.assertEqual(self.load()["sequence"], 2)

    def test_03_rollback_to_older_sequence_refused(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=3))
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        self.assertTrustCode("trust_rollback")

    def test_04_revert_to_identical_older_content_refused(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        git(self.repo, "revert", "--no-edit", "HEAD")
        self.assertTrustCode("trust_rollback")

    def test_05_deleted_then_readded_anchor_refused(self):
        self.commit_anchor(None)
        self.commit_anchor(anchor(self.keys, self.pol, sequence=5))
        self.assertTrustCode("trust_rollback")

    def test_06_identity_change_refused(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2, identity="trust-other"))
        self.assertTrustCode("trust_rollback")

    def test_07_shallow_clone_refused(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        shallow = self.tmp() / "c"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(shallow)], check=True, env=GIT_ENV,
                       capture_output=True, timeout=60)
        self.assertTrustCode("trust_history_incomplete", repo=shallow)

    def test_08_modified_working_tree_anchor_refused(self):
        (self.repo / RT.ANCHOR).write_bytes(json.dumps(anchor(self.keys, self.pol, sequence=9)).encode())
        self.assertTrustCode("trust_anchor_tampered")

    def test_09_symlinked_anchor_refused(self):
        p = self.repo / RT.ANCHOR
        target = self.repo / "elsewhere.json"
        target.write_bytes(p.read_bytes())
        p.unlink()
        p.symlink_to(target)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "symlink")
        self.assertTrustCode("trust_anchor_invalid")

    def test_10_checkout_not_the_run_commit_refused(self):
        first = self.head
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        self.assertTrustCode("trust_anchor_invalid", ctx=context(first))

    def test_11_run_context_not_main_or_not_candidate_workflow_refused(self):
        for ch in ({"ref": "refs/heads/feature"}, {"workflow_ref": f"{REPO_NAME}/.github/workflows/ci.yml@refs/heads/main"},
                   {"workflow_ref": f"{REPO_NAME}/{RB.WORKFLOW}@refs/heads/feature"}, {"commit": "z" * 40}):
            with self.subTest(ch), self.assertRaises(RB.BindingError):
                self.load(ctx=context(self.head, **ch))

    def test_12_missing_anchor_disables(self):
        self.commit_anchor(None)
        self.assertTrustCode("trust_root_not_configured")

    def test_13_test_principal_refused_outside_tests(self):
        with self.assertRaises(T.TrustError):
            RT.load(self.repo, context(self.head), work_root=str(self.tmp() / "w"), ssh_version_fn=lambda: "10.2")

    def test_13b_software_signer_key_refused_outside_tests(self):
        cfg = anchor(self.keys, self.pol, sequence=2, principal="owner@example.org")
        self.commit_anchor(cfg)
        with self.assertRaises(T.TrustError) as cm:
            RT.load(self.repo, context(git(self.repo, "rev-parse", "HEAD")), work_root=str(self.tmp() / "w"),
                    ssh_version_fn=lambda: "10.2")
        self.assertEqual(cm.exception.code, "signer_not_hardware")
        sk = RT.HARDWARE_KEY + " AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeAAAABHNzaDo="
        cfg["signers"][0]["public_key"] = sk
        self.assertEqual(RT.parse(json.dumps(cfg).encode())["signers"][0]["public_key"], sk)

    def test_14_old_ssh_refused(self):
        self.assertTrustCode("executable_divergent", ssh_version_fn=lambda: "9.5")

    def test_15_unknown_field_or_runner_os_refused(self):
        bad = anchor(self.keys, self.pol, sequence=2)
        bad["extra"] = 1
        self.commit_anchor(bad)
        self.assertTrustCode("trust_config_invalid")
        ok = anchor(self.keys, self.pol, sequence=3)
        ok["runner"]["os"] = "self-hosted"
        self.commit_anchor(ok)
        self.assertTrustCode("trust_config_invalid")


# ------------------------------------------------------------------------------------- run binding
class RunBinding(Base):
    def env(self, **kw):
        kw.setdefault("now", F.NOW)
        kw.setdefault("hours", 3)
        return RB.envelope(context(self.head), self.rec, policy_sha256=self.pol["sha256"], **kw)

    def check(self, envb, **kw):
        e = RB.parse(envb)
        kw.setdefault("ctx", context(self.head))
        kw.setdefault("record", self.rec)
        kw.setdefault("policy_sha256", self.pol["sha256"])
        kw.setdefault("now", F.NOW + dt.timedelta(minutes=10))
        kw.setdefault("expected_nonce", e["nonce"])
        return {c for c, _ in RB.check(envb, kw.pop("record"), kw.pop("ctx"), **kw)}

    def test_01_bound_envelope_has_no_mismatch(self):
        self.assertEqual(self.check(self.env()), set())

    def test_02_replay_in_another_run_attempt_repository_or_commit_refused(self):
        e = self.env()
        for ch in ({"run_id": 1002}, {"run_attempt": 2}, {"repository": "example/other"}, {"repository_id": 7},
                   {"commit": "b" * 40}):
            ctx = context(self.head, **ch)
            if "repository" in ch:
                ctx["workflow_ref"] = f"{ch['repository']}/{RB.WORKFLOW}@refs/heads/main"
            with self.subTest(ch):
                self.assertIn("run_binding_mismatch", self.check(e, ctx=ctx))

    def test_03_replay_with_another_nonce_refused(self):
        self.assertIn("run_binding_replayed", self.check(self.env(), expected_nonce="0" * 32))

    def test_04_other_record_or_policy_refused(self):
        other = S.record(self.pol, self.ev)
        self.assertIn("run_binding_mismatch", self.check(self.env(), record=other))
        self.assertIn("run_binding_mismatch", self.check(self.env(), policy_sha256="e" * 64))

    def test_05_expired_and_not_yet_valid_refused(self):
        self.assertIn("run_binding_expired", self.check(self.env(), now=F.NOW + dt.timedelta(hours=3)))
        self.assertIn("run_binding_not_yet_valid", self.check(self.env(), now=F.NOW - dt.timedelta(seconds=1)))

    def test_06_validity_window_bounded(self):
        with self.assertRaises(RB.BindingError):
            self.env(hours=RB.MAX_VALIDITY_HOURS + 1)

    def test_07_non_canonical_extra_field_float_or_oversized_refused(self):
        e = json.loads(self.env())
        cases = [json.dumps(e, indent=1).encode(), A.canonical(dict(e, extra="x")), self.env().replace(b'"run_attempt":1', b'"run_attempt":1.0'),
                 b" " * (RB.MAX_ENVELOPE + 1), A.canonical(dict(e, namespace=A.NAMESPACE)), A.canonical(dict(e, workflow=".github/workflows/ci.yml"))]
        for c in cases:
            with self.subTest(c[:40]), self.assertRaises(RB.BindingError):
                RB.parse(c)

    def test_08_nonce_is_fresh_per_envelope(self):
        self.assertNotEqual(RB.parse(self.env())["nonce"], RB.parse(self.env())["nonce"])


# ------------------------------------------------------------------------------------- comment transport
class Comments(unittest.TestCase):
    AFTER = "2026-12-14T12:00:00Z"

    def c(self, body, assoc="OWNER", created="2026-12-14T12:05:00Z"):
        return {"body": body, "author_association": assoc, "created_at": created}

    def test_01_none_is_waiting_one_is_found(self):
        self.assertEqual(RB.signature_from_comments([self.c("lgtm")], after=self.AFTER), ("waiting", None))
        st, sig = RB.signature_from_comments([self.c("sig:\n```\n" + BLOCK.decode() + "\n```")], after=self.AFTER)
        self.assertEqual(st, "found")
        self.assertTrue(sig.startswith(b"-----BEGIN SSH SIGNATURE-----") and sig.endswith(b"-----\n"))

    def test_02_two_distinct_signatures_are_ambiguous(self):
        other = BLOCK.replace(b"U1NIU0lH", b"QUFBQUFB", 1)
        cs = [self.c(BLOCK.decode()), self.c(other.decode())]
        self.assertEqual(RB.signature_from_comments(cs, after=self.AFTER)[0], "ambiguous")
        self.assertEqual(RB.signature_from_comments([self.c(BLOCK.decode()), self.c(BLOCK.decode())], after=self.AFTER)[0], "found")

    def test_03_non_writers_old_and_oversized_comments_ignored(self):
        for c in (self.c(BLOCK.decode(), assoc="NONE"), self.c(BLOCK.decode(), assoc="CONTRIBUTOR"),
                  self.c(BLOCK.decode(), created="2026-12-14T11:59:59Z"), self.c(BLOCK.decode() + "x" * RB.MAX_COMMENT)):
            with self.subTest(c["author_association"]):
                self.assertEqual(RB.signature_from_comments([c], after=self.AFTER), ("waiting", None))

    def test_04_malformed_listing_invalid(self):
        self.assertEqual(RB.signature_from_comments({"x": 1}, after=self.AFTER)[0], "invalid")
        self.assertEqual(RB.signature_from_comments(["x"], after=self.AFTER)[0], "invalid")
        self.assertEqual(RB.signature_from_comments([{}] * (RB.MAX_COMMENTS + 1), after=self.AFTER)[0], "invalid")

    def test_05_comment_is_data_only(self):
        body = "$(touch /tmp/pdr-pwned) `id` ${{ github.token }} " + BLOCK.decode()
        st, sig = RB.signature_from_comments([self.c(body)], after=self.AFTER)
        self.assertEqual(st, "found")
        self.assertNotIn(b"$(", sig)
        self.assertNotIn(b"${{", sig)


# ------------------------------------------------------------------------------------- SG4 with a run envelope
class SG4Run(Base):
    def setUp(self):
        super().setUp()
        self.trust = self.load()
        self.ctx = context(self.head)
        self.envb = RB.envelope(self.ctx, self.rec, policy_sha256=self.pol["sha256"], now=F.NOW - dt.timedelta(minutes=5), hours=3)
        self.nonce = RB.parse(self.envb)["nonce"]

    def sg4(self, sig, *, envb=None, rec=None, nonce=None, ctx=None, at=F.NOW):
        run = {"envelope": envb or self.envb, "context": ctx or self.ctx, "nonce": nonce or self.nonce}
        return sg4_approval.verify("t", kind="execution", entry_point="t", record=rec or self.rec, signature=sig, evidence=self.ev,
                                   pol=self.pol, trust=self.trust, clock=C.FixedClock(at), run=run)

    def test_01_owner_signed_envelope_passes(self):
        r = self.sg4(self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE))
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_02_record_signature_alone_refused_when_a_run_is_bound(self):
        self.assertIn("bad_signature", codes(self.sg4(self.keys.sign("owner", self.rec))))

    def test_03_envelope_signed_in_the_record_namespace_refused(self):
        self.assertIn("bad_signature", codes(self.sg4(self.keys.sign("owner", self.envb, A.NAMESPACE))))

    def test_04_agent_key_refused(self):
        self.assertIn("bad_signature", codes(self.sg4(self.keys.sign("agent", self.envb, RB.RUN_NAMESPACE))))

    def test_05_tampered_envelope_refused(self):
        sig = self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE)
        e = json.loads(self.envb)
        e["run_attempt"] = 2
        self.assertIn("bad_signature", codes(self.sg4(sig, envb=A.canonical(e))))

    def test_06_replay_in_another_attempt_refused(self):
        sig = self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE)
        self.assertIn("run_binding_mismatch", codes(self.sg4(sig, ctx=context(self.head, run_attempt=2))))
        self.assertIn("run_binding_replayed", codes(self.sg4(sig, nonce="1" * 32)))

    def test_07_expired_envelope_refused(self):
        sig = self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE)
        self.assertIn("run_binding_expired", codes(self.sg4(sig, at=F.NOW + dt.timedelta(hours=3))))

    def test_08_record_swapped_under_a_valid_envelope_refused(self):
        sig = self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE)
        other = S.record(self.pol, self.ev)
        self.assertIn("run_binding_mismatch", codes(self.sg4(sig, rec=other)))

    def test_10_production_runner_trust_refuses_every_signature(self):
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        with mock.patch.object(RT, "parse", lambda data, allow_test_principals=False: RT.SJ.loads(data, max_bytes=T.MAX_BYTES)):
            self.trust = RT.load(self.repo, context(git(self.repo, "rev-parse", "HEAD")), work_root=str(self.tmp() / "w"),
                                 ssh_version_fn=lambda: "10.2")
        self.assertIsNone(self.trust.presence_check)  # production: sk_flags.attest; a software key has no FIDO flags
        r = self.sg4(self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE))
        self.assertIn("user_presence_not_attested", codes(r))
        self.assertNotEqual(r["status"], "pass")

    def test_11_signature_without_presence_attestation_refused(self):
        self.trust = self.load(presence_check=lambda sig, **kw: False)
        r = self.sg4(self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE))
        self.assertIn("user_presence_not_attested", codes(r))
        self.trust = self.load(presence_check=lambda sig, **kw: "yes")
        self.assertIn("user_presence_not_attested", codes(self.sg4(self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE))))

    def test_12_presence_check_injection_refused_outside_tests(self):
        with mock.patch.object(RT, "parse", lambda data, allow_test_principals=False: RT.SJ.loads(data, max_bytes=T.MAX_BYTES)), \
                self.assertRaises(T.TrustError) as cm:
            RT.load(self.repo, context(self.head), work_root=str(self.tmp() / "w"), ssh_version_fn=lambda: "10.2",
                    presence_check=ATTESTED)
        self.assertEqual(cm.exception.code, "presence_check_not_allowed")

    def test_13_allowed_signers_carries_no_fido_option_and_ssh_keygen_status_recorded(self):
        line = T.allowed_signers(self.trust)
        self.assertNotIn("touch-required", line)
        self.assertNotIn("verify-required", line)
        d = self.tmp()
        asf = d / "as"
        asf.write_text(f'{S.OWNER} touch-required,verify-required,namespaces="{RB.RUN_NAMESPACE}" {self.keys.pub["owner"]}\n')
        sig = d / "s"
        sig.write_bytes(self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE))
        r = subprocess.run([T.SYSTEM_SSH_KEYGEN, "-Y", "verify", "-f", str(asf), "-I", S.OWNER, "-n", RB.RUN_NAMESPACE,
                            "-s", str(sig)], input=self.envb, capture_output=True, env=S.env(str(d)), timeout=30)
        if r.returncode == 0 or b"unknown key option" not in r.stderr:
            self.skipTest("this ssh-keygen accepts the FIDO allowed_signers options: revisit doc 56 §5")
        self.assertIn(b"unknown key option", r.stderr)

    def test_09_the_committed_policy_still_refuses_here(self):
        from tools.security.gate import policy as P
        committed = P.load_untrusted(P.POLICY_PATH)
        self.assertIn(F.committed_state(committed["policy"]), ("inert", "run-window"))  # doc 66
        sig = self.keys.sign("owner", self.envb, RB.RUN_NAMESPACE)
        r = sg4_approval.verify("t", kind="execution", entry_point="t", record=self.rec, signature=sig, evidence=self.ev,
                                pol=committed, trust=self.trust, clock=C.FixedClock(F.NOW),
                                run={"envelope": self.envb, "context": self.ctx, "nonce": self.nonce})
        self.assertNotEqual(r["status"], "pass")


# ------------------------------------------------------------------------------------- driver
class Docker:
    def __init__(self, rc=0, fail=False):
        self.calls, self.rc, self.fail, self.info = [], rc, fail, []

    def __call__(self, argv, **kw):
        if argv[1] == "info":  # the question on limits, before the start (doc 90)
            self.info.append(argv)
            return CR.CN.Captured(0, b"true true true\n")
        self.calls.append(argv)
        if self.fail:
            raise OSError("docker unavailable")
        return CR.CN.Captured(self.rc)


class Driver(Base):
    def setUp(self):
        super().setUp()
        self.ctx = context(self.head)
        self.genv = gh_env(self.ctx)
        self.out = self.tmp() / "pdr"
        self.pipes = {"synthetic": lambda ctx, trust, pol, work: {"record": self.rec, "evidence": self.ev, "entry_point": "t"}}
        self.kw = {"ssh_version_fn": lambda: "10.2", "allow_test_principals": True, "presence_check": ATTESTED}

    def prepare(self, **kw):
        return CR.prepare(self.repo, self.genv, self.out, candidate="synthetic", now=F.NOW - dt.timedelta(minutes=5),
                          pipelines=self.pipes, **{**self.kw, **kw})

    def execute(self, comments, *, cancelled=lambda: False, docker=None, clock=None, **kw):
        docker = docker or Docker()
        res = CR.execute(self.repo, self.genv, self.out, fetch=lambda: comments, clock=clock or C.FixedClock(F.NOW),
                         resolver=lambda i, art, layers: {"manifest_digest": S.MANIFEST, "platform": "linux/amd64"},
                         inspect=lambda ref: S.ID, docker=docker, sleep=lambda s: None, is_cancelled=cancelled, wait_minutes=5,
                         **{**self.kw, **kw})
        return res, docker

    def signed_comment(self, signer="owner"):
        envb = (self.out / "review" / "envelope.json").read_bytes()
        sig = self.keys.sign(signer, envb, RB.RUN_NAMESPACE).decode()
        return [{"body": sig, "author_association": "OWNER", "created_at": C.fmt_utc(F.NOW)}]

    def test_01_prepare_writes_review_files_and_private_state(self):
        st = self.prepare()
        for n in ("record.json", "envelope.json", "summary.txt"):
            self.assertTrue((self.out / "review" / n).is_file(), n)
        summary = (self.out / "review" / "summary.txt").read_text()
        self.assertIn(f"Run: {self.ctx['run_id']} attempt 1", summary)
        self.assertIn(st["nonce"], summary)
        self.assertEqual(oct((self.out / "state" / "state.json").stat().st_mode & 0o777), "0o600")

    def test_02_prepare_refuses_unregistered_candidate_and_bad_ids(self):
        for cand, code in (("other", "pipeline_not_configured"), ("../x", "candidate_invalid"), ("A", "candidate_invalid")):
            with self.subTest(cand), self.assertRaises(CR.CandidateError) as cm:
                CR.prepare(self.repo, self.genv, self.out, candidate=cand, now=F.NOW, pipelines=self.pipes, **self.kw)
            self.assertEqual(cm.exception.code, code)
        self.assertEqual(CR.PIPELINES, {})

    def test_03_prepare_refuses_outside_main(self):
        env = dict(self.genv, GITHUB_REF="refs/heads/feature")
        with self.assertRaises(CR.CandidateError) as cm:
            CR.prepare(self.repo, env, self.out, candidate="synthetic", now=F.NOW, pipelines=self.pipes, **self.kw)
        self.assertEqual(cm.exception.code, "run_not_on_main")

    def test_04_policy_not_the_pinned_one_refused(self):
        (self.repo / CR.POLICY_PATH).write_text(json.dumps(dict(self.pol["policy"], version="9.9.9"), sort_keys=True))
        git(self.repo, "commit", "-qam", "policy")
        self.commit_anchor(anchor(self.keys, self.pol, sequence=2))
        self.genv = gh_env(context(git(self.repo, "rev-parse", "HEAD")))
        with self.assertRaises(CR.CandidateError) as cm:
            self.prepare()
        self.assertEqual(cm.exception.code, "policy_not_pinned")

    def test_05_owner_signature_runs_exact_image_isolated(self):
        self.prepare()
        res, docker = self.execute(self.signed_comment())
        self.assertEqual(res["status"], "pass")
        argv = docker.calls[-1]
        for flag in ("--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", *CR.CONTAINER_FLAGS):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--platform") + 1], "linux/amd64")
        self.assertEqual(argv[-1], S.ID)
        self.assertTrue((self.out / "review" / "sg5.json").is_file())

    def test_06_agent_signature_never_runs(self):
        self.prepare()
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute(self.signed_comment("agent"), docker=(d := Docker()))
        self.assertEqual(cm.exception.code, "sg5_refused")
        self.assertEqual(d.calls, [])

    def test_07_tampered_review_file_refused_before_waiting(self):
        self.prepare()
        e = json.loads((self.out / "review" / "envelope.json").read_bytes())
        e["run_attempt"] = 2
        p = self.out / "review" / "envelope.json"
        p.write_bytes(A.canonical(e))
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute([], docker=(d := Docker()))
        self.assertEqual(cm.exception.code, "record_tampered")
        self.assertEqual(d.calls, [])

    def test_08_signature_timeout_fails_closed(self):
        self.prepare()
        clock = C.FixedClock(F.NOW, F.NOW + dt.timedelta(minutes=2), F.NOW + dt.timedelta(minutes=6))
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute([], docker=(d := Docker()), clock=clock)
        self.assertEqual(cm.exception.code, "signature_timeout")
        self.assertEqual(d.calls, [])

    def test_09_cancellation_while_waiting_and_before_run(self):
        self.prepare()
        with self.assertRaises(CR.Cancelled):
            self.execute([], cancelled=lambda: True, docker=(d := Docker()))
        self.assertEqual(d.calls, [])
        flags = iter([False, True])
        with self.assertRaises(CR.Cancelled):
            self.execute(self.signed_comment(), cancelled=lambda: next(flags, True), docker=(d2 := Docker()))
        self.assertEqual(d2.calls, [])

    def test_10_ambiguous_signatures_refused(self):
        self.prepare()
        cs = self.signed_comment() + self.signed_comment()  # ed25519 signatures are deterministic: same block
        self.execute(cs)
        other = self.signed_comment("agent")
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute(self.signed_comment() + other)
        self.assertEqual(cm.exception.code, "signature_ambiguous")

    def test_11_replay_in_a_rerun_attempt_refused(self):
        self.prepare()
        comments = self.signed_comment()
        self.genv = dict(self.genv, GITHUB_RUN_ATTEMPT="2")
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute(comments, docker=(d := Docker()))
        self.assertEqual(cm.exception.code, "sg5_refused")
        self.assertIn("run_binding_mismatch", (self.out / "review" / "sg5.json").read_text())
        self.assertEqual(d.calls, [])

    def test_12_trust_anchor_rollback_refuses_execute(self):
        self.prepare()
        comments = self.signed_comment()
        self.commit_anchor(anchor(self.keys, self.pol, sequence=1, identity="trust-pdr-test", ssh_min="9.7"))
        self.genv = gh_env(context(git(self.repo, "rev-parse", "HEAD")))
        with self.assertRaises(CR.CandidateError) as cm:
            self.execute(comments)
        self.assertEqual(cm.exception.code, "trust_rollback")

    def test_13_cleanup_always_removes_work_and_tolerates_docker_errors(self):
        self.prepare()
        (self.out / "work").mkdir(exist_ok=True)
        CR.cleanup(self.out, self.genv, docker=(d := Docker(fail=True)))
        self.assertEqual(d.calls, [["docker", "rm", "-f", "pdr-candidate-1001-1"]])
        self.assertFalse((self.out / "state").exists() or (self.out / "work").exists())
        self.assertTrue((self.out / "review" / "record.json").exists())

    def test_14_main_refuses_a_non_isolated_or_other_interpreter(self):
        with mock.patch.object(sys, "executable", "/usr/local/bin/python3"):
            self.assertEqual(CR.main(["cleanup", "--out", str(self.out)]), 2)

    def test_15_issue_number_validated_and_repository_from_context(self):
        with self.assertRaises(CR.CandidateError):
            CR.github_comments(REPO_NAME, 0, "t", since="2026-12-14T12:00:00Z", opener=lambda *a, **k: None)
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return b"[]"

        def opener(req, timeout):
            seen["url"] = req.full_url
            return Resp()
        self.assertEqual(CR.github_comments(REPO_NAME, 12, "t", since="2026-12-14T12:00:00Z", opener=opener), [])
        self.assertTrue(seen["url"].startswith(f"https://api.github.com/repos/{REPO_NAME}/issues/12/comments?"))


# ------------------------------------------------------------------------------------- workflow rules
@unittest.skipIf(cw is None, "PyYAML not installed")
class CandidateWorkflow(unittest.TestCase):
    def findings(self, text: str, active=False) -> list[str]:
        doc = cw.yaml.safe_load(text)
        out = cw.check_active("candidate.yml", text, doc) if active else cw.check_template(
            "candidate.yml", "candidate.yml", text, doc, cw.allowed_pairs())
        return out + cw.check_candidate("candidate.yml", doc)

    def test_01_template_passes_as_template_and_as_active(self):
        t = TEMPLATE.read_text()
        self.assertEqual(self.findings(t), [])
        self.assertEqual(self.findings(t, active=True), [])
        self.assertNotIn("id-token", t)

    def test_02_mutations_fire(self):
        t = TEMPLATE.read_text()
        cases = {
            "C1": t.replace("on:\n  workflow_dispatch:", "on:\n  push:\n  workflow_dispatch:", 1),
            "C2": t.replace("environment: gcp-candidate", "environment: gcp-campaign", 1),
            "C2 ": t.replace("    if: github.ref == 'refs/heads/main'\n", "", 1),
            "C3": t.replace("      issues: read\n", "      issues: write\n", 1),
            "C4": t.replace("timeout-minutes: 240", "timeout-minutes: 600", 1),
            "C5": t.replace("          persist-credentials: false\n", "", 1),
            "C5 ": t.replace("      - uses: actions/checkout@", "      - uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830\n"
                             "        with:\n          path: x\n          key: k\n      - uses: actions/checkout@", 1),
            "C6": t.replace('prepare --candidate "$CANDIDATE"', 'prepare --candidate "${{ inputs.candidate }}"', 1),
            "C6 ": t.replace("run: /usr/bin/python3 -I tools/security/gate/candidate_run.py cleanup", "run: python3 tools/security/gate/candidate_run.py cleanup", 1),
            "C7": t.replace("      - name: Cleanup (container and work files)\n        if: always()\n", "      - name: Cleanup\n", 1),
        }
        for rule, text in cases.items():
            with self.subTest(rule):
                self.assertNotEqual(text, t, rule)
                self.assertTrue(any(f" {rule.strip()} " in f for f in self.findings(text)), (rule, self.findings(text)))

    def test_03_active_copy_must_equal_the_template(self):
        d = Path(tempfile.mkdtemp(prefix="pdr-wf-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "candidate.yml").write_text(TEMPLATE.read_text() + "# drift\n")
        with mock.patch.object(cw, "ROOT", d):
            out = cw.check_file(d / "candidate.yml", True, cw.allowed_pairs())
        self.assertTrue(any(" C8 " in f for f in out), out)
        (d / "candidate.yml").write_bytes(TEMPLATE.read_bytes())
        with mock.patch.object(cw, "ROOT", d):
            self.assertEqual(cw.check_file(d / "candidate.yml", True, cw.allowed_pairs()), [])

    def test_04_widened_job_permissions_only_for_the_candidate_file(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        doc = cw.yaml.safe_load(ci)
        job = next(iter(doc["jobs"].values()))
        job["permissions"] = {"contents": "read", "issues": "read"}
        self.assertTrue(any(" W2 " in f for f in cw.check_active("ci.yml", ci, doc)))


if __name__ == "__main__":
    unittest.main()

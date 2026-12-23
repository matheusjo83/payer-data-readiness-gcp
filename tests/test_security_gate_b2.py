"""A24A-SIGN.3-GH B2 (ADR 0019): GitHub environment approval bound to the exact image, run and attempt; anchor
modality without fallback; reproducible rebuild in the execute job; workflow template v2 rules.
Temporary git repositories, fixtures and fakes only: no container, no network, no GitHub call, no workflow run.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import shutil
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
from test_security_gate_sign3gh import Base, Docker, anchor, context, gh_env, git  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import runner_trust as RT  # noqa: E402
from tools.security.gate import sg4_approval  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402

try:
    import yaml  # noqa: F401
    from tools.checks import check_workflows as cw
except ImportError:  # pragma: no cover
    cw = None

OWNER = {"login": "owner-example", "id": 101}
TEMPLATE_V2 = ROOT / "infra" / "github" / "workflow-templates" / "candidate-v2.yml"


def codes(res):
    return {r["code"] for r in res["reasons"]}


def env_anchor(keys, pol, *, sequence=2, approvers=None, signers_from=None) -> dict:
    d = anchor(keys, pol, sequence=sequence)
    d.update(modality="github-environment", approvers=[OWNER] if approvers is None else approvers,
             signers=signers_from or [])
    return d


def entry(comment, *, state="approved", user=OWNER, env="gcp-candidate") -> dict:
    return {"environments": [{"name": env}], "state": state, "user": dict(user), "comment": comment}


def ok_comment(run_id=1001, attempt=1, image=S.ID) -> str:
    return EA.required_comment(image, run_id, attempt)


# ------------------------------------------------------------------------------------- approval history
class Approvals(unittest.TestCase):
    CTX = {"run_id": 1001, "run_attempt": 1}

    def check(self, approvals, ctx=None, approvers=(OWNER,)):
        return {c for c, _ in EA.check(approvals, image_id=S.ID, context=ctx or self.CTX, approvers=list(approvers),
                                       environment="gcp-candidate")}

    def test_01_exact_comment_by_the_anchor_approver_passes(self):
        self.assertEqual(self.check([entry(ok_comment())]), set())
        self.assertEqual(self.check([entry(ok_comment() + "  \n")]), set())
        self.assertEqual(self.check([entry(ok_comment(), user={"login": "Owner-Example", "id": 101})]), set())

    def test_02_comment_for_another_image_run_or_attempt_is_not_bound(self):
        for c in (ok_comment(image="sha256:" + "b" * 64), ok_comment(run_id=1002), ok_comment(attempt=2), "approve",
                  "", ok_comment() + " please", "Approve " + ok_comment()[8:]):
            with self.subTest(c):
                self.assertEqual(self.check([entry(c)]), {"approval_not_bound"})

    def test_03_earlier_attempt_approval_is_not_reused(self):
        ctx2 = {"run_id": 1001, "run_attempt": 2}
        self.assertEqual(self.check([entry(ok_comment(attempt=1))], ctx=ctx2), {"approval_not_bound"})
        self.assertEqual(self.check([entry(ok_comment(attempt=1)), entry(ok_comment(attempt=2))], ctx=ctx2), set())

    def test_04_ambiguous_rejected_or_unknown_user_refused(self):
        self.assertEqual(self.check([entry(ok_comment()), entry(ok_comment())]), {"approval_ambiguous"})
        self.assertIn("approval_rejected", self.check([entry(ok_comment()), entry("no", state="rejected")]))
        self.assertIn("approval_by_unknown_user", self.check([entry(ok_comment()), entry("x", user={"login": "mallory", "id": 7})]))
        same_login_other_id = {"login": "owner-example", "id": 999}
        self.assertEqual(self.check([entry(ok_comment(), user=same_login_other_id)]),
                         {"approval_by_unknown_user", "approval_not_bound"})

    def test_05_other_environment_ignored(self):
        self.assertEqual(self.check([entry(ok_comment(), env="gcp-candidate-build")]), {"approval_not_bound"})

    def test_06_malformed_or_oversized_listing_refused(self):
        for bad in ({"x": 1}, [{"state": "approved"}], [entry(ok_comment(), state="maybe")], [entry(None)],
                    [entry(ok_comment())] * (EA.MAX_ENTRIES + 1), [{"environments": "gcp-candidate", "state": "approved",
                                                                       "user": OWNER, "comment": ok_comment()}]):
            with self.subTest(str(bad)[:40]):
                self.assertTrue(self.check(bad) & {"approval_listing_invalid", "approval_ambiguous"})
        self.assertEqual(self.check([entry(ok_comment())], ctx={"run_id": 1001}), {"approval_context_invalid"})
        self.assertEqual(self.check([entry(ok_comment())], approvers=()), {"approval_context_invalid"})

    def test_07_fetch_uses_the_run_context_and_is_bounded(self):
        seen = {}

        class Resp:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return self.data[:n]

        def opener(req, timeout):
            seen["url"] = req.full_url
            return Resp(b"[]")
        self.assertEqual(EA.fetch("example/pdr-test", 1001, "t", opener=opener), [])
        self.assertEqual(seen["url"], "https://api.github.com/repos/example/pdr-test/actions/runs/1001/approvals")
        with self.assertRaises(ValueError):
            EA.fetch("example/pdr-test", 1001, "t", opener=lambda r, timeout: Resp(b" " * (EA.MAX_BYTES + 1)))
        with self.assertRaises(ValueError):
            EA.fetch("example/pdr-test", 1001, "t", opener=lambda r, timeout: Resp(b"{}"))


# ------------------------------------------------------------------------------------- anchor modality
class Modality(Base):
    def test_01_environment_anchor_loads_without_signers(self):
        self.commit_anchor(env_anchor(self.keys, self.pol))
        t = self.load()
        self.assertEqual((t.modality, t.approvers, t.environment, t["signers"]), ("github-environment", (OWNER,), "gcp-candidate", []))

    def test_02_no_mixed_modality(self):
        self.commit_anchor(env_anchor(self.keys, self.pol, signers_from=anchor(self.keys, self.pol)["signers"]))
        self.assertTrustCode("modality_mismatch")
        mixed = anchor(self.keys, self.pol, sequence=3)
        mixed["approvers"] = [OWNER]
        self.commit_anchor(mixed)
        self.assertTrustCode("modality_mismatch")

    def test_03_invalid_approvers_or_modality_refused(self):
        for seq, approvers in ((2, []), (3, [{"login": "a b", "id": 1}]), (4, [{"login": "x", "id": True}]),
                               (5, [OWNER, dict(OWNER)])):
            with self.subTest(approvers):
                self.commit_anchor(env_anchor(self.keys, self.pol, sequence=seq, approvers=approvers))
                self.assertTrustCode("trust_config_invalid")
        bad = env_anchor(self.keys, self.pol, sequence=6)
        bad["modality"] = "both"
        self.commit_anchor(bad)
        self.assertTrustCode("trust_config_invalid")

    def test_04_old_schema_is_sshsig(self):
        old = anchor(self.keys, self.pol, sequence=2)
        for k in ("modality", "approvers", "environment"):
            old.pop(k)
        old["schema"] = RT.OLD_SCHEMA
        self.commit_anchor(old)
        self.assertEqual(self.load().modality, "sshsig")


# ------------------------------------------------------------------------------------- SG4 in each modality
class SG4Modality(Base):
    def setUp(self):
        super().setUp()
        self.commit_anchor(env_anchor(self.keys, self.pol))
        self.head = git(self.repo, "rev-parse", "HEAD")
        self.trust = self.load()
        self.ctx = context(self.head)
        self.rec = S.record(self.pol, self.ev, principal=EA.PRINCIPAL)

    def sg4(self, *, approvals=None, signature=None, run=None, approval="default", pol=None, rec=None, trust=None):
        if approval == "default":
            approval = {"approvals": [entry(ok_comment())] if approvals is None else approvals, "context": self.ctx}
        return sg4_approval.verify("t", kind="execution", entry_point="t", record=rec or self.rec, signature=signature,
                                   evidence=self.ev, pol=pol or self.pol, trust=trust or self.trust,
                                   clock=C.FixedClock(F.NOW), run=run, approval=approval)

    def test_01_bound_environment_approval_passes(self):
        r = self.sg4()
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_02_unbound_or_missing_approval_refused(self):
        self.assertIn("approval_not_bound", codes(self.sg4(approvals=[entry(ok_comment(attempt=2))])))
        self.assertIn("approval_not_bound", codes(self.sg4(approvals=[])))
        self.assertIn("modality_mismatch", codes(self.sg4(approval=None)))

    def test_03_no_fallback_between_modalities(self):
        sig = self.keys.sign("owner", self.rec)
        self.assertIn("modality_mismatch", codes(self.sg4(signature=sig)))
        self.assertIn("modality_mismatch", codes(self.sg4(run={"envelope": b"", "context": self.ctx, "nonce": ""})))
        self.commit_anchor(anchor(self.keys, self.pol, sequence=3))
        t = self.load()
        self.assertEqual(t.modality, "sshsig")
        r = sg4_approval.verify("t", kind="execution", entry_point="t", record=S.record(self.pol, self.ev),
                                signature=self.keys.sign("owner", S.record(self.pol, self.ev)), evidence=self.ev,
                                pol=self.pol, trust=t, clock=C.FixedClock(F.NOW),
                                approval={"approvals": [entry(ok_comment())], "context": self.ctx})
        self.assertIn("modality_mismatch", codes(r))

    def test_04_record_must_name_the_environment_principal(self):
        self.assertIn("unknown_signer", codes(self.sg4(rec=S.record(self.pol, self.ev))))

    def test_05_other_run_context_refused(self):
        r = self.sg4(approval={"approvals": [entry(ok_comment())], "context": context(self.head, run_attempt=2)})
        self.assertIn("approval_not_bound", codes(r))
        r = self.sg4(approval={"approvals": [entry(ok_comment())], "context": context(self.head, ref="refs/heads/x")})
        self.assertIn("run_not_on_main", codes(r))

    def test_06_disabled_approvals_and_an_unpinned_committed_policy_refuse(self):
        from tools.security.gate import policy as P
        committed = P.load_untrusted(P.POLICY_PATH)
        disabled = copy.deepcopy(committed)
        disabled["policy"]["approval"]["enabled"] = False
        self.assertIn("approvals_disabled", codes(self.sg4(pol=dict(disabled, trusted=True, pinned=True))))
        # with approvals enabled (as in 1.4.1, doc 66) it is still refused under an anchor that pins another one
        enabled = copy.deepcopy(committed)
        enabled["policy"]["approval"]["enabled"] = True
        self.assertIn("policy_not_pinned", codes(self.sg4(pol=dict(enabled, trusted=True, pinned=True))))


# ------------------------------------------------------------------------------------- driver (build / run)
class DriverB2(Base):
    def setUp(self):
        super().setUp()
        self.commit_anchor(env_anchor(self.keys, self.pol))
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.genv = gh_env(self.ctx)
        self.out = self.tmp() / "pdr"
        self.art = S.artifact()
        self.pipes = {"synthetic": lambda ctx, trust, pol, work: {
            "record": S.record(self.pol, self.ev, principal=EA.PRINCIPAL, art=self.art), "evidence": self.ev, "entry_point": "t"}}
        self.kw = {"ssh_version_fn": lambda: "10.2", "allow_test_principals": True}

    def build(self, **kw):
        outputs = self.tmp() / "gh_output"
        env = dict(self.genv, GITHUB_OUTPUT=str(outputs))
        o = CR.build(self.repo, env, self.out / "b", candidate="synthetic", pipelines=self.pipes, **{**self.kw, **kw})
        return o, outputs.read_text()

    def run_(self, approvals, *, expected=None, cancelled=lambda: False, fetch=None, env=None):
        o = expected or self.build()[0]
        d = Docker()
        res = CR.run_approved(self.repo, env or self.genv, self.out / "r", candidate="synthetic", expected_image=o["image_id"],
                              expected_artifact=o["artifact_sha256"], fetch_approvals=fetch or (lambda ctx: approvals),
                              clock=C.FixedClock(F.NOW), resolver=lambda i, art, layers: {"manifest_digest": S.MANIFEST, "platform": "linux/amd64"},
                              inspect=lambda ref: S.ID, docker=d, pipelines=self.pipes, is_cancelled=cancelled, **self.kw)
        return res, d

    def test_01_build_publishes_outputs_and_the_exact_comment(self):
        o, text = self.build()
        self.assertEqual(o["image_id"], S.ID)
        self.assertIn(f"image_id={S.ID}\n", text)
        self.assertIn(f"artifact_sha256={o['artifact_sha256']}\n", text)
        self.assertIn(ok_comment(), (self.out / "b" / "review" / "summary.txt").read_text())

    def test_02_bound_approval_runs_the_rebuilt_exact_image(self):
        res, d = self.run_([entry(ok_comment())])
        self.assertEqual(res["status"], "pass")
        argv = d.calls[-1]
        self.assertEqual(argv[-1], S.ID)
        for flag in ("--pull=never", "--network=none", "--read-only", "--cap-drop=ALL"):
            self.assertIn(flag, argv)

    def test_03_divergent_rebuild_refused_after_a_valid_early_check(self):
        o = self.build()[0]
        self.art = S.artifact(manifest="sha256:" + "9" * 64)
        fetch = mock.Mock(return_value=[entry(ok_comment())])
        with self.assertRaises(CR.CandidateError) as cm:
            self.run_([], expected=o, fetch=fetch)
        self.assertEqual(cm.exception.code, "rebuild_divergent")
        self.assertEqual(fetch.call_count, 1)

    def test_04_malformed_build_outputs_refused(self):
        for exp in ({"image_id": "", "artifact_sha256": "a" * 64}, {"image_id": S.ID, "artifact_sha256": "x"},
                    {"image_id": "latest", "artifact_sha256": "a" * 64}):
            with self.subTest(exp), self.assertRaises(CR.CandidateError) as cm:
                self.run_([], expected=exp)
            self.assertEqual(cm.exception.code, "build_outputs_invalid")

    def test_05_missing_unbound_or_reused_approval_refused_before_the_rebuild(self):
        o = self.build()[0]
        cases = [([], {}, "approval_not_bound"), ([entry(ok_comment(attempt=2))], {}, "approval_not_bound"),
                 ([entry(ok_comment()), entry("no", state="rejected")], {}, "approval_rejected"),
                 ([entry(ok_comment(attempt=1))], {"GITHUB_RUN_ATTEMPT": "2"}, "approval_not_bound"),
                 ([entry(ok_comment(run_id=999))], {}, "approval_not_bound")]
        for n, (approvals, extra, code) in enumerate(cases):
            with self.subTest(n):
                pipe = mock.Mock(side_effect=AssertionError("rebuilt"))
                d = Docker()
                with self.assertRaises(CR.CandidateError) as cm:
                    CR.run_approved(self.repo, dict(self.genv, **extra), self.tmp() / "r", candidate="synthetic",
                                    expected_image=o["image_id"], expected_artifact=o["artifact_sha256"],
                                    fetch_approvals=lambda ctx, a=approvals: a, clock=C.FixedClock(F.NOW),
                                    resolver=lambda *a: {}, inspect=lambda ref: S.ID, docker=d,
                                    pipelines={"synthetic": pipe}, **self.kw)
                self.assertEqual(cm.exception.code, code)
                pipe.assert_not_called()
                self.assertEqual(d.calls, [])

    def test_05b_final_check_still_binds_the_executed_artifact(self):
        """The early check passes; a rejection recorded during the rebuild still refuses in the final SG4 check."""
        reads = iter([[entry(ok_comment())], [entry(ok_comment()), entry("stop", state="rejected")]])
        with self.assertRaises(CR.CandidateError) as cm:
            self.run_([], fetch=lambda ctx: next(reads))
        self.assertEqual(cm.exception.code, "sg5_refused")

    def test_05c_early_pass_without_final_pass_never_runs(self):
        """SG4 is still decided on the rebuilt record: a record for another principal fails after a good early check."""
        self.pipes = {"synthetic": lambda ctx, trust, pol, work: {
            "record": S.record(self.pol, self.ev, principal=S.OWNER, art=self.art), "evidence": self.ev, "entry_point": "t"}}
        with self.assertRaises(CR.CandidateError) as cm:
            self.run_([entry(ok_comment())])
        self.assertEqual(cm.exception.code, "sg5_refused")

    def test_06_approval_listing_unavailable_fails_closed(self):
        with self.assertRaises(CR.CandidateError) as cm:
            self.run_([], fetch=mock.Mock(side_effect=OSError("403")))
        self.assertEqual(cm.exception.code, "approval_listing_unavailable")

    def test_07_cancellation_before_reading_approvals(self):
        with self.assertRaises(CR.Cancelled):
            self.run_([entry(ok_comment())], cancelled=lambda: True)

    def test_08_subcommands_serve_one_modality_only(self):
        with self.assertRaises(CR.CandidateError) as cm:
            CR.prepare(self.repo, self.genv, self.tmp(), candidate="synthetic", now=F.NOW, pipelines=self.pipes, **self.kw)
        self.assertEqual(cm.exception.code, "modality_mismatch")
        self.commit_anchor(anchor(self.keys, self.pol, sequence=3))
        self.genv = gh_env(context(git(self.repo, "rev-parse", "HEAD")))
        with self.assertRaises(CR.CandidateError) as cm:
            self.build(presence_check=lambda *a, **k: True)
        self.assertEqual(cm.exception.code, "modality_mismatch")


# ------------------------------------------------------------------------------------- workflow v2 rules
@unittest.skipIf(cw is None, "PyYAML not installed")
class WorkflowV2(unittest.TestCase):
    def findings(self, text: str, active=False) -> list[str]:
        doc = cw.yaml.safe_load(text)
        out = cw.check_active("candidate.yml", text, doc) if active else cw.check_template(
            "candidate-v2.yml", "candidate-v2.yml", text, doc, cw.allowed_pairs())
        return out + cw.check_candidate_v2("candidate.yml", doc)

    def test_01_template_passes_as_template_and_active(self):
        t = TEMPLATE_V2.read_text()
        self.assertEqual(self.findings(t), [])
        self.assertEqual(self.findings(t, active=True), [])
        code = "\n".join(line for line in t.splitlines() if not line.lstrip().startswith("#"))
        for bad in ("id-token", "download-artifact", "secrets."):
            self.assertNotIn(bad, code)

    def test_02_mutations_fire(self):
        t = TEMPLATE_V2.read_text()
        cases = {
            "C1": t.replace("on:\n  workflow_dispatch:", "on:\n  push:\n  workflow_dispatch:", 1),
            "C2": t.replace("environment: gcp-candidate-build", "environment: gcp-candidate", 1),
            "C2 ": t.replace("    needs: build\n", "", 1),
            "C3": t.replace("      actions: read\n", "      actions: write\n", 1),
            "C3 ": t.replace("    permissions:\n      contents: read\n    outputs:", "    permissions:\n      contents: read\n      actions: read\n    outputs:", 1),
            "C4": t.replace("cancel-in-progress: false", "cancel-in-progress: true", 1),
            "C5": t.replace("      - name: Rebuild", "      - uses: actions/download-artifact@0000000000000000000000000000000000000000\n      - name: Rebuild", 1),
            "C6": t.replace('run --candidate "$CANDIDATE"', 'run --candidate "${{ inputs.candidate }}"', 1),
            "C6 ": t.replace('candidate_run.py build --candidate', 'candidate_run.py run --candidate', 1),
            "C7": t.replace("      - name: Cleanup (work files)\n        if: always() && steps.pin.outcome == 'success'\n", "      - name: Cleanup (work files)\n", 1),
            "C7 ": t.replace("always() && steps.pin.outcome == 'success'", "always()", 1),  # would run unverified code after a refusal
            "C10": t.replace("tools/security/gate/producers.py\n", "tools/security/gate/producers.py || true\n", 1),
            "C10 ": t.replace('raise SystemExit("refused: verifier_divergent")', "pass", 1),
            "C10  ": t.replace("        id: pin\n", "        id: pin\n        continue-on-error: true\n", 1),
            "C10   ": t.replace("        id: pin\n", "        id: pin\n        if: false\n", 1),
            "C10    ": t.replace("    timeout-minutes: 240\n", "    timeout-minutes: 240\n    env:\n      BASH_ENV: x\n", 1),
            "C10     ": t.replace("permissions:\n  contents: read\n", "permissions:\n  contents: read\ndefaults:\n  run:\n    shell: sh {0}\n", 1),
            "C10      ": t.replace("      - name: Verify the gate", "      - name: Cleanup\n        run: /usr/bin/python3 -I tools/security/gate/candidate_run.py cleanup --out x\n      - name: Verify the gate", 1),
            "C10        ": t.replace("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/upload-artifact@" + "0" * 40, 1),
            "C10       ": t[:t.rindex("      - name: Verify the gate")] + t[t.index("      - name: Rebuild"):],
            "C9": t.replace("EXPECTED_IMAGE_ID: ${{ needs.build.outputs.image_id }}", "EXPECTED_IMAGE_ID: ${{ inputs.candidate }}", 1),
        }
        for rule, text in cases.items():
            with self.subTest(rule):
                self.assertNotEqual(text, t, rule)
                self.assertTrue(any(f" {rule.strip()} " in f for f in self.findings(text)), (rule, self.findings(text)))

    def test_03_active_copy_must_equal_a_reviewed_template(self):
        d = Path(tempfile.mkdtemp(prefix="pdr-wf2-"))
        self.addCleanup(shutil.rmtree, d, True)
        p = d / "candidate.yml"
        p.write_bytes(TEMPLATE_V2.read_bytes())
        with mock.patch.object(cw, "ROOT", d):
            self.assertEqual(cw.check_file(p, True, cw.allowed_pairs()), [])
            p.write_bytes(TEMPLATE_V2.read_bytes() + b"# drift\n")
            self.assertTrue(any(" C8 " in f for f in cw.check_file(p, True, cw.allowed_pairs())))


if __name__ == "__main__":
    unittest.main()

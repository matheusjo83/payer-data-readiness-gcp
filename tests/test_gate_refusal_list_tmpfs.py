"""Refusal list of SG1 and temporary area of the approved container (gate 1.12.0, doc 86). pdr: security-relevant

The list must never change, replace or hide a decision, never authorize anything and never carry hostile text into a public
log. The temporary area must stay exactly as reviewed, with every other isolation option in place. Offline: no Docker, no
registry; the last class asks the kernel itself, in a private namespace, what the mount options do.
"""

from __future__ import annotations

import copy
import io
import json
import re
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
import test_gate_pin as GP  # noqa: E402
import test_security_gate_b2 as B2  # noqa: E402
import test_security_gate_r0 as R0  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import sg1_inspect as SG1  # noqa: E402
from tools.security.gate import sg5_preexec as SG5  # noqa: E402

M = F.match
DRIVER = "tools/security/gate/candidate_run.py"


def fixture(case: unittest.TestCase, cls):
    """The prepared state of another test class, without running its tests again."""
    fx = cls("setUp")
    fx.setUp()
    case.addCleanup(fx.doCleanups)
    case.addCleanup(fx.tearDown)
    return fx


def conv(*matches, **kw):
    return F.run_sg1(conventional=F.scan(*matches), **kw)[0]


def listed(res) -> list[tuple]:
    return [(f["id"], f["package"], tuple(f["reasons"])) for f in res["evidence"]["refusal_list"]["findings"]]


def without_list(res) -> dict:
    out = copy.deepcopy(res)
    out["evidence"].pop("refusal_list", None)
    return out


# ------------------------------------------------------------------------------------------------ content
class Content(unittest.TestCase):
    def test_01_a_pass_has_no_refusal_list_and_does_not_run_its_code(self):
        with mock.patch.object(SG1, "_refused_rows", side_effect=AssertionError("called")):
            a, _ = F.run_sg1()
        b, _ = F.run_sg1()
        self.assertEqual(a["status"], "pass")
        self.assertEqual(a, b)
        self.assertNotIn("refusal_list", b["evidence"])

    def test_02_each_reason_names_its_findings(self):
        r = conv(M("CVE-2026-0003", "b", "1", "High"), M("CVE-2026-0002", "a", "1", "Critical"), M("CVE-2026-0001", "z", "1", "Medium", kev=True),
                 M("CVE-2026-0004", "c", "1", "Unknown"), M("CVE-2026-0005", "d", "1", "Medium"))
        self.assertEqual(listed(r), [("CVE-2026-0001", "z", ("kev_present",)), ("CVE-2026-0002", "a", ("critical_present",)),
                                     ("CVE-2026-0003", "b", ("high_not_evaluated",)), ("CVE-2026-0004", "c", ("unknown_severity_not_evaluated",))])
        ls = r["evidence"]["refusal_list"]
        self.assertEqual((ls["schema"], ls["authorizes"], ls["total"], ls["shown"]), (SG1.LIST_SCHEMA, False, 4, 4))
        self.assertEqual([f["exploited"] for f in ls["findings"]], [True, False, False, False])

    def test_03_one_entry_with_every_reason_when_both_scans_report_it(self):
        x = M("CVE-2026-0001", "libsynth", "1.0", "Critical", kev=True)
        r, _ = F.run_sg1(compiled=F.scan(x), conventional=F.scan(x))
        self.assertEqual(listed(r), [("CVE-2026-0001", "libsynth", ("critical_present", "kev_present"))])

    def test_04_a_triaged_high_is_not_listed_even_when_another_package_has_the_same_id(self):
        r = conv(M("CVE-2026-0003", "a", "1", "High"), M("CVE-2026-0003", "b", "1", "High"), triage={"CVE-2026-0003|a": {}})
        self.assertEqual(listed(r), [("CVE-2026-0003", "b", ("high_not_evaluated",))])

    def test_05_supplementary_findings(self):
        comp = {"name": "croaring", "version": "4.3.1"}
        rows = SG1._refused_rows([], block={"Critical"}, untriaged=[], unknown=[], accepted=[], scans=[], supplementary=[
            ("critical_present", "opt/x.so::croaring: OSV-2026-12", comp), ("high_present_supplementary", "opt/x.so::croaring: GHSA-aaaa-bbbb-cccc", comp),
            ("supplementary_outdated", "opt/x.so::croaring", comp)])
        got = SG1.refusal_list(rows)["findings"]
        self.assertEqual([(f["id"], f["package"], f["version"], f["severity"]) for f in got],
                         [("OSV-2026-12", "croaring", "4.3.1", "Critical"), ("GHSA-aaaa-bbbb-cccc", "croaring", "4.3.1", "High")])

    def test_06_a_refusal_without_findings_says_zero(self):
        r, _ = F.run_sg1(compiled_exit=1)
        self.assertEqual(r["status"], "block")
        self.assertEqual((r["evidence"]["refusal_list"]["total"], r["evidence"]["refusal_list"]["findings"]), (0, []))

    def test_07_bounded_with_the_most_serious_first_and_the_real_total(self):
        many = [M(f"CVE-2026-{i:04d}", f"p{i}", "1", "High") for i in range(500)]
        r = conv(*many, M("CVE-2026-9998", "zz", "1", "Critical"), M("CVE-2026-9999", "zz", "1", "Low", kev=True))
        ls = r["evidence"]["refusal_list"]
        self.assertEqual((ls["total"], ls["shown"], len(ls["findings"])), (502, 200, 200))
        self.assertEqual([f["id"] for f in ls["findings"][:2]], ["CVE-2026-9999", "CVE-2026-9998"])
        lines = BP.refusal_lines(r, {})
        self.assertEqual(len(lines), 201 + len(r["reasons"]))
        self.assertIn("findings=502 shown=200", lines[0])


# ------------------------------------------------------------------------------------------------ decision
class DecisionUnchanged(unittest.TestCase):
    CASES = {"critical": [M("CVE-2026-0001", "a", "1", "Critical")], "kev": [M("CVE-2026-0002", "a", "1", "Low", kev=True)],
             "high": [M("CVE-2026-0003", "a", "1", "High")], "unknown": [M("CVE-2026-0004", "a", "1", "Unknown")],
             "all": [M("CVE-2026-0001", "a", "1", "Critical"), M("CVE-2026-0002", "a", "1", "Low", kev=True),
                     M("CVE-2026-0003", "a", "1", "High"), M("CVE-2026-0004", "a", "1", "Unknown")]}

    def test_01_same_result_with_the_list_broken_in_any_way(self):
        def grow(rows):
            rows.clear()
            return {"authorizes": True, "status": "pass"}
        for name, ms in self.CASES.items():
            good = conv(*ms)
            self.assertEqual(good["status"], "block")
            for kw in ({"side_effect": RuntimeError("x")}, {"side_effect": RecursionError()}, {"side_effect": MemoryError()},
                       {"side_effect": grow}, {"return_value": None}):
                for fn in ("refusal_list", "_refused_rows"):
                    with self.subTest(name, fn=fn, kw=str(kw)), mock.patch.object(SG1, fn, **kw):
                        self.assertEqual(without_list(conv(*ms)), without_list(good))

    def test_02_rule_a_every_critical_and_exploited_blocks_whatever_the_triage_says(self):
        for sev, kev, code in (("Critical", False, "critical_present"), ("Critical", True, "kev_present"), ("Low", True, "kev_present")):
            for t in ({}, {"CVE-2026-0001|a": {"status": "not affected", "relevant": False}}, {"CVE-2026-0001": {"case": 3}}):
                r = conv(M("CVE-2026-0001", "a", "1", sev, kev=kev), triage=t)
                self.assertEqual(r["status"], "block")
                self.assertIn(code, {x["code"] for x in r["reasons"]})

    def test_03_nothing_in_the_gate_reads_the_list_to_decide(self):
        users = [p.name for p in sorted((ROOT / "tools/security").rglob("*.py")) if "refusal_list" in p.read_text()]
        self.assertEqual(users, ["build_pipeline.py", "sg1_inspect.py"])
        src = (ROOT / "tools/security/gate/sg1_inspect.py").read_text()
        body = src[src.index('@fail_closed("SG1")'):src.index("def subject_binding")]
        self.assertGreater(body.index('evidence"]["refusal_list'), body.index('res = result("SG1"'))
        self.assertTrue(body.rstrip().endswith("return res"))


# ------------------------------------------------------------------------------------------------ hostile text
class HostileText(unittest.TestCase):
    BAD = ["", "a b", "x\ny", "x\r\n::error::fake", "::set-output name=a::b", "a::b", "##[error]x", "x##[command]y", "\x1b[31mred", "a\u202eb",
           "caf\u00e9", "pass | critical", "$(id)", "`id`", "<script>", "../../etc", "-rf", "a" * 400, "https://u:p@h/x?t=1", None, 7, ["a"], {"a": 1}]

    def rows(self):
        return [("critical_present", False, "Critical", *k) for v in self.BAD for k in ((v, "pkg", "1"), ("CVE-2026-0001", v, "1"), ("CVE-2026-0001", "pkg", v))]

    def test_01_invalid_fields_are_replaced_whole_and_still_counted(self):
        ls = SG1.refusal_list(self.rows())
        self.assertEqual(ls["total"], len(self.rows()))
        for f in ls["findings"]:
            self.assertEqual([f["id"], f["package"], f["version"]].count(SG1.INVALID), 1, f)

    def test_02_nothing_hostile_reaches_a_line(self):
        res = {"evidence": {"refusal_list": SG1.refusal_list(self.rows())}}
        lines = BP.refusal_lines(res, {})
        self.assertEqual(len(lines), len(self.rows()) + 1)
        for ln in lines:
            self.assertRegex(ln, r"\Asg1-refusal: [ -~]{1,600}\Z")
            for bad in ("::", "##[", "script", "$(", "`", "etc", "u:p"):
                self.assertNotIn(bad, ln)

    def test_03_real_identifiers_and_names_are_kept(self):
        for i, p, v in (("CVE-2026-111497", "libbrotli1", "1.1.0-2+b7"), ("GHSA-pc63-qcmh-9cmg", "org.springframework:spring-webmvc", "6.2.19"),
                        ("ELSA-2026:1234", "@scope/pkg", "1:3.0.7-28.el9~rc1"), ("GO-2026-1234", "github.com/a/b", "v1.2.3+incompatible"),
                        ("DSA-6582-1", "libstdc++6", "12.2.0-14"), ("PYSEC-2026-9", "ruamel.yaml.clib", "0.2.8")):
            f = SG1.refusal_list([("critical_present", False, "Critical", i, p, v)])["findings"][0]
            self.assertEqual((f["id"], f["package"], f["version"]), (i, p, v))

    def test_04_unknown_severity_text_or_code_is_never_shown_as_given(self):
        f = SG1.refusal_list([("pass\n::x::", False, "Fine", "CVE-2026-0001", "p", "1")])["findings"][0]
        self.assertEqual((f["reasons"], f["severity"]), ([SG1.INVALID], "Unknown"))

    def test_05_a_secret_of_the_environment_is_not_printed(self):
        secret = "s3cretvalue0123456789"
        lines = BP.refusal_lines(conv(M("CVE-2026-0001", secret, "1", "Critical")), {"GH_TOKEN": secret})
        self.assertNotIn(secret, "\n".join(lines))
        self.assertEqual(len(lines), 2 + 1)  # the header, the finding and the reason
        self.assertIn("CVE-2026-0001", lines[1])  # replaced in place: the rest of the line stays useful

    def test_06_a_line_the_sanitizer_still_doubts_is_withheld(self):
        r = conv(M("CVE-2026-0001", "a", "1", "Critical"))
        with mock.patch.object(BP.ES.EvidenceSanitizer, "findings_text", return_value=["x"]):
            self.assertEqual(BP.refusal_lines(r, {})[1], "sg1-refusal: withheld by the sanitizer")
        for marker in ("::stop-commands::x", "##[error]x", "\nx", "\x1b[2J", "x" * 700):
            with self.subTest(marker[:20]), mock.patch.object(BP.ES.EvidenceSanitizer, "text", side_effect=lambda s, m=marker: f"{s} {m}"):
                self.assertEqual(BP.refusal_lines(r, {})[1], "sg1-refusal: withheld by the sanitizer")


# ------------------------------------------------------------------------------------------------ pipeline
class InThePipeline(unittest.TestCase):
    def setUp(self):
        self.fx = fixture(self, R0.Pipeline)

    def refuse(self, *matches, err=None):
        err = io.StringIO() if err is None else err
        with mock.patch.object(sys, "stderr", err), self.assertRaises(BP.PipelineError) as cm:
            self.fx.run_bp(R0.FakeTools(scan=F.scan(*matches)))
        return cm.exception, err

    CRIT = M("CVE-2026-0001", "libsynth", "1.0", "Critical")

    def test_01_refused_with_the_list_after_the_decision(self):
        real, order = SG1.check, []

        def check(*a, **kw):
            r = real(*a, **kw)
            order.append(("decided", r["status"]))
            return r

        with mock.patch.object(SG1, "check", check), \
                mock.patch.object(BP, "print_refusal", side_effect=lambda *a: order.append(("list", a[0]["status"]))):
            self.refuse(self.CRIT)
        self.assertEqual(order, [("decided", "block"), ("list", "block")])
        e, err = self.refuse(self.CRIT)
        self.assertEqual(e.code, "stage_refused")
        self.assertIn("critical_present: 1 unique", str(e))
        self.assertIn("sg1-refusal: critical_present | CVE-2026-0001 | libsynth | 1.0 | Critical | not listed as exploited\n", err.getvalue())

    def test_02_a_pass_prints_its_findings_and_never_a_refusal(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            made, _ = self.fx.run_bp()
        self.assertTrue(made["record"])
        self.assertEqual(err.getvalue(), "sg1-findings: pdr.sg1-findings-list/1.0 authorizes=false findings=0 shown=0\n")
        self.assertNotIn(b"refusal_list", b"".join(x for v in made["evidence"]["stages"].values() for x in v))

    def test_03_no_failure_of_the_list_changes_the_refusal(self):
        want = str(self.refuse(self.CRIT)[0])

        class Broken(io.StringIO):
            def write(self, _):
                raise BrokenPipeError
        closed = io.StringIO()
        closed.close()
        for err in (Broken(), closed):
            self.assertEqual(str(self.refuse(self.CRIT, err=err)[0]), want)
        for target, name in ((BP, "refusal_lines"), (BP, "_LOG_LINE"), (SG1, "refusal_list"), (SG1, "_refused_rows")):
            with self.subTest(name), mock.patch.object(target, name, side_effect=ValueError("x")) if name != "_LOG_LINE" else \
                    mock.patch.object(target, name, None):
                e, err = self.refuse(self.CRIT)
                self.assertEqual((e.code, str(e)), ("stage_refused", want))
                self.assertIn("list unavailable; the refusal below stands", err.getvalue())

    def test_04_an_altered_list_is_not_printed_and_still_refuses(self):
        real = SG1.check
        for change in ({"authorizes": True}, {"authorizes": 0}, {"schema": "x"}):
            def check(*a, change=change, **kw):
                r = real(*a, **kw)
                r["evidence"]["refusal_list"].update(change)
                return r
            with self.subTest(change), mock.patch.object(SG1, "check", check):
                e, err = self.refuse(self.CRIT)
                self.assertEqual(e.code, "stage_refused")
                self.assertEqual(err.getvalue(), "sg1-refusal: list unavailable; the refusal below stands\n"
                                                 "sg1-refusal: reason | critical_present | 1 unique\n")

    def test_05_a_refused_build_publishes_no_record_and_no_output(self):
        fx = fixture(self, B2.DriverB2)
        res = conv(self.CRIT)

        def pipe(*a):
            BP.print_refusal(res, {})
            BP._stage(res)
        fx.pipes = {"synthetic": pipe}
        out = fx.tmp() / "gh_output"
        with mock.patch.object(sys, "stderr", io.StringIO()), self.assertRaises(CR.CandidateError) as cm:
            CR.build(fx.repo, dict(fx.genv, GITHUB_OUTPUT=str(out)), fx.out / "b", candidate="synthetic", pipelines=fx.pipes, **fx.kw)
        self.assertEqual(cm.exception.code, "stage_refused")
        self.assertFalse(out.exists())
        self.assertEqual([p for p in (fx.out / "b").rglob("*") if p.is_file() and "review" in p.parts], [])


class NotEvidence(unittest.TestCase):
    """SG4 against the list, and against a stage record changed to carry or lose it."""

    def setUp(self):
        self.fx = fixture(self, B2.SG4Modality)

    def sg4(self, sg1: bytes, *, declared: bool) -> set:
        """`declared`: the record is rebuilt to name these bytes, as a forger who controls the record would do."""
        ev = copy.deepcopy(self.fx.ev)
        ev["stages"]["SG1"] = [sg1]
        rec = S.record(self.fx.pol, ev, principal=EA.PRINCIPAL) if declared else self.fx.rec
        with mock.patch.object(self.fx, "ev", ev):
            return B2.codes(self.fx.sg4(rec=rec))

    def test_01_the_list_is_never_a_stage_record(self):
        self.assertEqual(self.fx.sg4()["status"], "pass")
        ls = conv(M("CVE-2026-0001", "a", "1", "Critical"))["evidence"]["refusal_list"]
        for forged in (ls, dict(ls, authorizes=True), dict(ls, authorizes=True, stage="SG1", status="pass", reasons=[])):
            data = SG1.canonical(forged)
            self.assertIn("stage_record_mismatch", self.sg4(data, declared=False))
            self.assertTrue(self.sg4(data, declared=True) & {"stage_record_mismatch", "stage_not_passed", "stage_policy_mismatch"})

    def test_02_a_blocked_result_does_not_pass_with_or_without_its_list(self):
        good = json.loads(self.fx.ev["stages"]["SG1"][0])
        blocked = dict(good, status="block", reasons=[{"code": "critical_present", "detail": "1 unique"}])
        for r in (blocked, dict(blocked, evidence=dict(good["evidence"], refusal_list=None)), dict(blocked, status="pass"), dict(blocked, reasons=[])):
            self.assertIn("stage_not_passed", self.sg4(SG1.canonical(r), declared=True))
            self.assertIn("stage_record_mismatch", self.sg4(SG1.canonical(r), declared=False))

    def test_03_a_passing_record_with_a_list_added_is_an_altered_record(self):
        good = json.loads(self.fx.ev["stages"]["SG1"][0])
        good["evidence"]["refusal_list"] = SG1.refusal_list([])
        self.assertEqual(self.sg4(SG1.canonical(good), declared=False), {"stage_record_mismatch"})


# ------------------------------------------------------------------------------------------------ container
class Container(unittest.TestCase):
    TMPFS = "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001"
    FLAGS = ["--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=512", "--memory=4g",
             "--memory-swap=4g", "--user=10001:10001", TMPFS, "--no-healthcheck"]

    def test_01_the_whole_command_is_exactly_the_reviewed_one(self):
        """Equality, not presence: an added `--volume`, `--privileged` or second `--user` fails here."""
        fx = fixture(self, B2.DriverB2)
        res, d = fx.run_([B2.entry(B2.ok_comment())])
        want = ["docker", "run", "--pull=never", "--platform", "linux/amd64", "--name", "pdr-candidate-1001-1", *self.FLAGS, S.ID]
        self.assertEqual(d.calls[-1], want)
        self.assertEqual(res["argv"], want)

    def test_02_one_constant_serves_both_modalities(self):
        self.assertEqual(CR.CONTAINER_FLAGS, self.FLAGS)
        src = (ROOT / DRIVER).read_text()
        self.assertEqual(src.count('"docker", "run"'), 2)
        self.assertEqual(src.count('["docker", "run", "--name", name, *CONTAINER_FLAGS], []'), 2)

    def test_03_owner_of_the_area_is_the_user_of_the_process_and_not_root(self):
        opts = self.TMPFS.split(":", 1)[1].split(",")
        uid, gid = (next(o for o in opts if o.startswith(k)).split("=")[1] for k in ("uid=", "gid="))
        self.assertIn(f"--user={uid}:{gid}", CR.CONTAINER_FLAGS)
        self.assertNotIn("0", (uid, gid))
        self.assertEqual(len(opts), len({o.split("=")[0] for o in opts}))  # a repeated option would let the last one win

    def test_04_the_gate_refuses_a_driver_with_any_relaxation(self):
        """The workflow's own first step, on a copy of the gate, for each way of widening the container."""
        t = fixture(self, GP.Tree)
        good = (t.root / DRIVER).read_text()
        for old, new in ((",noexec", ",exec"), (",noexec", ""), (",nosuid", ""), (",nodev", ""), ("size=64m", "size=4g"), (",size=64m", ""),
                         ("mode=0700", "mode=1777"), ("--user=10001:10001", "--user=0:0"), ('"--read-only", ', ""), ('"--network=none", ', ""),
                         ("--network=none", "--network=host"), ('"--cap-drop=ALL", ', ""), ('"--rm"', '"--rm", "--privileged"'),
                         ('"--rm"', '"--rm", "--volume=/:/host"'), ("no-new-privileges\",", "seccomp=unconfined\","), ("--tmpfs=/tmp:", "--tmpfs=/:")):
            with self.subTest(old, new=new):
                a = good.index("CONTAINER_FLAGS = [")
                bad = good[:a] + good[a:].replace(old, new, 1)
                self.assertNotEqual(bad, good)
                t.write(DRIVER, bad.encode())
                t.refused("producer_divergent", DRIVER)
        t.write(DRIVER, good.encode())
        self.assertEqual(t.step()[0], 0)

    def test_05_nothing_of_the_candidate_can_add_an_option(self):
        with self.assertRaises(BP.PipelineError):
            BP.parse_spec(json.dumps(dict(R0.spec(), container_flags=["--privileged"])).encode(), "synthetic")
        image = SG5.ApprovedImage(S.ID, "linux/amd64", S.MANIFEST, "x")
        self.assertEqual(SG5.run_argv(image, ["docker", "run", *self.FLAGS], [])[-len(self.FLAGS) - 1:], [*self.FLAGS, S.ID])


def _namespace() -> bool:
    try:
        return subprocess.run(["unshare", "-Urm", "mount", "-t", "tmpfs", "tmpfs", "/mnt"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@unittest.skipUnless(_namespace(), "no unprivileged mount namespace on this host")
class Kernel(unittest.TestCase):
    """The committed options, given to the kernel in a private namespace. Only uid and gid change: a namespace of one user
    knows no other. It shows what the options do, not that Docker applies them; that is for the first authorized run."""

    def sh(self, script: str) -> subprocess.CompletedProcess:
        opts = next(f for f in CR.CONTAINER_FLAGS if f.startswith("--tmpfs=/tmp:")).split(":", 1)[1]
        opts = re.sub(r"(uid|gid)=10001", r"\1=0", opts)
        with tempfile.TemporaryDirectory() as d:
            return subprocess.run(["unshare", "-Urm", "bash", "-c", f'set -e; mount -t tmpfs -o "$1" tmpfs "$2"; cd "$2"; {script}', "x", opts, d],
                                  capture_output=True, text=True, timeout=60)

    def test_01_a_program_there_does_not_run(self):
        r = self.sh("cp /bin/true p; chmod 0755 p; ./p && echo RAN || echo refused")
        self.assertEqual(r.stdout, "refused\n", r.stderr)
        self.assertIn("Permission denied", r.stderr)

    def test_02_size_is_a_limit(self):
        r = self.sh("head -c 60000000 /dev/zero > a; echo fits; head -c 10000000 /dev/zero > b 2>/dev/null && echo MORE || echo full")
        self.assertEqual(r.stdout, "fits\nfull\n", r.stderr)

    def test_03_options_and_mode_in_force(self):
        r = self.sh('grep " $(pwd -P) " /proc/self/mounts | cut -d" " -f4; stat -c %a .')
        opts, mode = r.stdout.split()
        self.assertTrue({"rw", "nosuid", "nodev", "noexec", "size=65536k"} <= set(opts.split(",")), opts)
        self.assertEqual(mode, "700")


if __name__ == "__main__":
    unittest.main()

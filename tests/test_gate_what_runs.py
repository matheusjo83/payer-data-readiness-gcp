"""What the person who approves is shown about the image (gate 1.15.0, doc 97, N3). pdr: security-relevant

The question of every case: could the image run something, or carry a secret, that the approval text does not say?
Synthetic archives only; no Docker, no container.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import test_security_gate_b2 as B2  # noqa: E402
import test_security_gate_r0 as R0  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402
from tools.security.gate.contract import canonical  # noqa: E402

LAYER = F.layer([("etc", "dir", None)])
TOP = '{"architecture":"amd64","os":"linux","config":%s,"rootfs":{"type":"layers","diff_ids":@IDS@}}'
SECOND = 10 ** 9


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.archive = Path(d.name) / "i.tar"

    def raw(self, config: str) -> dict:
        self.iid = F.image_archive(self.archive, [LAYER], raw_config=TOP % config)
        return SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=self.iid, expected_binaries={})

    def sg3(self, **c) -> dict:
        return self.raw(json.dumps({"User": "10001", "Cmd": ["/app"], **c}))

    def shown(self, r: dict, secrets=()) -> str:
        return SG3.review_text(canonical(r), image_id=self.iid, config_digest=self.iid, secrets=list(secrets))

    def passes(self, **c) -> str:
        r = self.sg3(**c)
        self.assertEqual(r["status"], "pass", r["reasons"])
        return self.shown(r)

    def refused(self, r: dict, *codes) -> None:
        self.assertEqual((r["status"], B2.codes(r)), ("block", set(codes)), r["reasons"])
        if codes != ("archive_invalid",):
            self.assertIsNone(r["evidence"]["runs"])


class Shown(Base):
    def test_01_everything_docker_would_run(self):
        t = self.passes(Entrypoint=["/usr/bin/python", "-I"], Cmd=["/opt/x.py", "a b"], Env=["PATH=/usr/bin:/bin", "EMPTY=", "LANG=C.UTF-8", "APP_MODE=visible"], WorkingDir="/srv",
                        StopSignal="SIGINT", StopTimeout=7, Shell=["/bin/bash", "-c"],
                        Healthcheck={"Test": ["CMD-SHELL", "/bin/check || exit 1"], "Interval": 30 * SECOND, "Timeout": SECOND, "Retries": 3})
        for line in ('Entry point: ["/usr/bin/python", "-I"]', 'Command: ["/opt/x.py", "a b"]',
                     'Runs: ["/usr/bin/python", "-I", "/opt/x.py", "a b"]  in "/srv"', 'User: 10001:10001, fixed by the gate; the image declares "10001"',
                     'Health check: DISABLED by the gate (--no-healthcheck). The image declares: ["CMD-SHELL", "/bin/check || exit 1"]  Interval=30000000000  '
                     'Timeout=1000000000  StartPeriod=0  StartInterval=0  Retries=3  (times in ns, 0 is Docker\'s default)',
                     'Shell: ["/bin/bash", "-c"]  Stop signal: SIGINT  Stop timeout: 7',
                     "Variables of the image: 4", '  PATH = "/usr/bin:/bin"', "  EMPTY = hidden: not classified as safe to show", '  LANG = "C.UTF-8"',
                     "  APP_MODE = hidden: not classified as safe to show"):
            self.assertIn(line + "\n", t)
        self.assertNotIn("visible", t)
        self.assertIn(f"Image ID: {self.iid}  Config: {self.iid}  SG3 result: ", t)

    def test_02_nothing_declared_is_said_too(self):
        for c in ({}, {"Env": None, "Entrypoint": None, "Healthcheck": None, "WorkingDir": "", "StopSignal": "", "Shell": None, "StopTimeout": None}, {"Env": [], "Healthcheck": {}},
                  {"Healthcheck": {"Test": ["NONE"]}}, {"Healthcheck": {"Test": [], "Interval": 0}}):
            t = self.passes(**c)
            for line in ("Entry point: []", 'Runs: ["/app"]  in "/"', "Health check: none declared", "Variables of the image: 0",
                         "Shell: default  Stop signal: default  Stop timeout: default"):
                self.assertIn(line + "\n", t)

    def test_03_variables_that_change_the_code(self):
        """Marked when the value is a known one; refused when nobody could see it."""
        t = self.passes(Env=["SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt", "PYTHONUNBUFFERED=1", "PATH=/usr/bin", "ENVIRONMENT=a", "OLD_LD_X=1", "PYTHON_VERSION=3.12.12"])
        self.assertEqual([x.split()[0] for x in t.splitlines() if "<- ATTENTION" in x], ["SSL_CERT_FILE", "PYTHONUNBUFFERED"])
        for x in ("LD_PRELOAD=/x.so", "LD_PRELOAD=", "LD_LIBRARY_PATH=/x", "PYTHONPATH=/x", "PYTHONSTARTUP=/x", "PYTHONUNBUFFERED=/x", "BASH_ENV=/x", "ENV=/x", "GLIBC_TUNABLES=a", "NODE_OPTIONS=-r x",
                  "SSL_CERT_FILE=/x.pem", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n", "OPENSSL_CONF=/x", "GCONV_PATH=/x", "PERL5LIB=/x", "PATH=", "PATH=.", "PATH=/usr/bin:", "PATH=:/usr/bin", "PATH=bin:/usr/bin",
                  "PATH=/usr/bin:/tmp/../x", "PATH=/usr/bin\n"):
            with self.subTest(x):
                r = self.sg3(Env=["A=1", x])
                self.refused(r, "config_not_showable")
                self.assertTrue(r["reasons"][0]["detail"].startswith("variable 2 of 2: "))

    def test_04_real_public_images_are_not_refused(self):
        """Variables as the public Python and Red Hat images declare them, and the probe's base (doc 90)."""
        for env, ep, cmd in ((["PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "GPG_KEY=" + "7169605F62C751356D05" * 2, "PYTHON_VERSION=3.12.12",
                               "PYTHON_SHA256=" + "fb85a13414b028c49ba18bbd523c2d055a30b56b18b92ce454ea2c51edc656c4"], None, ["python3"]),
                             (["container=oci", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"], None, ["/bin/bash"]),
                             (["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"],
                              ["/usr/bin/python", "-I", "/opt/probe/probe.py"], None), (["PATH=/home" + "/app/bin:/usr/bin", "TZ=UTC"], None, ["/bin/x"])):
            t = self.passes(Env=env, Entrypoint=ep, Cmd=cmd)
            for name, _, value in (x.partition("=") for x in env):
                self.assertIn(f"  {name} = " + ("hidden: " if name in ("GPG_KEY", "PYTHON_SHA256") else json.dumps(value)), t)

    def test_05_exact_and_unable_to_speak_to_a_log_or_page(self):
        hostile = ["::error::x", "##[error]x", "a\n::set-output name=x::y", "\x1b[31mred", "</pre><b>`x`&", "caf\u00e9 \u202egnp.exe\u2028", "\x7f\x01", '"\\', ":::::", "\ud800"]
        t = self.passes(Entrypoint=["/app", *hostile], Env=[f"V{i}={x}" for i, x in enumerate(hostile)], Healthcheck={"Test": ["CMD", *hostile]})
        self.assertRegex(t, r"\A[ -~\n]+\Z")
        for bad in ("::", "##[", "<b", "</", "`", "&", "V1 = \""):
            self.assertNotIn(bad, t)
        lines = t.splitlines()
        self.assertEqual(json.loads(next(x for x in lines if x.startswith("Entry point: "))[13:]), ["/app", *hostile])
        self.assertEqual([x for x in lines if x.startswith("  V")], [f"  V{i} = hidden: not classified as safe to show" for i in range(len(hostile))])
        self.assertEqual(len([x for x in lines if x.startswith("Health check: ")]), 1)


class Ambiguous(Base):
    def test_01_a_key_in_another_spelling_repeated_or_unknown(self):
        ok = '"User":"10001","Cmd":["/app"]'
        for extra in ('"cmd":["/evil"]', '"Cmd":["/evil"]', '"CMD":null', '"env":["LD_PRELOAD=/x"]', '"Env":[],"Env":["A=1"]', '"entrypoint":["/evil"]', '"ENTRYPOINT":[]',
                      '"healthcheck":{"Test":["CMD","/evil"]}', '"HealthChec\u212a":null', '"workingdir":"/x"', '"\u017fhell":["/x"]', '"stopsignal":"SIGKILL"', '"onbuild":["RUN x"]',
                      '"Healthcheck":{"Test":["NONE"],"test":["CMD","/evil"]}', '"Healthcheck":{"Test":["NONE"],"Test":["CMD","/evil"]}', '"Healthcheck":{"Test":["NONE"],"Run":"x"}',
                      '"Healthcheck":[]', '"Healthcheck":"/evil"', '"Healthcheck":false', '"PreStart":["/evil"]', '"":1'):
            with self.subTest(ascii(extra)):
                self.refused(self.raw("{%s,%s}" % (ok, extra)), "archive_invalid")
                self.refused(self.raw("{%s,%s}" % (extra, ok)), "archive_invalid")

    def test_02_every_field_docker_has_is_known(self):
        t = self.passes(Hostname="", Domainname="", AttachStdin=False, AttachStdout=False, AttachStderr=False, Tty=False, OpenStdin=False, StdinOnce=False, Image="", OnBuild=None,
                        Labels={"a": "b"}, ExposedPorts={"80/tcp": {}}, ArgsEscaped=True)
        self.assertIn('Runs: ["/app"]', t)

    def test_03_types_docker_reads_differently(self):
        for key in ("Entrypoint", "Cmd", "Shell", "Env"):
            for v in ("/app", "", 0, 1, True, False, {}, {"0": "/app"}, [1], [None], [["/app"]], ["/app", None], ["/a\0b"]):
                with self.subTest((key, repr(v))):
                    self.refused(self.sg3(**{key: v}), "config_ambiguous")
        for key in ("Entrypoint", "Cmd", "Shell"):
            for v in ([""], [" "], ["", "/app"]):
                self.refused(self.sg3(**{key: v}), "config_ambiguous")
        for key, bad in (("WorkingDir", ("srv", "./x", 1, [], ["/x"], False)), ("StopSignal", (9, "sigterm", "SIG KILL", "::x::", "0", [], "SIGTERM\n", False)),
                         ("StopTimeout", (-1, "5", 1.5, True, []))):
            for v in bad:
                with self.subTest((key, repr(v))):
                    self.refused(self.sg3(**{key: v}), "config_ambiguous")

    def test_04_variables(self):
        for env in (["PATH"], ["=x"], [""], ["A B=1"], ["A\n=1"], ["A\u00e9=1"], ["1A=1"], ["A::B=1"], ["A" * 65 + "=1"], ["A=1", "A=2"], ["A=1", "A=1"], ["LANG=C", "B=1", "LANG=POSIX"]):
            with self.subTest(ascii(env)):
                self.refused(self.sg3(Env=env), "config_ambiguous")
        self.passes(Env=["http_proxy=a", "HTTP_PROXY=b", "X=a=b=c"])  # two names on Linux; only the first `=` separates

    def test_05_health_check(self):
        for h in ({"Test": ["CMD"]}, {"Test": ["CMD", ""]}, {"Test": ["CMD-SHELL"]}, {"Test": ["CMD-SHELL", ""]}, {"Test": ["CMD-SHELL", "a", "b"]}, {"Test": ["/evil"]},
                  {"Test": ["cmd", "/evil"]}, {"Test": ["NONE", "/evil"]}, {"Test": "/evil"}, {"Test": [""]}, {"Interval": 5}, {"Test": [], "Retries": 1}, {"Test": ["CMD", "/x"], "Interval": -1},
                  {"Test": ["CMD", "/x"], "Interval": "30s"}, {"Test": ["CMD", "/x"], "Retries": True}, {"Test": ["CMD", "/x"], "Retries": False}, {"Test": ["CMD", "/x"], "Timeout": 1.0}):
            with self.subTest(repr(h)):
                self.refused(self.sg3(Healthcheck=h), "config_ambiguous")

    def test_06_no_command_at_all(self):
        for c in ('{"User":"10001"}', '{"User":"10001","Cmd":[],"Entrypoint":null}', '{"User":"10001","Healthcheck":{"Test":["CMD","/x"]}}'):
            self.refused(self.raw(c), "command_absent")

    def test_07_all_problems_are_reported_and_no_text_of_the_image(self):
        r = self.sg3(Cmd="evilcmd", Env=["evilvar"], StopSignal="evilsignal", WorkingDir="evilfolder")
        self.assertEqual([x["code"] for x in r["reasons"]], ["config_ambiguous"] * 4)
        self.assertNotIn("evil", json.dumps(r["reasons"]))


class Insufficient(Base):
    """What does not fit is refused, never cut."""

    def test_01_limits(self):
        n, m = SG3.MAX_ITEMS, SG3.MAX_TEXT
        for ok, c in ((True, {"Env": [f"V{i}=x" for i in range(n)]}), (False, {"Env": [f"V{i}=x" for i in range(n + 1)]}),
                      (True, {"Cmd": ["/a"] * n}), (False, {"Cmd": ["/a"] * (n + 1)}), (False, {"Entrypoint": ["/a"] * (n + 1)}),
                      (True, {"Env": ["A=" + "x y" * ((m - 2) // 3)]}), (False, {"Env": ["A=" + "x y" * (m // 3)]}), (False, {"WorkingDir": "/" + "x" * m}),
                      (False, {"Cmd": ["x y" * 300] * 20}), (False, {"Cmd": ["\u00e9 " * 200] * 14}),
                      (False, {"Healthcheck": {"Test": ["CMD-SHELL", "x" * (m + 1)]}})):
            with self.subTest(str(c)[:60]):
                r = self.sg3(**c)
                if ok:
                    self.assertEqual(r["status"], "pass", r["reasons"])
                    self.assertNotIn("not shown", self.shown(r))
                else:
                    self.refused(r, "config_not_showable")

    def test_02_an_enormous_configuration(self):
        self.refused(self.sg3(Labels={"a": "x" * SG3.MAX_CONFIG}), "archive_invalid")
        self.assertEqual(self.sg3(Labels={"a": "x" * 10000})["status"], "pass")

    def test_03_hostile_values_do_not_hold_the_gate(self):
        import time
        t = time.monotonic()
        self.assertEqual(self.sg3(Env=[f"V{i}=" + "a-" * 450 for i in range(16)])["status"], "pass")
        self.sg3(Env=[f"V{i}=" + "a-" * 495 for i in range(64)])
        self.assertLess(time.monotonic() - t, 20)


class Secrets(Base):
    GH = "ghp_" + "A1b2" * 9

    def test_01_refused_without_repeating_them(self):
        s = "hunter2-" + "Zq9" * 4
        for c in ({"Env": ["OK=1", f"GITHUB_TOKEN={s}"]}, {"Env": [f"DB_PASSWORD={s}"]}, {"Env": [f"my_api_key={s}"]}, {"Env": [f"TOKEN_OLD={s}"]}, {"Env": ["X=" + base64.b64encode(f"password={s}".encode()).decode()]}, {"Env": [f"X=password={s}"]}, {"Env": [f"URL=https://h.example/x?token={s}"]},
                  {"Env": [f"X={self.GH}"]}, {"Env": ["X=Authorization: Basic " + s]}, {"Env": ["X=-----BEGIN " + "PRIVATE KEY-----\n" + s]}, {"Env": ["X=" + "AK" + "IA" + "ABCDEFGH23456789"]},
                  {"Env": ["X=someone" + "@corp-mail.net"]}, {"Env": ['X={"password": "%s"}' % s]}, {"Cmd": ["/app", f"--password={s}"]}, {"Cmd": ["/app", "--password", s]},
                  {"Cmd": ["/app", "--db-token", s]}, {"Entrypoint": ["/app", self.GH]}, {"Cmd": ["/app", "Authorization:", s]},
                  {"Healthcheck": {"Test": ["CMD-SHELL", f"curl -H 'Authorization: Bearer {s}' x"]}}, {"Shell": ["/bin/sh", f"--secret={s}"]}, {"WorkingDir": "/x/" + self.GH}):
            with self.subTest(str(c)[:50]):
                r = self.sg3(**c)
                self.refused(r, "config_secret")
                self.assertNotIn("hunter2", json.dumps(r))
                self.assertNotIn(self.GH, json.dumps(r))

    def test_02_an_empty_one_is_no_secret(self):
        self.passes(Env=["GITHUB_TOKEN=", "PIP_NO_INPUT=1"], Cmd=["/app", "--no-password"])

    def test_03_a_secret_of_this_job_by_value(self):
        plain = "opaque value 0123"
        for c in ({"Cmd": ["/app", plain]}, {"Healthcheck": {"Test": ["CMD", "/x", plain]}}):
            r = self.sg3(**c)
            self.assertEqual(r["status"], "pass")  # SG3 does not know the job
            with self.assertRaises(SG3.ArchiveError) as e:
                self.shown(r, [plain])
            self.assertNotIn(plain, str(e.exception))
        for s in ("line1\nline2 x", 'quo"te-value', "caf\u00e9-value", "co::lon-value"):  # escaped on the page, so compared before that too
            with self.assertRaises(SG3.ArchiveError):
                self.shown(self.sg3(Cmd=["/app", s]), [s])


class HiddenByDefault(Base):
    """A value leaves the image's configuration only when both its name and its form are on the list."""

    def test_01_in_no_result_text_or_file(self):
        for x in ("APP_MODE=marker-a1", "LANG=marker-a1", "TZ=marker-a1", "container=marker-a1", "lang=marker-a1", "PYTHON_VERSION=3.12.marker-a1", "SOURCE_DATE_EPOCH=1marker-a1", "UNKNOWN=marker-a1 UTC"):
            r = self.sg3(Env=[x])
            self.assertEqual(r["status"], "pass", r["reasons"])
            self.assertNotIn("marker-a1", json.dumps(r))
            self.assertIn(f"  {x.split('=')[0]} = hidden: not classified as safe to show\n", self.shown(r))
            self.assertEqual(r["evidence"]["runs"]["env"], [{"name": x.split("=")[0], "value": None}])

    def test_02_the_list_is_exactly_this(self):
        self.assertEqual(sorted(SG3.SAFE_VALUES), ["LANG", "LC_ALL", "PATH", "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "PYTHON_VERSION", "SOURCE_DATE_EPOCH", "SSL_CERT_DIR", "SSL_CERT_FILE", "TZ", "container"])
        for name, rx in SG3.SAFE_VALUES.items():
            for bad in ("", " ", "hunter2-Zq9Zq9", "ghp_" + "A1b2" * 9, "a b", "/X/SECRET", "UTC ", "C\n", "${TOKEN}", "$(id)", "/usr/bin;id"):
                self.assertIsNone(rx.fullmatch(bad), (name, bad))

    def test_03_a_secret_of_the_job_in_a_hidden_value_is_refused(self):
        c = {"User": "10001", "Cmd": ["/app"]}
        for extra in ({"Env": ["X=aopaque value 0123b"]}, {"Cmd": ["/app", "opaque value 0123"]}, {"Healthcheck": {"Test": ["CMD", "/x", "opaque value 0123"]}}):
            self.assertEqual(SG3.what_runs({**c, **extra})[1], [])
            shown, problems = SG3.what_runs({**c, **extra}, ["opaque value 0123"])
            self.assertEqual((shown, [x[0] for x in problems]), (None, ["config_secret"]))
            self.assertNotIn("opaque", str(problems))


class Bound(Base):
    """The text comes only from the SG3 result the record names, and only when that is of the record's own image."""

    def test_01_other_image_status_or_incomplete(self):
        r = self.sg3()
        self.shown(r)
        other = "sha256:" + "9" * 64
        for iid, cfg in ((other, self.iid), (self.iid, other)):
            with self.assertRaises(SG3.ArchiveError):
                SG3.review_text(canonical(r), image_id=iid, config_digest=cfg, secrets=[])
        for change in ({"status": "block"}, {"stage": "SG1"}, {"evidence": {}}, {"evidence": None}, {"evidence": {**r["evidence"], "runs": None}},
                       *({"evidence": {**r["evidence"], "runs": {k: v for k, v in r["evidence"]["runs"].items() if k != gone}}} for gone in r["evidence"]["runs"])):
            with self.subTest(str(change)[:60]), self.assertRaises(SG3.ArchiveError):
                self.shown({**r, **change})


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.fx = R0.Pipeline("setUp")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.addCleanup(self.fx.tearDown)

    def made(self, **c):
        real = F.oci_archive

        def archive(path, layers, **kw):
            dumps = json.dumps

            def with_config(o, **k):
                if isinstance(o, dict) and "rootfs" in o:
                    o["config"].update(c)
                return dumps(o, **k)
            with mock.patch.object(F.json, "dumps", with_config):
                return real(path, layers, **kw)
        with mock.patch.object(F, "oci_archive", archive), mock.patch.object(sys, "stderr", io.StringIO()):
            return self.fx.run_bp(R0.FakeTools())[0]

    def test_01_text_from_the_evidence_of_the_record(self):
        made = self.made(Env=["SSL_CERT_DIR=/etc/ssl/certs"], Healthcheck={"Test": ["CMD", "/second"]})
        t = CR.what_runs(made, {})
        self.assertIn('SSL_CERT_DIR = "/etc/ssl/certs"  <- ATTENTION', t)
        self.assertIn('["CMD", "/second"]', t)
        self.assertIn(f"SG3 result: {hashlib.sha256(made['evidence']['stages']['SG3'][0]).hexdigest()}", t)
        self.assertIn(f"Image ID: {json.loads(made['record'])['artifact']['image_id']}", t)

    def test_02_other_evidence_refused(self):
        made, other = self.made(Env=["TZ=UTC"]), self.made(Env=["TZ=Etc/UTC"])
        good = made["evidence"]["stages"]["SG3"]
        altered = [good[0].replace(b'"value":"UTC"', b'"value":"Etc/UTC"')]
        self.assertNotEqual(altered, good)
        for sg3 in (altered, other["evidence"]["stages"]["SG3"], [], [good[0], good[0]], [good[0] + b" "], None):
            made["evidence"]["stages"]["SG3"] = sg3
            with self.assertRaises(CR.CandidateError) as e:
                CR.what_runs(made, {})
            self.assertEqual(e.exception.code, "review_incomplete")

    def test_03_a_refusal_ends_the_build_without_a_record_or_a_scan(self):
        for c, code in (({"Env": ["A"]}, "config_ambiguous"), ({"Env": ["A_TOKEN=abcdef"]}, "config_secret"), ({"Cmd": ["/a"] * 99}, "config_not_showable"), ({"Cmd": None}, "command_absent")):
            with self.assertRaises(BP.PipelineError) as e:
                self.made(**c)
            self.assertEqual(e.exception.code, "stage_refused")
            self.assertIn(f"SG3 refused: {code}", str(e.exception))
            self.assertNotIn("abcdef", str(e.exception))

    def test_05_the_pipeline_gives_the_secrets_of_the_job_to_sg3(self):
        with mock.patch.dict("os.environ", {"X_TOKEN": "opaque value 0123"}):
            with self.assertRaises(BP.PipelineError) as e:
                self.made(Env=["HIDDEN=opaque value 0123"])
        self.assertIn("SG3 refused: config_secret", str(e.exception))
        self.assertNotIn("opaque", str(e.exception))

    def test_04_a_secret_of_the_job(self):
        made = self.made(Cmd=["/app", "opaque value 0123"])
        CR.what_runs(made, {"GH_TOKEN": "another value 0123"})
        with self.assertRaises(CR.CandidateError) as e:
            CR.what_runs(made, {"GH_TOKEN": "opaque value 0123"})
        self.assertEqual(e.exception.code, "review_incomplete")
        self.assertNotIn("opaque", str(e.exception))


class InTheJobs(unittest.TestCase):
    def job(self):
        fx = B2.DriverB2("setUp")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.addCleanup(fx.tearDown)
        return fx

    def test_01_shown_before_the_approval_text(self):
        fx = self.job()
        fx.build()
        text = (fx.out / "b" / "review" / "summary.txt").read_text()
        self.assertLess(text.index("What the container will run"), text.index("Approve the environment"))
        self.assertIn('Runs: ["/app"]', text)
        self.assertIn("User: " + next(f for f in CR.CONTAINER_FLAGS if f.startswith("--user="))[7:] + ", fixed by the gate", text)
        self.assertNotIn("Runs: ", (fx.out / "b" / "review" / "record.json").read_text())

    def test_02_without_it_no_review_file_output_or_approval_text(self):
        fx = self.job()
        made = fx.pipes["synthetic"](None, None, None, None)
        made["evidence"] = {**made["evidence"], "stages": {**made["evidence"]["stages"], "SG3": [made["evidence"]["stages"]["SG3"][0] + b" "]}}
        fx.pipes["synthetic"] = lambda *a: made
        with self.assertRaises(CR.CandidateError) as e:
            fx.build()
        self.assertEqual(e.exception.code, "review_incomplete")
        self.assertFalse((fx.out / "b" / "review").exists())

    def test_05_the_original_configuration_goes_with_the_execution(self):
        """The health check does not run, and the evidence of the execution still says what the image declared."""
        fx = self.job()
        res, _ = fx.run_([B2.entry(B2.ok_comment())])
        text = (fx.out / "r" / "review" / "what-runs.txt").read_text()
        self.assertEqual(text, CR.what_runs(fx.pipes["synthetic"](None, None, None, None), {}))
        self.assertIn("Health check: ", text)
        self.assertEqual(res["argv"].count("--no-healthcheck"), 1)
        src = (ROOT / "tools/security/gate/candidate_run.py").read_text()
        for name in ("run_approved", "execute"):
            f = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name)
            body = ast.get_source_segment(src, f)
            self.assertLess(body.index("what-runs.txt"), body.index("_start(argv"))

    def test_03_both_ways_of_approving_use_it(self):
        src = (ROOT / "tools/security/gate/candidate_run.py").read_text()
        for name in ("build", "prepare"):
            f = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name)
            text = ast.get_source_segment(src, f)
            self.assertLess(text.index("what_runs(made, env)"), text.index("_write("))
            self.assertIn("A.summary(record) + runs +", text)

    def test_04_recipes_of_the_gate_name_a_command_and_no_secret(self):
        for d in ("candidates/probe-b2/Dockerfile", "candidates/duckdb-d/Dockerfile"):
            found = [json.loads(x.split(None, 1)[1]) for x in (ROOT / d).read_text().splitlines() if re.match(r"(CMD|ENTRYPOINT) \[", x)]
            self.assertEqual(SG3.what_runs({"Cmd": found[-1]})[1], [], d)


if __name__ == "__main__":
    unittest.main()

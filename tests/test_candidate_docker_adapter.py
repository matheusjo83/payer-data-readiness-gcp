"""Docker adapter of the candidate pipeline on a GitHub-hosted runner (doc 67): private buildx configuration, containerd
image store before the pulls, archive format, sanitized error text.

What these tests prove: the adapter against a **simulator** of the documented behaviour of the runner's Docker (28.0.4,
buildx 0.39.1; the rules below are read from that source, doc 67 §2). They do not prove which rule stopped attempt 1 of
run 51333499319, nor that the real Docker accepts the corrected build: only a new authorized run shows that.
No docker, sudo or service is run; no network.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import RUNTIME_BASE, ProbePipeline, ProbeTools  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import oci_identity as OI  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402

HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
ARGV = BP.build_argv(image="pdr-candidate/x:1", dockerfile=Path("/w/Dockerfile"), context=Path("/w/ctx"),
                     platform={"os": "linux", "architecture": "amd64"}, epoch=1, dest=Path("/w/image.tar"))
OLD_ENV = {"SOURCE_DATE_EPOCH": "1", "PATH": "/usr/bin:/bin", "DOCKER_BUILDKIT": "1", "HOME": "/nonexistent"}  # attempt 1


def done(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class SimDocker:
    """The documented rules only: (1) every buildx command creates its state directory; (2) the `docker` driver exports an
    archive only with the containerd snapshotter; (3) the store changes when the daemon restarts with the feature on."""

    def __init__(self, config: Path, *, containerd=False, stuck=False, fail=None, driver="docker"):
        self.config, self.containerd, self.stuck, self.fail, self.driver = config, containerd, stuck, fail, driver
        self.calls, self.envs, self.dirs = [], [], []

    def __call__(self, argv, **kw):
        env = kw.get("env")
        self.calls.append(list(argv))
        self.envs.append(env)
        if self.fail and self.fail in argv:
            return done(1, err=b"simulated failure of " + self.fail.encode())
        if argv[:2] == ["docker", "info"]:
            return done(out=json.dumps([["driver-type", BP.CONTAINERD_DRIVER_TYPE]] if self.containerd else
                                       [["Backing Filesystem", "extfs"], ["Supports d_type", "true"]]).encode())
        if argv[:2] == ["/usr/bin/sudo", "-n"]:
            if argv[2] == "/usr/bin/install":
                self.config.parent.mkdir(parents=True, exist_ok=True)
                self.config.write_bytes(Path(argv[-2]).read_bytes())
            elif argv[2:] == ["/usr/bin/systemctl", "restart", "docker.service"] and not self.stuck:
                self.containerd = json.loads(self.config.read_text()).get("features", {}).get("containerd-snapshotter") is True
            return done()
        if argv[:2] == ["docker", "buildx"]:
            state = Path(env.get("BUILDX_CONFIG") or Path(env.get("DOCKER_CONFIG") or Path(env["HOME"]) / ".docker") / "buildx")
            try:
                (state / "instances").mkdir(parents=True)
            except OSError as e:
                return done(1, err=f"ERROR: mkdir {e.filename}: permission denied\n".encode())
            self.dirs.append((state.parent, stat.S_IMODE(state.parent.stat().st_mode), sorted(x.name for x in state.parent.iterdir())))
            if argv[2] == "inspect":
                label = f" {BP.SNAPSHOTTER_LABEL}:\toverlayfs\n" if self.containerd else ""
                return done(out=f"Name:          default\nDriver:        {self.driver}\n\nNodes:\nLabels:\n{label}".encode())
            if not self.containerd:
                return done(1, err=b"ERROR: failed to build: Docker exporter is not supported for the docker driver.\n")
            return done()
        raise AssertionError(argv)


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(prefix="pdr-adapter-")
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)
        self.config = self.tmp / "etc" / "docker" / "daemon.json"
        self.slept = []

    def tools(self, sim, env=None):
        return BP.Tools(runner=sim, env=HOSTED if env is None else env, sleep=self.slept.append, daemon_config=self.config)

    def refused(self, fn, code):
        with self.assertRaises(BP.PipelineError) as cm:
            fn()
        self.assertEqual(cm.exception.code, code, str(cm.exception))
        return str(cm.exception)


class BuildxConfiguration(Case):
    @unittest.skipIf(os.geteuid() == 0, "root can create /nonexistent")
    def test_01_regression_attempt_1_environment_fails_even_with_the_store_on(self):
        r = SimDocker(self.config, containerd=True)(ARGV, env=OLD_ENV)
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"mkdir /nonexistent", r.stderr)

    def test_02_private_empty_directory_removed_after_each_build(self):
        sim = SimDocker(self.config, containerd=True)
        t = self.tools(sim)
        t.build(ARGV, 7)
        t.build(ARGV, 7)
        self.assertEqual(len({d for d, _, _ in sim.dirs}), 2)  # one per build: no state carried over
        for d, mode, content in sim.dirs:
            self.assertEqual((mode, content), (0o700, ["buildx"]))  # no config.json: no credential, no host setting
            self.assertFalse(d.exists())
        for env in sim.envs:
            self.assertEqual(set(env), {"PATH", "HOME", "DOCKER_CONFIG", "BUILDX_CONFIG", "SOURCE_DATE_EPOCH", "DOCKER_BUILDKIT"})
            self.assertEqual((env["HOME"], env["SOURCE_DATE_EPOCH"]), ("/nonexistent", "7"))
            self.assertEqual(env["BUILDX_CONFIG"], env["DOCKER_CONFIG"] + "/buildx")

    def test_03_directory_removed_after_a_failed_build(self):
        sim = SimDocker(self.config)
        self.refused(lambda: self.tools(sim).build(ARGV, 1), "build_failed")
        self.assertFalse(sim.dirs[0][0].exists())


class ContainerdStore(Case):
    def test_01_regression_exporter_refused_without_the_store(self):
        msg = self.refused(lambda: self.tools(SimDocker(self.config)).build(ARGV, 1), "build_failed")
        self.assertIn("Docker exporter is not supported for the docker driver", msg)  # the cause now reaches the log

    def test_02_activated_verified_then_the_build_is_accepted(self):
        self.config.parent.mkdir(parents=True)
        self.config.write_text('{"cgroup-parent": "/actions_job", "features": {"other": false}}')
        sim = SimDocker(self.config)
        t = self.tools(sim)
        t.containerd_store()
        self.assertEqual(json.loads(self.config.read_text()),  # the runner's own settings are kept
                         {"cgroup-parent": "/actions_job", "features": {"other": False, "containerd-snapshotter": True}})
        self.assertEqual([c[2:4] for c in sim.calls if c[0] == "/usr/bin/sudo"],
                         [["/usr/bin/install", "-D"], ["/usr/bin/systemctl", "restart"]])
        self.assertEqual(sim.calls[-2][:2] + sim.calls[-1], ["docker", "info", "docker", "buildx", "inspect", "default"])
        t.build(ARGV, 1)

    def test_03_already_active_changes_nothing_on_any_host(self):
        sim = SimDocker(self.config, containerd=True)
        self.tools(sim, env={}).containerd_store()
        self.assertFalse([c for c in sim.calls if "sudo" in c[0]])
        self.assertFalse(self.config.exists())

    def test_04_never_changes_a_host_that_is_not_a_disposable_runner(self):
        for env in ({}, {"GITHUB_ACTIONS": "true"}, dict(HOSTED, RUNNER_ENVIRONMENT="self-hosted"), dict(HOSTED, GITHUB_ACTIONS="1")):
            with self.subTest(env=env):
                sim = SimDocker(self.config)
                self.refused(self.tools(sim, env).containerd_store, "containerd_store_unavailable")
                self.assertEqual([c[:2] for c in sim.calls], [["docker", "info"]])

    def test_05_every_failure_refuses(self):
        for fail in ("/usr/bin/install", "/usr/bin/systemctl"):
            self.refused(self.tools(SimDocker(self.config, fail=fail)).containerd_store, "containerd_store_unavailable")
        self.refused(self.tools(SimDocker(self.config, stuck=True)).containerd_store, "containerd_store_unavailable")
        self.assertEqual(self.slept, [2] * 15)  # bounded wait
        msg = self.refused(self.tools(SimDocker(self.config, containerd=True, fail="inspect")).containerd_store, "exporter_unsupported")
        self.assertIn("simulated failure of inspect", msg)
        self.refused(self.tools(SimDocker(self.config, containerd=True, driver="docker-container")).containerd_store, "exporter_unsupported")

    def test_06_builder_without_the_label_refuses_although_the_daemon_reports_the_store(self):
        sim = SimDocker(self.config, containerd=True)

        def runner(argv, **kw):
            sim.containerd = argv[:2] == ["docker", "info"]
            return sim(argv, **kw)
        self.refused(self.tools(runner).containerd_store, "exporter_unsupported")

    def test_07_unreadable_daemon_configuration_is_not_overwritten(self):
        self.config.parent.mkdir(parents=True)
        for bad in ("not json", "[]", '{"features": []}'):
            self.config.write_text(bad)
            sim = SimDocker(self.config)
            self.refused(self.tools(sim).containerd_store, "containerd_store_unavailable")
            self.assertEqual((self.config.read_text(), [c for c in sim.calls if "sudo" in c[0]]), (bad, []))


class ErrorText(Case):
    def test_01_secrets_and_private_values_removed(self):
        known = "opaque-value-0123456789"
        gh = "ghs_" + "A" * 36
        jwt = ".".join(("eyJ" + "a" * 20, "b" * 20, "c" * 20))
        err = "\n".join([f"known {known}", f"gh {gh}", f"Authorization: Bearer {jwt}", '{"auth": "dXNlcjpwYXNz"}', "Authorization: Basic dXNlcjpwYXNz",
                         "GET https://user:hunter2@registry.example/v2/x?sig=abc&service=y", "X-Registry-Auth: Zm9v",
                         "mail someone" + "@corp-mail.net", "from 8.8.8.8", "in /" + "home/someone/x"])
        out = BP.error_text(err.encode(), {"GH_TOKEN": known, "PLAIN": "plain-value-123"})
        for bad in (known, gh, jwt, "dXNlcjpwYXNz", "hunter2", "sig=abc", "service=y", "Zm9v", "someone", "8.8.8.8"):
            self.assertNotIn(bad, out)
        self.assertIn("registry.example/v2/x?<redacted-query>", out)

    def test_02_one_bounded_printable_line_keeping_the_end(self):
        err = b"::error::x\r\n\x1b[31m::set-output name=a::b\x1b[0m\n" + b"step\n" * 5000 + "caf\u00e9 \u2028\n".encode() + b"\x00ERROR: the cause\n"
        out = BP.error_text(err, {})
        self.assertTrue(out.endswith("ERROR: the cause"))
        self.assertLessEqual(len(out), BP.MAX_ERROR_CHARS + 3)
        self.assertRegex(out, r"\A[ -~]+\Z")
        self.assertEqual((BP.error_text(b"", {}), BP.error_text(None, {})), ("no error text", "no error text"))

    def test_03_line_cut_by_the_read_limit_is_dropped(self):
        tail = b"-half-of-a-credential\nERROR: end\n"
        out = BP.error_text(b"password=" + b"x" * BP.MAX_ERROR_READ + tail, {})
        self.assertEqual(out, "ERROR: end")

    def test_04_withheld_when_not_provably_clean(self):
        from unittest import mock
        with mock.patch.object(BP.ES.EvidenceSanitizer, "findings_text", return_value=["x"]):
            self.assertEqual(BP.error_text(b"value", {}), "error text withheld by the sanitizer")
        with mock.patch.object(BP.ES.EvidenceSanitizer, "text", side_effect=BP.ES.SanitizationError("v")):
            self.assertEqual(BP.error_text(b"value", {}), "error text withheld by the sanitizer")

    def test_05_every_docker_failure_carries_it(self):
        t = self.tools(lambda argv, **kw: done(1, err=b"cause token=abcdefgh12345"), {})
        t.user = (os.geteuid(), 1)
        d = Path(tempfile.mkdtemp())  # 0700, as the pipeline's
        self.addCleanup(d.rmdir)
        for fn, code in ((lambda: t.build(ARGV, 1), "build_failed"), (lambda: t.load(Path("/a"), "x"), "load_failed"),
                         (lambda: t.pull(RUNTIME_BASE, "linux/amd64"), "pull_failed"),
                         (lambda: t.db_import("g", d / "b", d), "db_unavailable"),
                         (lambda: t.scan("g", "x", d, d), "scan_failed")):
            msg = self.refused(fn, code)
            self.assertIn("cause token=<redacted-credential>", msg)


class ExportFormat(ProbePipeline):
    """The archive shape of the docker exporter (doc 67 §2) through the real reader, identity resolver and SG4."""

    class Exporter(ProbeTools):
        def containerd_store(self):
            self.calls.append(("containerd-store",))

        def build(self, argv, epoch):
            self.calls.append(("build", tuple(argv)))
            ctx = Path(argv[-1])
            files = [(f"opt/probe/{n}", "file", (ctx / n).read_bytes()) for n in ("probe.py", "inventory.json")]
            dest = next(a.split("dest=", 1)[1].split(",", 1)[0] for a in argv if a.startswith("--output="))
            self.ids = F.docker_exporter_archive(Path(dest), [F.layer(files)])

    def test_accepted_with_the_manifest_digest_as_image_id(self):
        made, tools = self.run_bp(tools=self.Exporter())
        art = A.parse(made["record"])["artifact"]
        ids = tools.ids
        self.assertEqual((art["image_id"], art["manifest_digest"], art["config_digest"], art["index_digest"]),
                         (ids["manifest"], ids["manifest"], ids["config"], None))
        doc = {"Id": ids["manifest"], "Os": "linux", "Architecture": "amd64", "RootFS": {"Layers": ids["diff_ids"]},
               "Descriptor": {"mediaType": "application/vnd.docker.distribution.manifest.v2+json", "digest": ids["manifest"]}}
        got = OI.resolve(doc, image_id=art["image_id"], manifest_digest=art["manifest_digest"], config_digest=art["config_digest"],
                         platform=art["platform"], layers=ids["diff_ids"], api_version="1.48")
        self.assertEqual(got["store"], "containerd")
        r = self.sg4(made, EA.required_comment(art["image_id"], self.ctx["run_id"], self.ctx["run_attempt"]))
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_store_ready_before_the_first_pull(self):
        _, tools = self.run_bp(tools=self.Exporter())
        self.assertEqual([c[0] for c in tools.calls][:4], ["containerd-store", "pull", "pull", "build"])

    def test_store_refusal_stops_before_any_pull_or_build(self):
        class Off(self.Exporter):
            def containerd_store(self):
                raise BP.PipelineError("off", "containerd_store_unavailable")
        tools = Off()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=tools)
        self.assertEqual((cm.exception.code, tools.calls), ("containerd_store_unavailable", []))

    def test_classic_store_image_id_still_recognised(self):
        with tempfile.TemporaryDirectory() as d:
            ids = F.docker_exporter_archive(Path(d) / "i.tar", [F.layer([("a", "file", b"x")])])
            img = SG3.read_image(Path(d) / "i.tar", self.pol["policy"]["limits"])
        self.assertTrue(img["diff_ids_match_config"])
        self.assertIn("containerd", SG3.identity_kind(img, ids["manifest"]))
        self.assertIn("classic", SG3.identity_kind(img, ids["config"]))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(ExportFormat, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

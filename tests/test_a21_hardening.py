"""A-21: A201-F1 safe publication, A201-F2 isolation and cancellation, A201-F3 independent
post-cleanup audit, PG-WAL-01 stop confirmation, M09 priority. Offline; synthetic values only
(sensitive-looking values are built at run time so the repository scanners never see literals)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.s02b import api as A  # noqa: E402
from tools.s02b import collectors as C  # noqa: E402
from tools.s02b import identity as I  # noqa: E402
from tools.s02b import isolation as ISO  # noqa: E402
from tools.s02b import post_cleanup as PC  # noqa: E402
from tools.s02b import stop_confirm as SC  # noqa: E402
from tools.security import safe_publish as SP  # noqa: E402
from tools.security.evidence_sanitizer import EvidenceSanitizer  # noqa: E402

PUBLIC_IP = ".".join(["8", "8", "4", "4"])
EMAIL = "someone" + "@" + "corp-mail.net"
TOKEN = "ya29." + "c.SyntheticTokenNeverReal_" + "Qw" * 16


def manifest(files: dict[str, str]) -> str:
    import hashlib
    return json.dumps({"entries": [{"path": k, "bytes": len(v.encode()), "sha256": hashlib.sha256(v.encode()).hexdigest()}
                                   for k, v in sorted(files.items())]})


def gen_from(files: dict[str, str], with_manifest: bool = True, extra=None):
    def gen(out: Path) -> None:
        for k, v in files.items():
            (out / k).parent.mkdir(parents=True, exist_ok=True)
            (out / k).write_text(v)
        if with_manifest:
            (out / "MANIFEST.json").write_text(manifest(files))
        if extra:
            extra(out)
    return gen


GOOD = {"report.md": "# Report\n\nsimulated value 3\n", "metrics.csv": "key,value\nwal,1\n",
        "chart.svg": '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>\n'}


class SafePublish(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.pub = Path(self.tmp.name) / "public"
        self.stage = Path(self.tmp.name) / "staging"
        self.stage.mkdir()
        self.dest = self.pub / "report"

    def tearDown(self):
        self.tmp.cleanup()

    def publish(self, gen, **kw):
        return SP.publish(gen, self.dest, EvidenceSanitizer(), staging_root=self.stage, public_root=self.pub, **kw)

    def assertNothingPublished(self):
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.stage.iterdir()), [], "staging not cleaned")
        if self.pub.exists():
            self.assertEqual([p.name for p in self.pub.iterdir() if p.name != "report"], [], "intermediate directory left")

    def test_clean_report_published_exactly_and_staging_removed(self):
        r = self.publish(gen_from(GOOD))
        self.assertEqual(r["files"], 4)
        for k, v in GOOD.items():
            self.assertEqual((self.dest / k).read_text(), v)
        self.assertEqual(list(self.stage.iterdir()), [])
        self.assertEqual(oct(self.dest.stat().st_mode & 0o777), "0o755")

    def test_staging_inside_public_tree_refused(self):
        with self.assertRaises(SP.PublishRefused):
            SP.publish(gen_from(GOOD), self.dest, EvidenceSanitizer(), staging_root=self.pub, public_root=self.pub.parent)

    def test_staging_is_private(self):
        modes = []
        self.publish(gen_from(GOOD, extra=lambda out: modes.append(out.parent.stat().st_mode & 0o777)))
        self.assertEqual(modes, [0o700])

    def test_sensitive_content_refused_and_not_echoed(self):
        for bad in (f"caller {PUBLIC_IP}\n", f"owner {EMAIL}\n", f"auth Bearer {TOKEN}\n"):
            with self.subTest(bad=bad[:5]):
                with self.assertRaises(SP.PublishRefused) as cm:
                    self.publish(gen_from(dict(GOOD, **{"report.md": bad})))
                for v in (PUBLIC_IP, EMAIL, TOKEN):
                    self.assertNotIn(v, str(cm.exception))
                self.assertNothingPublished()

    def test_encoded_and_nested_values_refused(self):
        esc = json.dumps({"a": {"b": [EMAIL]}}).replace("@", "\\u0040")
        ent = f"<p>{EMAIL.replace('@', '&#64;')}</p>"
        for name, body in (("data.json", esc), ("page.html", ent)):
            with self.subTest(name=name):
                with self.assertRaises(SP.PublishRefused):
                    self.publish(gen_from(dict(GOOD, **{name: body})))
                self.assertNothingPublished()

    def test_sensitive_metadata_in_svg_refused(self):
        svg = f'<svg xmlns="http://www.w3.org/2000/svg"><metadata>{EMAIL}</metadata><!-- {PUBLIC_IP} --></svg>'
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(dict(GOOD, **{"chart.svg": svg})))

    def test_active_content_refused(self):
        for body in ('<svg xmlns="http://www.w3.org/2000/svg"><script>x()</script></svg>',
                     '<svg xmlns="http://www.w3.org/2000/svg" onload="x()"></svg>',
                     '<html><img src="https://example.org/pixel.png"></html>'):
            with self.subTest(body=body[:30]):
                with self.assertRaises(SP.PublishRefused):
                    self.publish(gen_from(dict(GOOD, **{"chart.svg" if body.startswith("<svg") else "page.html": body})))

    def test_unexpected_unsupported_and_hidden_files_refused(self):
        cases = [lambda o: (o / "extra.md").write_text("not in manifest\n"),
                 lambda o: (o / "blob.bin").write_bytes(b"\x00\x01"),
                 lambda o: (o / ".hidden.md").write_text("x\n"),
                 lambda o: os.symlink("/etc/hostname", o / "link.md"),
                 lambda o: (o / f"{EMAIL}.md").write_text("x\n")]
        for i, extra in enumerate(cases):
            with self.subTest(case=i):
                with self.assertRaises(SP.PublishRefused) as cm:
                    self.publish(gen_from(GOOD, extra=extra))
                self.assertNotIn(EMAIL, str(cm.exception))
                self.assertNothingPublished()

    def test_manifest_mismatch_or_missing_refused(self):
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD, with_manifest=False))
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD, extra=lambda o: (o / "report.md").write_text("changed after manifest\n")))
        self.assertNothingPublished()

    def test_non_utf8_and_invalid_json_refused(self):
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(dict(GOOD, **{"data.json": "{not json"})))
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD, with_manifest=False, extra=lambda o: (o / "x.txt").write_bytes(b"\xff\xfe")))

    def test_generation_failure_refused_without_message(self):
        def gen(out):
            (out / "partial.md").write_text("half\n")
            raise RuntimeError(f"failed while handling {EMAIL}")
        with self.assertRaises(SP.PublishRefused) as cm:
            self.publish(gen)
        self.assertIn("RuntimeError", str(cm.exception))
        self.assertNotIn(EMAIL, str(cm.exception))
        self.assertNothingPublished()

    def test_change_after_verification_cannot_reach_public_tree(self):
        def tamper(out):
            (out / "report.md").write_text(f"injected {EMAIL}\n")
        self.publish(gen_from(GOOD), _hooks={"after_verify": tamper})
        self.assertEqual((self.dest / "report.md").read_text(), GOOD["report.md"])

    def test_tampering_of_written_copy_detected(self):
        def tamper(pub):
            (pub / "report.md").write_text("tampered\n")
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD), _hooks={"after_write": tamper})
        self.assertNothingPublished()

    def test_unverified_file_added_to_written_copy_detected(self):
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD), _hooks={"after_write": lambda pub: (pub / "new.md").write_text("x\n")})
        self.assertNothingPublished()

    def test_cancellation_at_each_phase_publishes_nothing_and_keeps_old(self):
        self.publish(gen_from(GOOD))
        before = (self.dest / "report.md").read_text()
        for hook in ("generate", "after_verify"):
            with self.subTest(hook=hook):
                ev = threading.Event()
                if hook == "generate":
                    gen = gen_from(dict(GOOD, **{"report.md": "new\n"}), extra=lambda o: ev.set())
                    kw = {}
                else:
                    gen = gen_from(dict(GOOD, **{"report.md": "new\n"}))
                    kw = {"_hooks": {"after_verify": lambda o: ev.set()}}
                with self.assertRaises(SP.PublishCancelled):
                    self.publish(gen, cancel=ev, **kw)
                self.assertEqual((self.dest / "report.md").read_text(), before)
                self.assertEqual(list(self.stage.iterdir()), [])

    def test_failed_republish_keeps_previous_complete_report(self):
        self.publish(gen_from(GOOD))
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(dict(GOOD, **{"report.md": f"{PUBLIC_IP}\n"})))
        self.assertEqual((self.dest / "report.md").read_text(), GOOD["report.md"])

    def test_swap_is_an_atomic_exchange_on_linux(self):
        self.publish(gen_from(GOOD))
        r = self.publish(gen_from(dict(GOOD, **{"report.md": "v2\n"})))
        if sys.platform.startswith("linux"):
            self.assertEqual(r["swap"], "exchange")
        self.assertEqual((self.dest / "report.md").read_text(), "v2\n")
        self.assertEqual([p.name for p in self.pub.iterdir()], ["report"])

    def test_two_step_fallback_still_publishes_whole_tree(self):
        self.publish(gen_from(GOOD))
        r = self.publish(gen_from(dict(GOOD, **{"report.md": "v3\n"})), _hooks={"no_exchange": True})
        self.assertEqual(r["swap"], "two-step rename")
        self.assertEqual((self.dest / "report.md").read_text(), "v3\n")
        self.assertEqual([p.name for p in self.pub.iterdir()], ["report"])

    def test_post_swap_mismatch_restores_previous_version(self):
        self.publish(gen_from(GOOD))
        for hooks in ({"after_swap": lambda d: (d / "report.md").write_text("raced\n")},
                      {"after_swap": lambda d: (d / "report.md").write_text("raced\n"), "no_exchange": True}):
            with self.subTest(hooks=sorted(hooks)):
                with self.assertRaises(SP.PublishRefused):
                    self.publish(gen_from(dict(GOOD, **{"report.md": "v4\n"})), _hooks=hooks)
                self.assertEqual((self.dest / "report.md").read_text(), GOOD["report.md"])
                self.assertEqual([p.name for p in self.pub.iterdir()], ["report"])

    def test_interrupted_two_step_publication_is_recovered(self):
        self.publish(gen_from(GOOD))
        old = self.pub / ".report.old-dead"
        os.rename(self.dest, old)                                  # killed between the two renames
        (self.pub / ".report.publishing-dead").mkdir()             # possibly incomplete copy
        self.assertIn("restored", SP.recover(self.dest))
        self.assertEqual((self.dest / "report.md").read_text(), GOOD["report.md"])
        self.assertEqual([p.name for p in self.pub.iterdir()], ["report"])
        os.rename(self.dest, old)
        r = self.publish(gen_from(dict(GOOD, **{"report.md": "v5\n"})))
        self.assertIn("restored", r["recovered"])
        self.assertEqual((self.dest / "report.md").read_text(), "v5\n")

    def test_ambiguous_recovery_refused(self):
        self.pub.mkdir()
        (self.pub / ".report.old-a").mkdir()
        (self.pub / ".report.old-b").mkdir()
        with self.assertRaises(SP.PublishRefused):
            SP.recover(self.dest)

    def test_manifest_traversal_entry_refused(self):
        def extra(o):
            m = json.loads((o / "MANIFEST.json").read_text())
            m["entries"].append({"path": "../outside.md", "bytes": 1, "sha256": "0" * 64})
            (o / "MANIFEST.json").write_text(json.dumps(m))
        with self.assertRaises(SP.PublishRefused):
            self.publish(gen_from(GOOD, extra=extra))
        self.assertFalse((self.pub / "outside.md").exists())
        self.assertNothingPublished()

    def test_publish_report_refuses_unsanitized_document(self):
        with self.assertRaises(SP.PublishRefused):
            SP.publish_report({"x": EMAIL}, self.dest, EvidenceSanitizer(), ["t"], staging_root=self.stage)

    def test_campaign_report_goes_through_safe_publish(self):
        src = (ROOT / "tools/s02b/campaign_sim.py").read_text()
        self.assertIn("SP.publish(gen, out, san", src)
        self.assertNotIn("shutil.rmtree(out)", src)
        self.assertNotRegex(src, r"\n\s+errs = cli\.write_report\(clean, out")


def _slow(arg, cancel):
    time.sleep(30)
    return {"late": True}


def _spawns(arg, cancel):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    Path(arg["pidfile"]).write_text(str(p.pid))
    time.sleep(30)


_KEEP: list = []   # keeps Popen objects referenced inside the child, so no ResourceWarning is printed


def _leaves_child(arg, cancel):
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    _KEEP.append(p)
    Path(arg["pidfile"]).write_text(str(p.pid))
    return {"ok": True}


def _cooperative(arg, cancel):
    while not cancel.is_set():
        time.sleep(0.01)
    return {"late": True}


def _retrying(arg, cancel):
    """A client retrying 503s with real backoff; counts attempts in a file."""
    count = Path(arg["count"])

    def script(m, u, p, t):
        count.write_text(str(int(count.read_text() or 0) + 1))
        return A.Response(503, {})
    c = A.ApiClient(A.ScriptedTransport(script), deadline_s=30, policy=A.Policy(max_attempts=50, backoff_base_s=0.05, backoff_max_s=0.1,
                                                                               jitter_fraction=0.0), cancel=cancel)
    try:
        c.get("https://x/y", api_method="m")
    except A.ApiError as e:
        return {"kind": e.kind, "attempts": c.attempts}


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat[stat.rfind(")") + 2] != "Z"


@unittest.skipUnless(sys.platform.startswith("linux"), "process-group checks use Linux /proc")
class Isolation(unittest.TestCase):
    def test_result_crosses_as_json_and_errors_carry_class_only(self):
        self.assertEqual(ISO.run_isolated(lambda a, c: {"v": a["n"] + 1}, {"n": 1}, timeout_s=5)["data"], {"v": 2})
        r = ISO.run_isolated(lambda a, c: (_ for _ in ()).throw(ValueError(EMAIL)), {}, timeout_s=5)
        self.assertEqual((r["status"], r["error"]), ("error", "ValueError"))

    def test_blocked_collector_killed_and_late_result_discarded(self):
        r = ISO.run_isolated(_slow, {}, timeout_s=0.3, grace_s=0.3)
        self.assertEqual((r["status"], r["late_result"], r["data"], r["survivors"]), ("timeout", "discarded", None, 0))
        self.assertTrue(r["sigkill"])
        self.assertLess(r["elapsed_s"], 3)

    def test_subprocesses_of_a_killed_collector_are_stopped(self):
        with tempfile.TemporaryDirectory() as t:
            pf = Path(t) / "pid"
            r = ISO.run_isolated(_spawns, {"pidfile": str(pf)}, timeout_s=0.8, grace_s=0.3)
            self.assertEqual(r["status"], "timeout")
            self.assertFalse(_alive(int(pf.read_text())))

    def test_subprocesses_left_by_a_finished_collector_are_swept(self):
        with tempfile.TemporaryDirectory() as t:
            pf = Path(t) / "pid"
            r = ISO.run_isolated(_leaves_child, {"pidfile": str(pf)}, timeout_s=5, grace_s=0.3)
            self.assertEqual((r["status"], r["survivors"]), ("ok", 0))
            self.assertFalse(_alive(int(pf.read_text())))

    def test_cooperative_stop_needs_no_sigkill(self):
        r = ISO.run_isolated(_cooperative, {}, timeout_s=0.3, grace_s=2.0)
        self.assertEqual((r["status"], r["sigkill"], r["late_result"]), ("timeout", False, "discarded"))

    def test_concurrent_cancel_from_another_thread(self):
        ev = threading.Event()
        threading.Timer(0.2, ev.set).start()
        r = ISO.run_isolated(_slow, {}, timeout_s=10, cancel=ev, grace_s=0.3)
        self.assertEqual((r["status"], r["late_result"]), ("cancelled", "discarded"))
        self.assertLess(r["elapsed_s"], 3)

    def test_no_retry_after_cancellation(self):
        with tempfile.TemporaryDirectory() as t:
            cnt = Path(t) / "n"
            cnt.write_text("0")
            r = ISO.run_isolated(_retrying, {"count": str(cnt)}, timeout_s=0.4, grace_s=2.0)
            self.assertEqual(r["status"], "timeout")
            self.assertFalse(r["sigkill"], "the client should stop at the cancellation, before the grace ends")
            n = int(cnt.read_text())
            time.sleep(0.3)
            self.assertEqual(int(cnt.read_text()), n)

    def test_service_unavailable_is_bounded_inside_the_child(self):
        with tempfile.TemporaryDirectory() as t:
            cnt = Path(t) / "n"
            cnt.write_text("0")

            def bounded(arg, cancel):
                c = A.ApiClient(A.ScriptedTransport(lambda m, u, p, to: A.Response(503, {})), deadline_s=5,
                                policy=A.Policy(max_attempts=3, backoff_base_s=0.01, backoff_max_s=0.02, jitter_fraction=0.0), cancel=cancel)
                try:
                    c.get("https://x/y", api_method="m")
                except A.ApiError as e:
                    return {"kind": e.kind, "attempts": e.attempts}
            r = ISO.run_isolated(bounded, {}, timeout_s=5)
            self.assertEqual(r["data"], {"kind": "server_error", "attempts": 3})

    def test_processes_outside_the_group_are_never_signalled(self):
        bystander = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            r = ISO.run_isolated(_slow, {}, timeout_s=0.3, grace_s=0.3)
            self.assertEqual(r["status"], "timeout")
            self.assertIsNone(bystander.poll(), "a process outside the collector's group was signalled")
        finally:
            bystander.kill()
            bystander.wait()

    def test_budget_reserves_cleanup_and_refuses_to_start(self):
        now = [0.0]
        b = ISO.Budget(deadline_s=100, cleanup_reserve_s=30, clock=lambda: now[0])
        self.assertEqual(b.window(90, margin_s=2), 68)
        now[0] = 69
        self.assertEqual(b.window(90, margin_s=2), 0.0)
        r = ISO.run_isolated(_slow, {}, timeout_s=b.window(90))
        self.assertEqual(r["status"], "not_started")
        with self.assertRaises(ValueError):
            ISO.Budget(10, 10)

    def test_collector_fn_ends_before_the_kit_runner_wait(self):
        from eef.core import checkpoints as CK
        b = ISO.Budget(deadline_s=600, cleanup_reserve_s=60)
        log: list = []
        c = CK.Collector("blocked", ISO.collector_fn(_slow, b, timeout_s=3.0, grace_s=0.3, margin_s=0.5, log=log),
                         timeout_s=3.0, max_attempts=1)
        runner = CK.Runner(deadline_s=600, cleanup_reserve_s=60)
        rec = runner.run("preflight", [c])
        self.assertEqual(runner.abandoned, [], "the child must be stopped before the runner abandons the thread")
        self.assertEqual(log[0]["status"], "timeout")
        self.assertNotEqual(rec["status"], "measured")


def audit_ctx(script, independent=True, local=None):
    clock = A.FakeClock(0.0)
    mk = lambda: A.ApiClient(A.ScriptedTransport(script, clock=clock), deadline_s=30,  # noqa: E731
                             policy=A.Policy(max_attempts=2, backoff_base_s=0.1), clock=clock)
    return C.Ctx(client=mk, project="p", billing_account="<billing-account>",
                 audit_client=mk if independent else None, local_audit=(lambda: local) if local is not None else None)


LOCAL_OK = {"watcher": {"verdict": "stopped"}, "credentials": {"verdict": "revoked"}}


def deleted_world(m, u, p, t):
    if u.endswith("/projects/p"):
        return A.Response(200, {"state": "DELETE_REQUESTED"})
    if u.endswith("/billingInfo"):
        return A.Response(200, {"billingEnabled": False})
    if "budgets" in u:
        return A.Response(200, {})
    return A.Response(200, {})


class PostCleanupAudit(unittest.TestCase):
    def test_complete_only_with_positive_evidence_and_independent_identity(self):
        r = C.m13_post_cleanup(audit_ctx(deleted_world, local=LOCAL_OK))
        self.assertEqual(r["data"]["audit_status"], "audit-complete")
        self.assertEqual(r["identity"], "audit (owner)")
        r = C.m13_post_cleanup(audit_ctx(deleted_world, independent=False, local=LOCAL_OK))
        self.assertEqual(r["data"]["audit_status"], "audit-incomplete")
        self.assertTrue(any("not independent" in x for x in r["data"]["open"]))

    def test_403_and_project_404_are_unverifiable_never_absent(self):
        for status in (401, 403):
            r = C.m13_post_cleanup(audit_ctx(lambda m, u, p, t, s=status: A.Response(s, {}), local=LOCAL_OK))
            api = {k: v["verdict"] for k, v in r["data"]["checks"].items() if k in PC.AUDIT_METHODS}
            self.assertEqual(set(api.values()), {"unverifiable"})
            self.assertEqual(r["data"]["audit_status"], "audit-incomplete")
        r = C.m13_post_cleanup(audit_ctx(lambda m, u, p, t: A.Response(404, {}), local=LOCAL_OK))
        self.assertEqual(r["data"]["checks"]["project"]["verdict"], "unverifiable")
        self.assertNotIn("absent", [v["verdict"] for v in r["data"]["checks"].values()])

    def test_child_404_with_visible_parent_is_absent(self):
        def script(m, u, p, t):
            if "/instances" in u or "/serviceAccounts" in u:
                return A.Response(404, {})
            return deleted_world(m, u, p, t)
        r = C.m13_post_cleanup(audit_ctx(script, local=LOCAL_OK))
        self.assertEqual(r["data"]["checks"]["instances"]["verdict"], "absent")

    def test_unavailable_service_is_not_absence(self):
        def script(m, u, p, t):
            return A.Response(503, {}) if "/instances" in u else deleted_world(m, u, p, t)
        r = C.m13_post_cleanup(audit_ctx(script, local=LOCAL_OK))
        self.assertEqual(r["data"]["checks"]["instances"]["verdict"], "implied_by_project_deletion")
        self.assertEqual(r["data"]["audit_status"], "audit-incomplete")

    def test_residuals_fail_the_audit(self):
        def script(m, u, p, t):
            if u.endswith("/billingInfo"):
                return A.Response(200, {"billingEnabled": True})
            if "/instances" in u:
                return A.Response(200, {"items": [{"name": "left"}]})
            return deleted_world(m, u, p, t)
        r = C.m13_post_cleanup(audit_ctx(script, local=LOCAL_OK))
        self.assertEqual(r["data"]["audit_status"], "audit-failed")
        self.assertEqual(set(r["data"]["open"]), {"billing", "instances"})

    def test_incomplete_audit_is_not_presented_as_verified_cleanup(self):
        def script(m, u, p, t):
            return A.Response(403, {}) if "/instances" in u else deleted_world(m, u, p, t)
        d = C.m13_post_cleanup(audit_ctx(script, local=LOCAL_OK))["data"]
        self.assertEqual(d["audit_status"], "audit-incomplete")
        self.assertIn("NOT fully verified", d["cleanup_claim"])
        self.assertIn("billing", d["verified"])
        self.assertIn("instances", d["not_verified"])
        self.assertEqual(d["project_state"], "DELETE_REQUESTED")
        self.assertEqual([f["check"] for f in d["follow_up"]], ["instances"])
        self.assertIn("30-day", d["follow_up"][0]["when"])

    def test_campaign_budget_and_local_checks_required(self):
        r = C.m13_post_cleanup(audit_ctx(deleted_world, local={}))
        self.assertEqual(set(r["data"]["open"]), {"watcher", "credentials"})
        def budget_left(m, u, p, t):
            if "budgets" in u:
                return A.Response(200, {"budgets": [{"budgetFilter": {"projects": ["projects/p"]}}]})
            return deleted_world(m, u, p, t)
        r = C.m13_post_cleanup(audit_ctx(budget_left, local=LOCAL_OK))
        self.assertEqual(r["data"]["checks"]["budgets"]["verdict"], "present")

    def test_post_deletion_audit_read_uses_audit_identity(self):
        calls = {"evidence": 0, "audit": 0}
        clock = A.FakeClock(0.0)

        def mk(who):
            def script(m, u, p, t):
                calls[who] += 1
                return A.Response(200, {})
            return lambda: A.ApiClient(A.ScriptedTransport(script, clock=clock), deadline_s=10, clock=clock)
        ctx = C.Ctx(client=mk("evidence"), project="p", audit_client=mk("audit"))
        C.m10_audit(ctx, 0, 10, after_cleanup=True)
        C.m13_post_cleanup(ctx)
        self.assertEqual(calls["evidence"], 0)
        self.assertGreater(calls["audit"], 0)

    def test_identity_matrix_moves_post_cleanup_reads_to_owner(self):
        self.assertEqual(I.COLLECTOR_IDENTITY["M13"][0], "audit (owner)")
        self.assertEqual(I.COLLECTOR_IDENTITY["M10-after-deletion"][0], "audit (owner)")
        self.assertTrue(set(C.REGISTRY) <= {k.split("-")[0] for k in I.COLLECTOR_IDENTITY})
        self.assertFalse([p for _m, p, _ph, _w in PC.AUDIT_METHODS.values() if I.write_capable(p.split(" ")[0])])


W = SC.WRITER_APP_PREFIX + "run42"


def obs(t, exited, rows, retained, age=60.0, ok=True):
    return SC.Observation(t=t, client_exited=exited, activity_ok=ok, activity=rows, retained_bytes=retained, sample_age_s=age)


WROW = {"pid": 7, "application_name": W}
G = 1 << 30


class StopConfirmation(unittest.TestCase):
    def test_confirmed_when_all_three_criteria_hold(self):
        r = SC.assess([obs(0, False, [WROW], G), obs(30, True, [], G + 1), obs(60, True, [], G + 2)], W, 7)
        self.assertEqual((r["status"], r["action"], r["executed"]), ("confirmed", "continue_to_export", False))
        self.assertEqual(r["residual_retained_bytes"], G + 2)

    def test_session_still_present_or_unread_is_not_confirmed(self):
        r = SC.assess([obs(0, True, [WROW], G), obs(30, True, [WROW], G)], W, 7)
        self.assertEqual(r["status"], "pending")
        r = SC.assess([obs(0, True, [], G, ok=False), obs(30, True, [], G, ok=False)], W, 7)
        self.assertFalse(r["criteria"]["session_absent"])

    def test_campaign_name_with_other_pid_counts_as_writer_activity(self):
        # A-21.1: conservative; a restarted writer (new pid, same campaign-unique name) is still activity,
        # and a reused pid alone never decides presence or absence
        rows = [{"pid": 99, "application_name": W, "backend_start": "t2"}]
        r = SC.assess([obs(0, True, rows, G), obs(30, True, rows, G)], W, 7, backend_start="t1")
        self.assertFalse(r["criteria"]["session_absent"])
        self.assertTrue(r["writer_restarted"])
        reused = [{"pid": 7, "application_name": "someone-else"}]
        r = SC.assess([obs(0, True, reused, G), obs(30, True, reused, G)], W, 7)
        self.assertTrue(r["criteria"]["session_absent"])

    def test_confirmation_never_delays_cleanup(self):
        r = SC.assess([obs(0, False, [WROW], G), obs(40, False, [WROW], G)], W, 7, time_left_s=200, cleanup_need_s=170)
        self.assertEqual((r["deadline_s"], r["status"], r["action"]), (30, "unconfirmed", "escalate_early_cleanup"))
        self.assertIn("without delaying cleanup", r["reason"])
        r = SC.assess([obs(0, False, [WROW], G)], W, 7, time_left_s=100, cleanup_need_s=170)
        self.assertEqual((r["deadline_s"], r["action"]), (0.0, "escalate_early_cleanup"))

    def test_stale_or_missing_samples_cannot_show_stability(self):
        r = SC.assess([obs(0, True, [], G, age=900), obs(30, True, [], G, age=900), obs(200, True, [], None, age=None)], W, 7)
        self.assertFalse(r["criteria"]["retained_stable"])
        self.assertEqual((r["status"], r["action"]), ("unconfirmed", "escalate_early_cleanup"))
        self.assertIsNone(r["residual_retained_bytes"])

    def test_growth_without_writer_escalates(self):
        r = SC.assess([obs(0, True, [], G), obs(30, True, [], G + 200 * (1 << 20))], W, 7)
        self.assertEqual((r["status"], r["action"]), ("growing_without_writer", "escalate_early_cleanup"))

    def test_deadline_escalates_and_residual_never_assumed_to_fall(self):
        r = SC.assess([obs(0, False, [WROW], G), obs(190, False, [WROW], G)], W, 7)
        self.assertEqual(r["action"], "escalate_early_cleanup")
        self.assertIn("does not release retained WAL", r["residual_note"])

    def test_samples_too_close_do_not_count_as_two(self):
        r = SC.assess([obs(0, True, [], G), obs(5, True, [], G)], W, 7)
        self.assertFalse(r["criteria"]["retained_stable"])

    def test_non_unique_writer_name_refused(self):
        self.assertEqual(SC.assess([], "writer", 7)["status"], "refused")

    def test_stop_budget_is_a_hypothesis_with_failure_and_burst_rows(self):
        b = SC.stop_budget()
        self.assertEqual(b["status"], "hypothesis")
        self.assertIn("not a proven bound", b["guarantee"])
        self.assertEqual(len(b["rows"]), 4)
        self.assertTrue(all(r["fits_if_confirmed"] for r in b["rows"]))
        self.assertGreater(b["break_even_rate_if_stop_fails_gib_h"], 12.15)
        self.assertTrue(SC.ACTIVITY_SQL.lstrip().upper().startswith("SELECT"))


class M09Priority(unittest.TestCase):
    def test_skipped_under_pressure_security_failure_guard_or_cleanup(self):
        self.assertTrue(C.m09_allowed(3600)[0])
        for kw in ({"collection_remaining_s": 300}, {"collection_remaining_s": None}, {"collection_remaining_s": 3600, "security_ok": False},
                   {"collection_remaining_s": 3600, "guard_level": "stop_new_activity"},
                   {"collection_remaining_s": 3600, "cleanup_started": True}):
            with self.subTest(kw=kw):
                self.assertFalse(C.m09_allowed(**kw)[0])

    def test_no_permission_beyond_m08(self):
        self.assertEqual(C.METHODS["monitoring.timeSeries.list"][0], "monitoring.timeSeries.list")
        self.assertIn("monitoring.timeSeries.list", I.CUSTOM_ROLE["permissions"])
        self.assertEqual(len(I.CUSTOM_ROLE["permissions"]), 9)

    def test_skipped_m09_is_not_zero(self):
        clock = A.FakeClock(0.0)
        ctx = C.Ctx(client=lambda: A.ApiClient(A.ScriptedTransport(lambda m, u, p, t: A.Response(403, {}), clock=clock), deadline_s=5,
                                               clock=clock))
        r = C.m09_optional(ctx, 0, 60)
        self.assertEqual(r["status"], "not_collected")
        self.assertNotIn(0, [s.get("points") for s in r["data"]["series"]])


class SimulatedCampaignA21(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.s02b import campaign_sim
        cls.result = campaign_sim.run(None)

    def test_stop_audit_and_isolation_recorded(self):
        col = self.result["collection"]
        self.assertEqual((col["stop"]["status"], col["stop"]["executed"]), ("confirmed", False))
        self.assertEqual(col["results"]["M13"]["identity"], "audit (owner)")
        self.assertEqual(col["results"]["M13"]["data"]["audit_status"], "audit-incomplete")
        self.assertEqual(col["results"]["M10-after-deletion"]["identity"], "audit (owner)")
        runs = col["isolation"]["runs"]
        self.assertEqual([runs[k]["status"] for k in ("completes", "blocked", "cooperative")], ["ok", "timeout", "timeout"])
        self.assertTrue(all(r["survivors"] == 0 for r in runs.values()))
        ext = self.result["doc"]["extensions"]["pdr.gcp.s02b.collection/1.0"]
        self.assertEqual(ext["post_cleanup_audit"]["audit_status"], "audit-incomplete")
        self.assertEqual(ext["stop_confirmation"]["status"], "confirmed")


class FinOpsLedger(unittest.TestCase):
    def setUp(self):
        self.led = json.loads((ROOT / "cost/ledger.json").read_text())

    def test_manual_observation_is_preliminary_unattributed_and_not_spent(self):
        o = self.led["manual_observations"][0]
        self.assertEqual((o["original_currency"], o["total_as_displayed"]), ("BRL", 0.001592))
        self.assertAlmostEqual(sum(o["amounts_as_displayed"].values()), o["total_as_displayed"], places=6)
        self.assertIsNone(o["evidence_file"])
        self.assertFalse(o["counts_toward_spent"])
        self.assertIn("not attributed", o["attribution"])
        self.assertEqual(sum(self.led["spent_by_line"].values()), 0.0)

    def test_methodology_preserves_the_owner_figures(self):
        cur = self.led["methodology"]["current"]
        self.assertEqual((cur["global_budget_usd"], cur["authorized_envelopes_usd"], cur["s02b_proposed_envelope_usd"],
                          cur["exposure_if_s02b_authorized_usd"]), (50.0, 2.67, 0.50, 3.17))
        self.assertEqual(cur["reserve_usd"], {"value": 10.0, "authorized": False})
        self.assertEqual(cur["s02b_worst_case_usd"]["value"], 0.245)
        self.assertIsNone(cur["reconciled_usd"])
        self.assertEqual(round(self.led["authorized_envelopes"]["spikes_equivalence"]["authorized_exposure_total"] + 0.50, 2), 3.17)

    def test_s02b_estimate_unchanged_and_never_free(self):
        from tools.s02b import estimate
        e = estimate.estimate()
        self.assertEqual(e["worst_case_usd"], 0.245)
        self.assertTrue(e["envelope_sufficient"])
        self.assertIn("[P]", e["evidence_collection"]["collector_calls"]["other_api_calls_note"])
        self.assertAlmostEqual(e["evidence_collection"]["optional_monitoring_read_usd"], 0.000225)


if __name__ == "__main__":
    unittest.main()

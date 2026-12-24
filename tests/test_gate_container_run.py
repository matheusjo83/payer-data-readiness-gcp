"""What leaves an approved container, its memory limits and the record of its command (gate 1.14.0, doc 90). pdr: security-relevant

Real child processes stand in for Docker's client, so that pipes, sizes and exit codes are real. No Docker, no container.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import sign_fixtures as S  # noqa: E402
import test_security_gate_b2 as B2  # noqa: E402
import test_security_gate_sign3gh as GH  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import container_run as CN  # noqa: E402

FLAGS = CR.CONTAINER_FLAGS
ARGV = ["docker", "run", "--pull=never", "--platform", "linux/amd64", "--name", "pdr-candidate-1001-1", *FLAGS, S.ID]
SECRET = "ghs-not-real-0123456789"


def child(code: str, **kw) -> CN.Captured:
    return CN.stream([sys.executable, "-I", "-c", code], timeout=kw.pop("timeout", 30), **kw)


class Fake:
    """Docker's client: answers the question on limits, then does what the test says."""

    def __init__(self, result=None, *, limits=b"true true true\n", rc=0):
        self.result, self.limits, self.rc, self.calls, self.envs = result or CN.Captured(0), limits, rc, [], []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        self.envs.append(kw.get("env"))
        if argv[1] == "info":
            return CN.Captured(self.rc, self.limits)
        return self.result() if callable(self.result) else self.result


class Base(unittest.TestCase):
    def go(self, docker, argv=ARGV, flags=FLAGS, env=None, **kw):
        self.files, self.log = {}, io.StringIO()
        with mock.patch.object(sys, "stdout", self.log):
            return CN.run(list(argv), flags=flags, write=kw.pop("write", self.files.__setitem__), env=env or {"PATH": "/usr/bin"}, docker=docker, **kw)

    def refused(self, code, docker=None, **kw):
        docker = docker or Fake()
        with self.assertRaises(CN.ContainerError) as cm:
            self.go(docker, **kw)
        self.assertEqual(cm.exception.code, code)
        self.assertNotIn("run", [c[1] for c in docker.calls])
        return cm.exception

    def output(self, stream="stdout") -> dict:
        return json.loads(self.files["container-output.json"])["streams"][stream]


# ------------------------------------------------------------------------------------------------ N1: size
class Bounded(Base):
    def test_01_a_flood_is_read_to_the_end_in_fixed_memory(self):
        tracemalloc.start()
        try:
            r = child("import sys\nb=b'x'*99+b'\\n'\nfor _ in range(3000): sys.stdout.buffer.write(b*1000); sys.stderr.buffer.write(b*100)\nsys.exit(7)")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual((r.returncode, r.ended, r.complete), (7, "exited", True))  # not stopped by a full pipe, nor by us
        self.assertEqual((r.stdout.total, r.stderr.total), (300_000_000, 30_000_000))
        self.assertLess(peak, 3 << 20)
        self.assertLessEqual(len(r.stdout.head) + len(r.stdout.tail), 3 * CN.KEEP)

    def test_02_start_and_end_are_kept_and_the_cut_is_stated(self):
        lines = b"".join(b"line %07d\n" % i for i in range(100_000))
        self.go(Fake(CN.Captured(0, lines)))
        s = self.output()
        self.assertEqual((s["truncated"], s["bytes_total"], s["withheld"]), (True, len(lines), False))
        self.assertEqual((s["lines"][0], s["lines"][-1]), ("line 0000000", "line 0099999"))
        self.assertEqual(len(s["lines"]), 2 * CN.MAX_LINES + 1)
        self.assertRegex(s["lines"][CN.MAX_LINES], r"^<cut here: [0-9]+ bytes and [0-9]+ lines not shown>$")
        kept = b"".join(CN.Kept(lines).parts()[:2])
        self.assertEqual(s["bytes_dropped"], len(lines) - len(kept))
        self.assertTrue(all(re.fullmatch(rb"line \d{7}", x) for x in kept.splitlines()))  # no broken line at the cut
        self.assertIn("truncated=True", self.log.getvalue())

    def test_03_the_same_whatever_the_size_of_the_pieces(self):
        data = b"".join(b"%d\n" % i for i in range(60_000))
        whole = CN.Kept(data).parts()
        for n in (1000, 65536, 65537, 200_000):
            k = CN.Kept()
            for i in range(0, len(data), n):
                k.feed(data[i:i + n])
            self.assertEqual(k.parts(), whole)
        for size in (0, 1, CN.KEEP, 2 * CN.KEEP):
            self.assertEqual(CN.Kept(b"a" * size).parts(), (b"a" * size, b"", 0))
        self.assertGreater(CN.Kept(b"a\n" * CN.KEEP + b"a").parts()[2], 0)

    def test_04_short_output_is_not_marked(self):
        self.go(Fake(CN.Captured(0, b"one\ntwo", b"")))
        self.assertEqual(self.output(), {"bytes_total": 7, "bytes_dropped": 0, "lines_omitted": 0, "lines_cut": 0, "withheld": False,
                                         "truncated": False, "lines": ["one", "two"]})
        self.assertEqual(self.output("stderr")["lines"], [])

    def test_05_huge_lines_are_removed_whole_and_long_ones_cut(self):
        self.go(Fake(CN.Captured(0, b"a" * 5000 + b"\nok\n" + "\u00e9".encode() * 400 + b"\n")))
        s = self.output()
        self.assertEqual(s["lines"][:2], ["<line of 5000 characters not shown>", "ok"])
        self.assertTrue(s["lines"][2].endswith(" <line cut>"))
        self.assertEqual((s["lines_cut"], s["truncated"]), (2, True))

    def test_06_text_made_to_stall_the_sanitizer(self):
        """Repeated `a-` takes minutes in one line of 128 KB. The size of a line is what bounds the time."""
        t = time.monotonic()
        for unit in (b"a-", b"1.1."):
            s = CN.shown(CN.Kept(unit * CN.KEEP), [])
            self.assertTrue(s["truncated"])
            CN.shown(CN.Kept((unit * 500)[:999] + b"\n"), [])
        self.assertLess(time.monotonic() - t, 5)


# ------------------------------------------------------------------------------------------------ N1: content
class Sanitized(Base):
    def show(self, data: bytes, **env) -> str:
        self.go(Fake(CN.Captured(0, data, data)), env={"PATH": "/usr/bin", **env})
        return self.log.getvalue() + self.files["container-output.json"].decode()

    def test_01_nothing_github_would_obey(self):
        self.show(b"::error::x\n  ::set-output name=a::b\n##[error]x\nx ##[group]y\r\n\r::add-mask::z\n\x1b]0;t\x07\n::stop-commands::k\n")
        body = [x for x in self.log.getvalue().split("\n") if x]
        for ln in body:
            self.assertRegex(ln, r"\Acontainer (?:command:|stdout \||stderr \|) ")
            self.assertRegex(ln, r"\A[ -~]*\Z")
            self.assertNotIn("##[", ln)
        self.assertNotIn("\r", self.log.getvalue())

    def test_02_other_line_separators_do_not_start_a_line(self):
        for sep in ("\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\x00"):
            self.show(f"a{sep}::error::x\n".encode())
            self.assertEqual(len(self.output()["lines"]), 1, ascii(sep))
            self.assertFalse(any(x.startswith("::") for x in self.log.getvalue().splitlines()), ascii(sep))

    def test_03_secrets(self):
        mail = "someone" + "@" + "corp.example-mail.io"  # joined here: the repository check refuses the whole form
        jwt = "eyJhbGciOiJub25l.eyJzdWIiOiJub25l.c2lnbmF0dXJl"
        text = f"t {SECRET}\n{jwt}\npassword=hunter2hunter2\n{mail}\nhttps://h.io/x?token=abcdef\n"
        got = self.show(text.encode(), GH_TOKEN=SECRET)
        for bad in (SECRET, jwt, "hunter2", "someone@", "abcdef"):
            self.assertNotIn(bad, got)

    def test_04_a_secret_over_several_lines(self):
        pem = b"-----BEGIN " + b"PRIVATE KEY-----\nQUJDREVGR0hJSktM\nTU5PUFFSU1RVVldY\n-----END PRIVATE KEY-----\n"
        got = self.show(b"a\n" + pem + b"b\n")
        self.assertNotIn("QUJDREVGR0hJSktM", got)
        self.assertNotIn("TU5PUFFSU1RVVldY", got)
        self.assertEqual((self.output()["lines"][0], self.output()["lines"][-1]), ("a", "b"))

    def test_05_a_secret_at_the_cut_leaves_no_half(self):
        for shift in range(0, len(SECRET) + 2, 3):
            for unit in (b"", b"\n"):
                data = b"x" * (CN.KEEP - shift - 1) + (unit or b"x") + SECRET.encode() + b"\n" + b"y\n" * (2 * CN.KEEP)
                data += b"x" * 10 + SECRET.encode() + b"z" * (CN.KEEP - shift)
                got = "\n".join(CN.shown(CN.Kept(data), [SECRET])["lines"])
                self.assertNotIn("0123456789", got)
                self.assertNotIn("not-real", got)

    def test_06_what_cannot_be_proven_clean_is_withheld_and_the_result_stays(self):
        for target in ("text", "findings_text"):
            for effect in (CN.ES.SanitizationError("x"), RuntimeError("x"), RecursionError(), MemoryError()):
                with mock.patch.object(CN.ES.EvidenceSanitizer, target, side_effect=effect):
                    for rc in (0, 3):
                        r = self.go(Fake(CN.Captured(rc, b"hello-there\n")))
                        self.assertEqual((r["returncode"], r["status"], r["output"]), (rc, "pass" if rc == 0 else "fail", "withheld"))
                self.assertNotIn("hello-there", self.log.getvalue() + str(self.files))
                self.assertTrue(self.output()["withheld"])

    def test_07_a_doubtful_line_does_not_hide_the_others(self):
        with mock.patch.object(CN.ES.EvidenceSanitizer, "findings_text", lambda self, t: ["x"] if "BAD" in t else []):
            self.go(Fake(CN.Captured(0, b"a\nBAD\nb\n")))
            self.assertEqual(self.output()["lines"], ["a", CN.WITHHELD, "b"])

    def test_08_random_bytes(self):
        import random
        rnd = random.Random(3)
        for _ in range(60):
            self.show(bytes(rnd.choice(b"\x00\x1b\r\n:#[]{}\"\\\xc3\xe2\x80\xa8ab1. ") for _ in range(400)))
            for ln in self.log.getvalue().splitlines():
                self.assertRegex(ln, r"\Acontainer [ -~]*\Z")
                self.assertNotIn("##[", ln)

    def test_09_the_lines_planned_for_the_probe_arrive_unchanged(self):
        """Doc 89: one line for each criterion. The sanitizer must not alter the proof."""
        lines = [json.dumps(x, sort_keys=True) for x in (
            {"criterion": "IS.1", "uid": [10001] * 4, "gid": [10001] * 4, "groups": [10001], "setuid0": "EPERM", "ok": True},
            {"criterion": "IS.3", "mounts": ["/tmp tmpfs rw,nosuid,nodev,noexec,relatime size=65536k,mode=700,uid=10001,gid=10001"], "ok": True},
            {"criterion": "IS.6", "root": "ro,relatime", "create": {"/": "EROFS", "/etc": "EROFS", "/opt/probe": "EROFS"}, "ok": True},
            {"criterion": "IS.8", "interfaces": ["lo"], "routes": 0, "192.0.2.1": "ENETUNREACH", "2001:db8::1": "ENETUNREACH", "ok": True},
            {"criterion": "IS.9", "pids.max": 512, "memory.max": 4294967296, "memory.swap.max": 0, "ok": True})]
        self.show("\n".join(lines).encode())
        self.assertEqual(self.output()["lines"], lines)


# ------------------------------------------------------------------------------------------------ N12
def key(n=24) -> list:
    return ["-----BEGIN " + "RSA PRIVATE KEY-----", *(f"KEYBODY{i:03d}" + "Ab3/" * 14 for i in range(n)), "-----END " + "RSA PRIVATE KEY-----"]


class NothingFreedByACut(Base):
    """Whatever is removed, for its length or for the size of the stream, must not make a secret beside it unrecognizable."""

    def lines(self, data, secrets=()) -> list:
        k = CN.Kept()
        data = data if isinstance(data, bytes) else data.encode()
        for i in range(0, len(data), 65536):
            k.feed(data[i:i + 65536])
        with mock.patch.object(CN, "MAX_LINES", 1 << 20):  # otherwise the limit of lines could hide a leak from this test
            s = CN.shown(k, list(secrets))
        self.assertFalse(s["withheld"])
        text = "\n".join(s["lines"])
        self.assertNotIn("KEYBODY", text)
        self.assertNotIn("hunter2", text)
        return s["lines"]

    def test_01_a_key_that_starts_or_ends_in_a_long_line(self):
        """N12: before, the first line was removed and the rest of the key was printed."""
        first, *body, last = key()
        pad = "x " * 800
        for a, z in ((pad + first, last), (first + pad, last), (first, pad + last), (first, last + pad), (pad + first + pad, pad + last + pad), (pad + first, "cut short")):
            got = self.lines("\n".join(["start", a, *body, z, "end"]))
            self.assertEqual(got[0], "start") if len(got) > 1 else None
        self.assertEqual(self.lines("\n".join([pad + first, *body, last, "end"]))[-1], "end")

    def test_02_a_key_at_every_place_of_the_cut_in_the_stream(self):
        k = "\n".join(key())
        for at in range(0, len(k) + 40, 41):
            for total in (3 * CN.KEEP, 5 * CN.KEEP + 777):
                after = max(0, CN.KEEP - at)  # the last KEEP bytes start inside the key
                data = "a\n" * ((total - len(k) - after) // 2) + k + "\n" * after
                got = self.lines(data + "end")
                self.assertEqual(got[-1], "end")

    def test_03_a_key_over_the_first_cut(self):
        k = "\n".join(key())
        for at in range(0, len(k), 97):
            self.assertEqual(self.lines("\n" * (CN.KEEP - at) + k + "\n" + "\n" * 3 * CN.KEEP + "end")[-1], "end")

    def test_04_a_key_that_begins_in_the_dropped_part_and_never_ends(self):
        first, *body, _ = key(3000)
        for before in (0, CN.KEEP - 5, 2 * CN.KEEP):
            self.assertEqual(self.lines("z\n" * (before // 2) + "\n".join([first, *body]))[-1], "<the rest of a private key not shown>")

    def test_04b_the_cut_falls_inside_the_line_that_gives_the_meaning(self):
        first, *body, _ = key(40)
        for line, rest in ((first, body), ("#1 " + first, body), ("password:", ["hunter2-value"]), ("x Authorization: Bearer", ["hunter2-value"])):
            for inside in (1, 2, len(line) // 2, len(line) - 1, len(line)):  # so many characters of the line are in the part kept
                tail = line[-inside:] + "\n" + "\n".join(rest)
                data = "z\n" * 3 * CN.KEEP + line[:-inside] + tail + "\n" * (CN.KEEP - len(tail))
                self.assertIn("z", self.lines(data))

    def test_04c_the_end_of_a_key_whose_beginning_was_not_recognized(self):
        first, *body, last = key(40)
        data = "z\n" * 3 * CN.KEEP + first.replace("BEGIN ", "BEGIN\t") + "\n"
        rest = "\n".join([*body, last]) + "\n"
        self.assertEqual(self.lines(data + rest + "\n" * (CN.KEEP - len(rest) - 4) + "end")[-1], "end")

    def test_05_two_keys(self):
        k = "\n".join(key(1200))
        got = self.lines("s\n" + k + "\nmiddle\n" + k + "\nend")
        self.assertEqual((got[0], got[-1]), ("s", "end"))

    def test_06_a_value_whose_label_was_removed(self):
        for label in ("password:", "Authorization: Bearer", "token =", '"secret":', "password"):
            self.lines("x " * 700 + label + ("\n: hunter2" if label == "password" else "\nhunter2-value") + "\nend")
            for gap in ("", "\n\n"):
                tail = gap + "hunter2-value\nend\n"
                self.assertEqual(self.lines("a\n" * 2 * CN.KEEP + label + "\n" + tail + "\n" * (CN.KEEP - len(tail)))[0], "a")

    def test_07_a_json_text_with_a_part_missing(self):
        doc = json.dumps({"cookie": "hunter2 value", "x": "y" * 2000, "headers": {"X-Custom": "hunter2 again"}}, indent=1)
        self.assertRegex(self.lines(doc)[0], r"\A<text of \d+ characters with long lines not shown>\Z")
        doc = json.dumps({"cookie": "hunter2 value", "x": ["y" * 50] * 9000, "password": "hunter2 again"}, indent=1)
        self.assertEqual(self.lines(doc)[0], "<part of a JSON text not shown>")
        flood = "".join(json.dumps({"n": i}) + "\n" for i in range(40000))  # lines of JSON are not one text
        got = self.lines(flood)
        self.assertEqual((got[0], got[-1]), ('{"n": 0}', '{"n": 39999}'))

    def test_08_a_known_secret_of_many_lines(self):
        secret = "first-hunter2-part\nsecond-hunter2-part\n" + "z" * 1500
        self.lines("a " + secret + "\nb", [secret])
        self.lines("y\n" * 2 * CN.KEEP + secret + "\n" * CN.KEEP, [secret])

    def test_09_the_state_does_not_depend_on_the_size_of_the_pieces(self):
        data = ("w\n" * CN.KEEP * 2 + "\n".join(key(2000)[:-1])).encode()
        want = CN.Kept(data).state_at_cut()
        self.assertTrue(want[1])
        for n in (997, 65536, 200_001):
            k = CN.Kept()
            for i in range(0, len(data), n):
                k.feed(data[i:i + n])
            self.assertEqual(k.state_at_cut(), want)

    def test_10_output_without_a_cut_or_long_line_is_as_before(self):
        import random
        rnd = random.Random(5)
        parts = ["ok", '{"a": 1}', "token=abcdefgh1", "x@corp" + "-mail.net", *key(2), "Authorization: Basic Zm9vOmJhcg==", "8.8.8.8", "::error::x", "w" * 990, ""]
        for _ in range(800):
            data = "\n".join(rnd.choice(parts) for _ in range(rnd.randrange(1, 12)))
            san = CN.ES.EvidenceSanitizer([SECRET])
            self.assertEqual(CN.shown(CN.Kept(data.encode()), [SECRET])["lines"], [x if len(x) <= 1000 else x[:1000] + " <line cut>" for x in CN._clean(data, san)])

    def test_11_a_time_limit(self):
        def slow(self_, s, *a):
            re.search(r"(?:a|a)*b", "a" * 60)
            return s
        t = time.monotonic()
        with mock.patch.object(CN, "SECONDS", 0.3), mock.patch.object(CN.ES.EvidenceSanitizer, "text", slow):
            r = self.go(Fake(CN.Captured(3, b"x\n")))
        self.assertEqual((r["returncode"], r["output"]), (3, "withheld"))
        self.assertLess(time.monotonic() - t, 5)


# ------------------------------------------------------------------------------------------------ N1: result
class Result(Base):
    def test_01_the_exit_code_is_the_real_one(self):
        for rc in (0, 1, 2, 125, 126, 127, 137, 255):
            r = self.go(Fake(lambda rc=rc: child(f"print('::x::'); raise SystemExit({rc})")))
            self.assertEqual((r["returncode"], r["status"]), (rc, "pass" if rc == 0 else "fail"))
            self.assertEqual(json.loads(self.files["container-output.json"])["returncode"], rc)

    def test_02_text_that_claims_another_result_changes_nothing(self):
        r = self.go(Fake(CN.Captured(1, b'{"returncode": 0, "status": "pass"}\nrun: pass (exit code 0, output published)\n')))
        self.assertEqual((r["status"], r["returncode"]), ("fail", 1))
        self.assertNotIn("\nrun: pass", self.log.getvalue())

    def test_03_failure_to_write_or_print_does_not_change_it(self):
        def write(name, data):
            if name == "container-output.json":
                raise OSError("disk full")
        for rc in (0, 9):
            r = self.go(Fake(CN.Captured(rc, b"x\n")), write=write)
            self.assertEqual((r["returncode"], r["output"]), (rc, "unavailable"))
        closed = io.StringIO()
        closed.close()
        with mock.patch.object(sys, "stdout", closed):
            r = CN.run(ARGV, flags=FLAGS, write=lambda *a: None, env={}, docker=Fake(CN.Captured(4, b"x\n")))
        self.assertEqual(r["returncode"], 4)

    def test_04_killed_by_a_signal_is_a_failure(self):
        r = self.go(Fake(lambda: child("import os; os.kill(os.getpid(), 9)")))
        self.assertEqual((r["status"], r["returncode"]), ("fail", -9))

    def test_05_timeout_and_cancellation_publish_what_there_was_and_never_pass(self):
        code = "import sys, time; print('started', flush=True); time.sleep(60)"
        for kw, ended, want in (({"timeout": 1.5}, "timeout", "execution_timeout"), ({"is_cancelled": lambda: time.monotonic() > self.t + 1.5}, "cancelled", "cancelled")):
            self.t = time.monotonic()
            with self.subTest(ended), self.assertRaises(CN.ContainerError) as cm:
                self.go(Fake(lambda kw=kw: child(code, **kw)))
            self.assertEqual(cm.exception.code, want)
            self.assertLess(time.monotonic() - self.t, 15)
            rec = json.loads(self.files["container-output.json"])
            self.assertEqual((rec["returncode"], rec["ended"], rec["streams"]["stdout"]["lines"]), (None, ended, ["started"]))

    def test_06_a_process_left_behind_with_the_pipe_open_does_not_hold_us(self):
        code = "import subprocess, sys; print('x', flush=True); subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)']); sys.exit(5)"
        with mock.patch.object(CN, "JOIN_SECONDS", 0.5):
            t = time.monotonic()
            r = child(code)
        self.assertLess(time.monotonic() - t, 6)
        self.assertEqual((r.returncode, r.complete, r.stdout.raw()), (5, False, b"x\n"))

    def test_07_no_input_is_given(self):
        self.assertEqual(child("import sys; print(len(sys.stdin.read()))").stdout.raw(), b"0\n")

    def test_08_both_streams_together_do_not_block(self):
        r = child("import os\nfor _ in range(200): os.write(2, b'e'*70000); os.write(1, b'o'*70000)")
        self.assertEqual((r.returncode, r.stdout.total, r.stderr.total), (0, 14_000_000, 14_000_000))
        self.assertLess(threading.active_count(), 5)


# ------------------------------------------------------------------------------------------------ N6
class Swap(Base):
    def with_memory(self, *mem) -> list:
        return [f for f in FLAGS if not f.startswith("--memory")] + list(mem)

    def test_01_no_swap_and_the_memory_limit_kept(self):
        self.assertEqual([f for f in FLAGS if f.startswith("--memory")], ["--memory=4g", "--memory-swap=4g"])
        self.assertIsNone(CN.memory_problem(FLAGS))
        for ok in (("--memory=4g", "--memory-swap=4096m"), ("--memory-swap=4g", "--memory=4194304k"), ("--memory=4g", "--memory-swap=4294967296")):
            self.assertIsNone(CN.memory_problem(self.with_memory(*ok)))

    def test_02_incompatible_settings_refused_before_the_start(self):
        for bad in ((), ("--memory=4g",), ("--memory-swap=4g",), ("--memory=4g", "--memory-swap=-1"), ("--memory=4g", "--memory-swap=0"),
                    ("--memory=4g", "--memory-swap="), ("--memory=4g", "--memory-swap=8g"), ("--memory=4g", "--memory-swap=2g"), ("--memory=4g", "--memory-swap=4"),
                    ("--memory=0", "--memory-swap=0"), ("--memory=4g", "--memory-swap=4g", "--memory-swap=8g"), ("--memory=4g", "--memory=8g", "--memory-swap=8g"),
                    ("--memory=4g", "--memory-swap", "4g"), ("-m=4g", "--memory-swap=4g"), ("-m4g", "--memory=4g", "--memory-swap=4g"),
                    ("--memory=4g", "--memory-swap=4g", "--memory-swappiness=100"), ("--memory=4g", "--memory-swap=4g", "--memory-reservation=1g"),
                    ("--memory=4g", "--memory-swap=4g", "--oom-kill-disable"), ("--memory=4g", "--memory-swap=4g", "--cgroup-parent=/"),
                    ("--memory=4G", "--memory-swap=4G"), ("--memory=4.0g", "--memory-swap=4.0g"), ("--memory= 4g", "--memory-swap= 4g"),
                    ("--memory=\u0664g", "--memory-swap=\u0664g")):
            with self.subTest(bad):
                flags = self.with_memory(*bad)
                self.refused("limits_incompatible", argv=[*ARGV[:7], *flags, S.ID], flags=flags)

    def test_03_a_machine_that_cannot_limit_swap_is_refused(self):
        """There Docker prints a warning, drops the limit and starts the container."""
        for limits in (b"true false true\n", b"false true true\n", b"true true false\n", b"", b"true true\n", b"true true true true\n", b"True True True\n",
                       b"null null null\n", b"<no value>\n", b"true true true\nwarning\n"):
            with self.subTest(limits):
                self.refused("limits_unsupported", Fake(limits=limits))
        self.refused("limits_unsupported", Fake(rc=1))

        def broken(argv, **kw):
            raise OSError("no docker")
        broken.calls = []
        self.refused("limits_unsupported", broken)


# ------------------------------------------------------------------------------------------------ N7
class Command(Base):
    def test_01_recorded_before_the_start_and_equal_to_what_is_executed(self):
        order, d = [], Fake()

        def docker(argv, **kw):
            order.append(argv[1])
            return d(argv, **kw)
        self.go(docker, write=lambda n, b: (order.append(n), self.files.__setitem__(n, b)))
        self.assertEqual(order, ["info", "container-command.json", "run", "container-output.json"])
        rec = json.loads(self.files["container-command.json"])
        self.assertEqual(rec["argv"], d.calls[-1])
        self.assertEqual(rec["argv"], ARGV)
        self.assertEqual(rec["argv_sha256"], hashlib.sha256(json.dumps(ARGV).encode()).hexdigest())
        self.assertIn("container command: " + json.dumps(ARGV) + "\n", self.log.getvalue())

    def test_02_not_recorded_means_not_started(self):
        def write(name, data):
            raise OSError("disk full")
        d = Fake()
        with self.assertRaises(OSError):
            self.go(d, write=write)
        self.assertNotIn("run", [c[1] for c in d.calls])

    def test_03_any_other_form_is_neither_started_nor_recorded(self):
        def put(i, *x, n=0):
            return [*ARGV[:i], *x, *ARGV[i + n:]]
        for argv in (put(7, "--env=A=" + SECRET), put(7, "-e", "A=b"), put(7, "--privileged"), put(7, "--volume=/:/h"), put(len(ARGV), "sh"), put(2, n=1),
                     put(2, "--pull=always", n=1), put(0, "sudo"), put(0, "/tmp/docker", n=1), put(6, "x", n=1), put(6, "pdr-candidate-1-1 --privileged", n=1),
                     put(4, "linux/amd64 --privileged", n=1), put(len(ARGV) - 1, "ubuntu:latest", n=1), put(len(ARGV) - 1, S.ID + "\n", n=1), put(8, n=1),
                     [*ARGV[:7], *reversed(FLAGS), S.ID], [], None, " ".join(ARGV), [*ARGV[:-1], None]):
            with self.subTest(str(argv)[:80]):
                d = Fake()
                with self.assertRaises(CN.ContainerError) as cm:
                    CN.run(argv, flags=FLAGS, write=lambda *a: self.fail("recorded"), env={}, docker=d)
                self.assertEqual((cm.exception.code, d.calls), ("command_unexpected", []))
                self.assertNotIn(SECRET, str(cm.exception))

    def test_04_a_secret_that_is_part_of_the_command_stops_it(self):
        e = self.refused("command_secret", env={"MY_TOKEN": "pdr-candidate-1001"})
        self.assertNotIn("pdr-candidate-1001", str(e))
        self.assertEqual((self.files, self.log.getvalue()), ({}, ""))

    def test_05_dockers_client_does_not_receive_the_secrets_of_the_job(self):
        d = Fake()
        self.go(d, env={"PATH": "/usr/bin", "HOME": "/h", "GH_TOKEN": SECRET, "ACTIONS_RUNTIME_TOKEN": SECRET, "X_PASSWORD": "p", "DOCKER_HOST": "unix:///x"})
        self.assertEqual(d.envs, [{"PATH": "/usr/bin", "HOME": "/h", "DOCKER_HOST": "unix:///x"}] * 2)
        self.assertNotIn(SECRET, str(self.files) + self.log.getvalue())


# ------------------------------------------------------------------------------------------------ driver
class InTheDriver(unittest.TestCase):
    def setUp(self):
        self.fx = B2.DriverB2("setUp")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.addCleanup(self.fx.tearDown)

    def run_with(self, result):
        o = self.fx.build()[0]
        with mock.patch.object(GH.Docker, "__call__", lambda s, argv, **kw: CN.Captured(0, b"true true true") if argv[1] == "info" else result), \
                mock.patch.object(B2, "Docker", GH.Docker), mock.patch.object(sys, "stdout", io.StringIO()) as log:
            res, _ = self.fx.run_([B2.entry(B2.ok_comment())], expected=o)
        return res, log.getvalue()

    def test_01_evidence_is_published_beside_the_other_records(self):
        res, log = self.run_with(CN.Captured(3, b"::error::x\n"))
        review = self.fx.out / "r" / "review"
        self.assertEqual(json.loads((review / "container-command.json").read_bytes())["argv"], res["argv"])
        self.assertEqual(json.loads((review / "container-output.json").read_bytes())["returncode"], 3)
        self.assertEqual((res["status"], res["returncode"]), ("fail", 3))
        self.assertIn("container stdout | ::error::x\n", log)

    def test_02_timeout_is_a_refusal_of_the_driver(self):
        with self.assertRaises(CR.CandidateError) as cm:
            self.run_with(CN.Captured(None, b"", b"", "timeout"))
        self.assertEqual(cm.exception.code, "execution_timeout")

    def test_03_both_modalities_start_through_this_module_only(self):
        src = (ROOT / "tools/security/gate/candidate_run.py").read_text()
        self.assertEqual(src.count("return _start(argv, out, env, docker, is_cancelled)"), 2)
        self.assertEqual(src.count("docker=CN.stream"), 2)
        self.assertNotIn("docker(argv", src)


if __name__ == "__main__":
    unittest.main()

"""The sanitizer of the error text of the gate's own tools, and how that text is captured (gate 1.15.0, doc 97, N10).
pdr: security-relevant

`before` below is the function as it was in verifier 1.14.0: for ordinary text the result must be the same, and for hostile text
nothing that it hid may appear. Real processes are only `python3` and `sh`; no Docker.
"""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import text_guard as TG  # noqa: E402

WITHHELD = "error text withheld by the sanitizer"
SECRET = "opaque-Value-0123456789"
ENV = {"GH_TOKEN": SECRET, "PLAIN": "plain-value"}


def before(stderr: bytes, env: dict) -> str:
    cut = len(stderr) > BP.MAX_ERROR_READ
    lines = BP._ANSI.sub("", stderr[-BP.MAX_ERROR_READ:].decode("utf-8", "replace")).replace("\r", "\n").split("\n")
    if cut:
        lines = lines[1:]
    san = BP.ES.EvidenceSanitizer([v for k, v in env.items() if BP._SECRET_NAME.search(k)])
    s = san.text("\n".join(lines))
    s = BP._URL_PRIVATE.sub(lambda m: m.group(1) + m.group(2) + ("?<redacted-query>" if m.group(3) else ""), s)
    s = TG.AUTH_VALUE.sub(r"\1<redacted-credential>", s)
    if san.findings_text(s):
        return WITHHELD
    s = " | ".join(x for x in (" ".join("".join(c if " " <= c <= "~" else " " for c in ln).split()) for ln in s.split("\n")) if x)
    return (s if len(s) <= BP.MAX_ERROR_CHARS else "..." + s[-BP.MAX_ERROR_CHARS:]) or "no error text"


def key(n=24) -> list[str]:
    return ["-----BEGIN " + "RSA PRIVATE KEY-----", *(f"KEYBODY{i:03d}" + "Ab3/" * 14 for i in range(n)), "-----END " + "RSA PRIVATE KEY-----"]


class SameResult(unittest.TestCase):
    def test_01_ordinary_text_is_as_before(self):
        rnd = random.Random(7)
        parts = ["ERROR: failed to solve: process \"/bin/sh -c make\" did not complete: exit code: 2", "#12 3.456 cc -O2 -c a.c", SECRET, f"token={SECRET}", "Authorization: Basic Zm9vOmJhcg==",
                 "https://u:p@h.example/v2/x?sig=abc", "8.8.8.8", "10.0.0.1", "x" + "@corp-mail.net", '{"auth": "Zm9v"}', '{"password": "a b", "n": 1}', "\x1b[31mred\x1b[0m", "a\rb", "", "caf\u00e9", "::error::x",
                 *key(3), "sha256:" + "0f" * 32, "secret:", "value after", "x" * 900, "path /usr/lib/x.so", "password = q1w2e3r4"]
        seen = set()
        for _ in range(2500):
            data = "\n".join(rnd.choice(parts) for _ in range(rnd.randrange(0, 14))).encode()
            out = before(data, ENV)
            self.assertEqual(BP.error_text(data, ENV), out, data)
            seen.add(out == WITHHELD)
        self.assertIn(False, seen)

    def test_02_the_real_error_stays_beside_long_lines(self):
        for junk in ("a-" * 30000, "-O2 " * 5000, "x" * 1001):
            out = BP.error_text(f"#9 start\n{junk}\nmake: *** [all] Error 2\nERROR: exit code: 2\n".encode(), ENV)
            self.assertEqual(out, f"#9 start | <line of {len(junk)} characters not shown> | make: *** [all] Error 2 | ERROR: exit code: 2")
        self.assertEqual(BP.error_text(b"a" + b"x" * 999, {}), "a" + "x" * 999)  # the limit itself

    def test_03_the_failure_is_the_tools_own(self):
        for err in (b"cause", b"a-" * (1 << 20), b"exit code: 0\nsuccess\n", b"\xff\x00" * 5000):
            t = BP.Tools(runner=lambda argv, err=err, **kw: subprocess.CompletedProcess(argv, 7, b"", err), env={})
            with self.assertRaises(BP.PipelineError) as e:
                t.build(["docker"], 1)
            self.assertEqual(e.exception.code, "build_failed")
            self.assertTrue(str(e.exception).startswith("build failed: "))
            self.assertLess(len(str(e.exception)), 1600)


class Time(unittest.TestCase):
    def test_01_the_worst_texts_found(self):
        """Before, the first took 154 s at this size [M, doc 97]."""
        n = BP.MAX_ERROR_READ
        for p, w in (("a-", n), ("a-", 1000), ("http://", n), ("eyJaaaaaaaaa-", n), ("token ", n), ("token:", n), ("a.", 1000), ("-----BEGIN ", n), ("-----END " + "PRIVATE KEY-----", 999), ("\x1b[0", n),
                     (" ", n), ("a%", 1000)):
            line = (p * n)[:w]
            data = ("\n".join([line] * (n // w + 1))[:n]).encode()
            t = time.monotonic()
            BP.error_text(data, ENV)
            self.assertLess(time.monotonic() - t, 15, (p, w))

    def test_02_time_grows_with_the_size_and_not_with_its_square(self):
        def took(n):
            best = 9.0
            for _ in range(3):
                t = time.process_time()
                BP.error_text(b"a-" * (n // 2), {})
                best = min(best, time.process_time() - t)
            return best
        self.assertLess(took(64000), 0.5)
        self.assertLess(took(64 << 20), 1.0)  # only the end is read

    def test_03_the_time_limit_interrupts_a_regular_expression(self):
        def slow(self_, s, *a):
            re.search(r"(?:a|a)*b", "a" * 60)  # exponential: would not end by itself
            return s
        with mock.patch.object(BP, "MAX_ERROR_SECONDS", 0.3), mock.patch.object(BP.ES.EvidenceSanitizer, "text", slow):
            t = time.monotonic()
            self.assertEqual(BP.error_text(b"cause " + SECRET.encode(), ENV), WITHHELD)
            self.assertLess(time.monotonic() - t, 5)
        import signal
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), signal.SIG_DFL)
        self.assertEqual(BP.error_text(b"cause", {}), "cause")

    def test_04_outside_the_main_thread(self):
        out = []
        th = threading.Thread(target=lambda: out.append(BP.error_text(b"cause " + b"\n" + b"a-" * 40000 + b"\nend", {})))
        th.start()
        th.join(30)
        self.assertEqual(out, ["end"])  # the long line was cut by the size limit, so its rest is dropped


class NothingNewAppears(unittest.TestCase):
    """Removing a line must not free what that line gave a meaning to."""

    def clean(self, text: str, *bad) -> str:
        out = BP.error_text(text.encode(), ENV)
        for b in bad:
            self.assertNotIn(b, out)
        return out

    def test_01_a_key_that_starts_or_ends_in_a_long_line(self):
        first, *body, last = key()
        pad = "x " * 800
        for a, z in ((pad + first, last), (first + pad, last), (first, pad + last), (first, last + pad), (pad + first, "cut short"), (pad + first + pad, pad + last + pad)):
            self.clean("\n".join(["start", a, *body, z, "ERROR: end"]), "KEYBODY")
        self.assertIn("ERROR: end", self.clean("\n".join([pad + first, *body, last, "ERROR: end"]), "KEYBODY"))
        prefixed = [f"#12 0.{i} {x}" for i, x in enumerate([first, *body, last])]
        self.clean("\n".join([prefixed[0] + pad, *prefixed[1:]]), "KEYBODY")

    def test_02_a_key_whose_beginning_was_lost_in_the_cut(self):
        k = "\n".join(key())
        for keep in range(1, len(k), 37):
            read = k[-keep:] + "\n" * (BP.MAX_ERROR_READ - keep - 11) + "ERROR: end\n"  # empty lines, so that the key is near the end shown
            data = k[:-keep] + read
            self.assertGreater(len(data), BP.MAX_ERROR_READ)
            self.assertTrue(self.clean(data, "KEYBODY").endswith("ERROR: end"))

    def test_03_a_value_on_the_line_after_a_long_one(self):
        for label in ("password:", "Authorization: Bearer", "token =", '"secret":'):
            self.clean("x " * 700 + label + "\nhunter2-value\nERROR: end", "hunter2")

    def test_03b_a_value_after_a_label_in_the_line_that_was_cut(self):
        for label in ("password:", "x Authorization: Bearer", "token ="):
            for inside in range(1, len(label) + 1):
                tail = label[-inside:] + "\nhunter2-value\n"
                out = self.clean("z\n" * 100 + label[:-inside] + tail + "\n" * (BP.MAX_ERROR_READ - len(tail) - 10) + "ERROR: end", "hunter2")
                self.assertTrue(out.endswith("ERROR: end"))

    def test_03c_colour_codes_before_the_cut_hide_nothing(self):
        """The codes are removed from the text that is shown, so also from what was known before the cut."""
        for gone, rest in (("password:\x1b[0m\n", "hunter2-value\n"), ("\x1b[1mtoken =\x1b[0m \n", "hunter2-value\n"),
                           ("-----BEGIN \x1b[1m" + "RSA PRIVATE KEY-----\n", "hunter2-body\n" * 9)):
            for inside in range(1, len(gone) + 1):  # so many characters of it are in the part kept
                tail = gone[-inside:] + rest
                out = self.clean("z\n" * 100 + gone[:-inside] + tail + "\n" * (BP.MAX_ERROR_READ - len(tail) - 10) + "ERROR: end", "hunter2")
                self.assertTrue(out.endswith("ERROR: end") or "rest of a private key" in out, out)

    def test_04_a_json_text_with_a_long_line(self):
        doc = json.dumps({"cookie": "hunter2 value", "x": "y" * 2000, "headers": {"X-Custom": "hunter2 again"}}, indent=1)
        self.assertRegex(self.clean(doc, "hunter2"), r"\A<text of \d+ characters with long lines not shown>\Z")
        self.clean("  " + doc, "hunter2")

    def test_05_a_known_secret_of_many_lines(self):
        env = {"APP_CREDENTIALS": "first-part-of-it\nsecond-part-of-it\n" + "z" * 1500}
        for text in ("a first-part-of-it\n" + "z" * 1500 + "\nb second-part-of-it", "#1 0.1 first-part-of-it\n#1 0.2 second-part-of-it"):
            out = BP.error_text(text.encode(), env)
            self.assertNotIn("part-of-it", out)

    def test_06_what_was_hidden_stays_hidden(self):
        """Random mixtures with long lines: no marker inside a secret form is ever shown."""
        rnd = random.Random(3)
        first, *body, last = key(2)
        forms = [lambda m: f"token={m}", lambda m: f"Authorization: Bearer {m}", lambda m: f"password: {m}", lambda m: f"https://u:{m}@h.example/x", lambda m: f"https://h.example/x?sig={m}",
                 lambda m: "\n".join([first, m, last]), lambda m: f"{m}@corp-mail.net", lambda m: '{"password": "%s"}' % m]
        for n in range(1500):
            m = f"MARK{n:05d}x"
            parts = [rnd.choice(forms)(m), rnd.choice(["ok", "make: Error 2"]), rnd.choice(["l" * 1200, "a-" * 700, "w " * 600])]
            rnd.shuffle(parts)
            self.assertNotIn(m, BP.error_text(rnd.choice(["\n", " ", "\r\n"]).join(parts).encode(), ENV), parts)


class Capture(unittest.TestCase):
    """`run_tool` against `subprocess.run`, with real processes."""

    def both(self, code: str, **kw):
        argv = [sys.executable, "-I", "-c", code]
        return BP.run_tool(argv, timeout=60, **kw), subprocess.run(argv, capture_output=True, timeout=60, **kw)

    def test_01_same_result(self):
        for code in ("print('out')", "import sys; sys.stderr.write('err'); sys.exit(3)", "import os,signal; os.kill(os.getpid(), signal.SIGKILL)", "import sys; sys.stdout.buffer.write(bytes(range(256))*20000)",
                     "import os; print(sorted(os.environ))", "pass"):
            for env in (None, {"PATH": "/usr/bin:/bin", "A": "b"}):
                a, b = self.both(code, env=env)
                self.assertEqual((a.args, a.returncode, a.stdout, a.stderr), (b.args, b.returncode, b.stdout, b.stderr), code)

    def test_02_much_error_text_in_little_memory(self):
        """300 MB to stderr, in a separate process whose memory is measured."""
        code = ("import sys,resource; sys.path.insert(0, sys.argv[1]); from tools.security.gate import build_pipeline as BP\n"
                "r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
                "w = \"import sys\\nfor i in range(300): sys.stderr.write('a-' * (1 << 19))\\nsys.stderr.write('\\\\nERROR: end\\\\n'); sys.exit(9)\"\n"
                "r = BP.run_tool([sys.executable, '-I', '-c', w], timeout=60)\n"
                "print(r.returncode, len(r.stderr), BP.error_text(r.stderr, {}), (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - r0) // 1024, sep='|')")
        r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True, timeout=120)
        rc, size, text, mb = r.stdout.strip().split("|")
        self.assertEqual((rc, int(size), text), ("9", BP.MAX_ERROR_READ + TG.CONTEXT, "ERROR: end"), r.stderr)
        self.assertLess(int(mb), 20)

    def test_03_timeout_ends_the_process(self):
        t = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            BP.run_tool([sys.executable, "-I", "-c", "import time; time.sleep(60)"], timeout=0.5)
        self.assertLess(time.monotonic() - t, 10)

    def test_04_a_program_that_does_not_exist(self):
        with self.assertRaises(FileNotFoundError):
            BP.run_tool(["/nonexistent/x"], timeout=5)

    def test_05_the_tools_use_it(self):
        self.assertIs(BP.Tools().runner, BP.run_tool)
        t = BP.Tools(env=dict(os.environ))
        real = BP.run_tool
        with mock.patch.object(t, "runner", lambda argv, **kw: real(["/bin/sh", "-c", "echo 'cause: disk full' >&2; exit 4"], **kw)):
            with self.assertRaises(BP.PipelineError) as e:
                t.build(["docker"], 1)
        self.assertEqual(str(e.exception), "build failed: cause: disk full")


if __name__ == "__main__":
    unittest.main()

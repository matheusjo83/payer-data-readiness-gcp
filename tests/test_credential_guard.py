"""Credential guard and the S-01 client (A-10 §4; incident INC-2026-12-11-02, doc 31).

Synthetic tokens only. The client tests need DuckDB 1.5.6 (PDR_S01_PYTHON) and run against a local
HTTP server on 127.0.0.1 (no cloud)."""

import gzip
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security.credential_guard import CredentialExposure, Guard  # noqa: E402

TOK = "ya29." + "c.SyntheticTokenForTests_" + "Q7w9" * 20  # not a real token


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.g = Guard([TOK])

    def test_exact_fragment_and_shapes(self):
        self.assertIn("secret", self.g.findings(f"x {TOK} y"))
        frag = TOK[40:56]
        self.assertEqual(self.g.findings(f"debug ...{frag}..."), ["secret-fragment"])
        unknown = Guard()
        self.assertIn("oauth-access-token", unknown.findings("token " + "ya29." + "a0AfB_otherTokenValue123"))
        self.assertIn("authorization-header", unknown.findings("headers {Authorization=Bearer abcdefghijklmnop}"))
        self.assertIn("access-token-parameter", unknown.findings("access_token=abcdefghijklmnopq"))
        self.assertIn("bearer-secret-sql", unknown.findings("CREATE SECRET s (TYPE gcs, BEARER_TOKEN 'abcdefghij')"))

    def test_no_false_positive_on_ordinary_text(self):
        text = ("HTTP 401 Unauthorized: Authentication Failure - GCS authentication failed. "
                "* Bearer token was provided but auth failed. sha256:" + "a" * 64)
        self.assertEqual(Guard([TOK]).findings(text), [])

    def test_redact_removes_everything_and_safe_text_verifies(self):
        text = f"Authorization=Bearer {TOK} and a piece {TOK[10:30]} and again {TOK}"
        red = self.g.safe_text(text)
        self.assertNotIn(TOK[10:22], red)
        self.assertEqual(self.g.findings(red), [])
        self.assertIn("<credential-redacted>", red)

    def test_exception_text_is_sanitized(self):
        try:
            raise RuntimeError(f"HTTP GET failed with header Bearer {TOK}")
        except RuntimeError as exc:
            msg = self.g.safe_exception(exc)
        self.assertNotIn(TOK[:20], msg)
        self.assertTrue(msg.startswith("RuntimeError: "))

    def test_exposure_error_never_carries_the_value(self):
        g = Guard([TOK])
        g.redact = lambda t: t  # a broken redactor
        with self.assertRaises(CredentialExposure) as cm:
            g.safe_text(TOK)
        self.assertNotIn(TOK[:12], str(cm.exception))

    def test_http_logging_sql_is_refused(self):
        for sql in ("CALL enable_logging('HTTP')", "call enable_logging(['HTTP'])", "SET enable_http_logging=true",
                    "SET http_logging_output='/tmp/x'"):
            with self.subTest(sql=sql), self.assertRaises(CredentialExposure):
                Guard.check_sql(sql)
        Guard.check_sql("SELECT 1")

    def test_sql_bypass_attempts_are_refused(self):
        """A-11 §7: case, comments, quoting, several statements, alternative settings."""
        for sql in ("CaLl EnAbLe_LoGgInG('http')", "CALL enable_logging(/* x */ 'HTTP')",
                    "CALL enable_/**/logging('HTTP')", 'CALL "enable_logging"(\'HTTP\')',
                    "SELECT 1; CALL enable_logging()", "CALL enable_logging(level => 'DEBUG')",
                    "SET logging_level = 'DEBUG'", "SET enabled_log_types = 'HTTP'",
                    "SET logging_storage = 'file'", "CALL enable_logging -- comment\n ('HTTP')",
                    "PRAGMA enable_logging"):
            with self.subTest(sql=sql), self.assertRaises(CredentialExposure):
                Guard.check_sql(sql)
        Guard.check_sql("SELECT count(*) FROM read_parquet('gs://b/x.parquet')")
        Guard.check_sql("CALL disable_logging()")

    def test_encoded_and_case_variants_are_found(self):
        import base64
        import urllib.parse
        enc = [urllib.parse.quote(TOK, safe=""), base64.b64encode(TOK.encode()).decode(),
               base64.urlsafe_b64encode(("x" + TOK).encode()).decode(), TOK.upper()]
        for e in enc:
            with self.subTest(e=e[:6]):
                self.assertTrue(self.g.findings(f"log: {e}"))
                self.assertEqual(self.g.findings(self.g.redact(f"log: {e}")), [])

    def test_known_limit_short_pieces_are_not_recognised(self):
        """Documented limit: pieces shorter than min_fragment are not recognised (doc 31)."""
        pieces = " ".join(TOK[i:i + 8] for i in range(20, 60, 8))
        self.assertEqual(Guard([TOK]).findings(pieces), [])

    def test_files_dumps_and_gz_are_scanned(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        (d / "clean.log").write_text("nothing here\n")
        (d / "trace.txt").write_text(f"Traceback ... {TOK[5:25]}\n")
        (d / "dump.gz").write_bytes(gzip.compress(f"core {TOK}".encode()))
        hits = dict(self.g.scan_paths([d]))
        self.assertEqual(set(Path(p).name for p in hits), {"trace.txt", "dump.gz"})

    def test_safe_write_persists_only_clean_text(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        p = d / "http.log"
        self.g.safe_write(p, f"GET / headers={{Authorization=Bearer {TOK}}}\n")
        self.assertEqual(self.g.scan_paths([p]), [])
        self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")

    def test_process_arguments_and_environment(self):
        p = subprocess.Popen([sys.executable, "-c", "import sys,time; sys.stdin.read(); time.sleep(5)"],
                             stdin=subprocess.PIPE, env={"PATH": os.environ.get("PATH", "")})
        try:
            p.stdin.write(TOK.encode())
            p.stdin.close()
            time.sleep(0.3)
            res = self.g.scan_process(p.pid)
        finally:
            p.kill()
            p.wait()
        if res["cmdline"] is None:
            self.skipTest("/proc not readable here")
        self.assertEqual(res, {"cmdline": [], "environ": []})
        bad = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)", TOK])
        try:
            time.sleep(0.3)
            self.assertIn("secret", self.g.scan_process(bad.pid)["cmdline"])
        finally:
            bad.kill()
            bad.wait()


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_HEAD(self):
        _Handler.seen.append(self.headers.get("Authorization", ""))
        self.send_response(404)
        self.end_headers()

    do_GET = do_HEAD

    def log_message(self, *a):
        pass


@unittest.skipUnless(os.environ.get("PDR_S01_PYTHON"), "needs PDR_S01_PYTHON (duckdb 1.5.6)")
class ClientTest(unittest.TestCase):
    """Regression for the incident: DuckDB's HTTP log holds the Authorization header; the client
    must never persist or print it."""

    def setUp(self):
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        _Handler.seen.clear()

    def run_client(self, prog, watch=False):
        p = subprocess.Popen([os.environ["PDR_S01_PYTHON"], "-I", str(ROOT / "tools/s01/client.py")],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p.stdin.write(json.dumps(prog))
        p.stdin.close()
        proc = None
        if watch:
            time.sleep(1.0)
            proc = Guard([TOK]).scan_process(p.pid)
        out, err = p.communicate(timeout=120)
        return out, err, proc

    def test_http_log_is_redacted_before_disk_and_nothing_leaks(self):
        url = f"http://127.0.0.1:{self.srv.server_port}/x.csv"
        log, tmp = self.d / "http.log", self.d / "tmp"
        tmp.mkdir()
        prog = {"tokens": {"t": TOK}, "http_log": str(log), "temp_dir": str(tmp), "steps": [
            {"op": "secret", "token": "t", "type": "http"},
            {"op": "sleep_until", "epoch": time.time() + 2},
            {"op": "sql", "name": "read", "sql": f"SELECT * FROM read_csv('{url}')"},
            {"op": "sql", "name": "evil", "sql": "CALL enable_logging('HTTP')"}]}
        out, err, proc = self.run_client(prog, watch=True)
        self.assertIn(f"Bearer {TOK}", _Handler.seen)  # the header really was sent
        self.assertNotIn(TOK[:16], out + err)
        self.assertGreater(log.stat().st_size, 0)
        self.assertEqual(Guard([TOK]).scan_paths([log, tmp]), [])
        res = json.loads(out.strip().splitlines()[-1])
        steps = {s["name"]: s for s in res["steps"]}
        self.assertFalse(steps["evil"]["ok"])
        self.assertEqual(steps["evil"]["error_class"], "CredentialExposure")
        # A-20: the log dump must not fail silently (it needed pytz before the timestamp cast)
        self.assertEqual(res["http_log"]["dump_errors"], [])
        self.assertGreater(res["http_log"]["bytes"], 0)
        if proc["cmdline"] is not None:
            self.assertEqual(proc, {"cmdline": [], "environ": []})

    def test_failure_before_the_guard_prints_only_the_class(self):
        p = subprocess.run([os.environ["PDR_S01_PYTHON"], "-I", str(ROOT / "tools/s01/client.py")],
                           input='{"tokens": {"t": "' + TOK + '"}, "steps": [{"op": "nope"', capture_output=True, text=True)
        self.assertNotIn(TOK[:16], p.stdout + p.stderr)
        self.assertIn("JSONDecodeError", p.stdout)
        self.assertEqual(p.returncode, 4)

    def test_http_log_is_off_by_default(self):
        url = f"http://127.0.0.1:{self.srv.server_port}/x.csv"
        prog = {"tokens": {"t": TOK}, "steps": [{"op": "secret", "token": "t", "type": "http"},
                                                {"op": "sql", "name": "read", "sql": f"SELECT * FROM read_csv('{url}')"}]}
        out, err, _ = self.run_client(prog)
        res = json.loads(out.strip().splitlines()[-1])
        self.assertIsNone(res["http_log"])
        self.assertEqual(list(self.d.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools", "images"))
import spring_probe  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    mode = "json"

    def do_GET(self):  # noqa: N802
        if self.mode == "sse" and self.headers.get("Accept") == "text/event-stream":
            body, ctype = b"data: x\n\n", "text/event-stream"
        elif self.mode == "xslt" and ".xsl" in self.path:
            body, ctype = b"<xsl:stylesheet/>", "application/xml"
        else:
            body, ctype = b"{}", "application/fhir+json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class SpringProbeTest(unittest.TestCase):
    def _run(self, mode):
        handler = type("H", (_Handler,), {"mode": mode})
        srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as d:
                out = os.path.join(d, "p.json")
                rc = spring_probe.main(["--base", f"http://127.0.0.1:{srv.server_port}", "--out", out])
                with open(out) as f:
                    return rc, json.load(f)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_clean_server_passes(self):
        rc, d = self._run("json")
        self.assertEqual(rc, 0)
        self.assertFalse(d["any_sse_or_xslt"])
        self.assertEqual(len(d["probes"]), len(spring_probe.PROBES))

    def test_sse_detected(self):
        rc, d = self._run("sse")
        self.assertEqual(rc, 1)
        self.assertTrue(any(p["sse_stream"] for p in d["probes"]))

    def test_xslt_detected(self):
        rc, d = self._run("xslt")
        self.assertEqual(rc, 1)
        self.assertTrue(any(p["xslt_rendered"] for p in d["probes"]))

    def test_unreachable_is_inconclusive(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_port
        srv.server_close()
        with tempfile.TemporaryDirectory() as d:
            rc = spring_probe.main(["--base", f"http://127.0.0.1:{port}", "--out", os.path.join(d, "p.json")])
        self.assertEqual(rc, 2)

    def test_remote_target_refused(self):
        with self.assertRaises(SystemExit):
            spring_probe.main(["--base", "http://example.invalid:8080", "--out", os.devnull])


if __name__ == "__main__":
    unittest.main()

"""The S-01 probe's stand-in (tools/spikes/s01_bearer_probe.py) must refuse requests without the
bearer token, or the probe's "every request carried the token" would prove nothing."""

from __future__ import annotations

import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "spikes"))
import s01_bearer_probe as P  # noqa: E402


class StandInTest(unittest.TestCase):
    def setUp(self):
        self.store = P.Store()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), P.handler(self.store))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, method, path, body=None, token=True, headers=None):
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {P.TOKEN}"
        r = urllib.request.Request(self.base + path, data=body, method=method, headers=h)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_without_the_token_everything_is_refused(self):
        for method in ("GET", "PUT", "HEAD", "DELETE"):
            with self.subTest(method=method):
                self.assertEqual(self.req(method, "/b/k", b"x" if method == "PUT" else None, token=False)[0], 401)
        self.assertEqual(self.store.objects, {})
        self.assertFalse(any(e["token_matches"] for e in self.store.log))

    def test_put_get_range_and_multipart(self):
        self.assertEqual(self.req("PUT", "/b/k", b"0123456789")[0], 200)
        self.assertEqual(self.req("GET", "/b/k", headers={"Range": "bytes=2-4"}), (206, b"234"))
        status, body = self.req("POST", "/b/m?uploads", b"")
        uid = body.decode().split("<UploadId>")[1].split("<")[0]
        self.req("PUT", f"/b/m?partNumber=2&uploadId={uid}", b"world")
        self.req("PUT", f"/b/m?partNumber=1&uploadId={uid}", b"hello ")
        self.req("POST", f"/b/m?uploadId={uid}", b"<x/>")
        self.assertEqual(self.req("GET", "/b/m"), (200, b"hello world"))
        self.assertTrue(all(e["token_matches"] for e in self.store.log))
        self.assertNotIn(P.TOKEN, repr(self.store.log), "the token value is never recorded")


if __name__ == "__main__":
    unittest.main()

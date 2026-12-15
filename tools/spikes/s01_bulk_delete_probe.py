#!/usr/bin/env python3
"""Offline probe (A-10 §7): what request does DuckDB 1.5.6 send when `ducklake_delete_orphaned_files`
removes files on a `gcs` secret? S-01 saw HTTP 400 "InvalidRequest ... Missing required ..." on
real Cloud Storage. Cloud Storage documents an S3-interoperable multi-object delete (`POST
/<bucket>?delete`). This probe records the method, query and **header names** (never values) and
the body shape of that request against a local stand-in, so the request can be compared with the
documented requirements. Level: simulation (local server), not Cloud Storage.

    PDR_S01_PYTHON=<python with duckdb 1.5.6> tools/spikes/s01_bulk_delete_probe.py [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

TOKEN = "synthetic-probe-token-0000000000"  # not a real credential


def serve():
    objects, seen = {}, []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body=b"", headers=None):
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _key(self):
            return urlsplit(self.path).path.lstrip("/")

        def _q(self):
            return parse_qs(urlsplit(self.path).query, keep_blank_values=True)

        def do_PUT(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            q = self._q()
            if "uploadId" in q:
                objects.setdefault("__parts__" + q["uploadId"][0], []).append(body)
            else:
                objects[self._key()] = body
            self._send(200, headers={"ETag": '"e"'})

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            q = self._q()
            if "delete" in q:
                keys = re.findall(rb"<Key>(.*?)</Key>", body)
                seen.append({"method": "POST", "query": sorted(q), "header_names": sorted(h.lower() for h in self.headers),
                             "content_type": self.headers.get("Content-Type"), "body_root": (re.search(rb"<(\w+)", body) or [b"", b"?"])[1].decode(),
                             "keys_in_body": len(keys), "quiet": b"<Quiet>true</Quiet>" in body})
                bucket = self._key().split("/")[0]
                for k in keys:
                    objects.pop(f"{bucket}/{k.decode()}", None)
                return self._send(200, b"<DeleteResult/>")
            if "uploads" in q:
                return self._send(200, b"<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>")
            if "uploadId" in q:
                objects[self._key()] = b"".join(objects.pop("__parts__" + q["uploadId"][0], []))
                return self._send(200, b"<CompleteMultipartUploadResult/>")
            self._send(400)

        def do_HEAD(self):
            obj = objects.get(self._key())
            if obj is None:
                return self._send(404)
            self._send(200, headers={"Content-Length-Real": str(len(obj)), "Last-Modified": "Thu, 10 Dec 2026 00:00:00 GMT", "ETag": '"x"'})

        def do_GET(self):
            key, q = self._key(), self._q()
            if "prefix" in q or "list-type" in q or key.count("/") == 0:
                bucket = key.split("/", 1)[0]
                prefix = q.get("prefix", [""])[0]
                keys = [k.split("/", 1)[1] for k in sorted(objects) if k.startswith(f"{bucket}/{prefix}")]
                xml = "".join(f"<Contents><Key>{k}</Key><Size>{len(objects[bucket + '/' + k])}</Size>"
                              f"<LastModified>2026-12-10T00:00:00.000Z</LastModified></Contents>" for k in keys)
                return self._send(200, f"<ListBucketResult><IsTruncated>false</IsTruncated>{xml}</ListBucketResult>".encode())
            obj = objects.get(key)
            if obj is None:
                return self._send(404)
            rng = self.headers.get("Range")
            if rng:
                a, b = rng.split("=")[1].split("-")
                part = obj[int(a): int(b) + 1]
                return self._send(206, part, {"Content-Range": f"bytes {a}-{int(a) + len(part) - 1}/{len(obj)}"})
            self._send(200, obj)

        def do_DELETE(self):
            seen.append({"method": "DELETE", "path_depth": self._key().count("/")})
            objects.pop(self._key(), None)
            self._send(204)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, objects, seen


CLIENT = r"""
import duckdb, json, sys
port, token, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
c = duckdb.connect()
c.execute("LOAD httpfs; LOAD ducklake;")
c.execute(f"CREATE SECRET g (TYPE gcs, BEARER_TOKEN '{token}', ENDPOINT '127.0.0.1:{port}', URL_STYLE 'path', USE_SSL false)")
c.execute(f"ATTACH 'ducklake:{tmp}/c.ducklake' AS l (DATA_PATH 'gs://b/lake/')")
c.execute("CREATE TABLE l.t (i INT)")
c.execute("INSERT INTO l.t SELECT range FROM range(10)")
for n in range(3):
    c.execute(f"COPY (SELECT 1 AS i) TO 'gs://b/lake/main/t/orphan-{n}.parquet' (FORMAT parquet)")
r = {}
try:
    r["dry_run"] = c.execute("SELECT count(*) FROM ducklake_delete_orphaned_files('l', dry_run => true, older_than => now())").fetchall()[0][0]
    r["deleted"] = c.execute("SELECT count(*) FROM ducklake_delete_orphaned_files('l', older_than => now())").fetchall()[0][0]
except Exception as e:
    r["error"] = f"{type(e).__name__}: {e}"[:300]
r["rows"] = c.execute("SELECT count(*) FROM l.t").fetchall()[0][0]
print(json.dumps(r))
"""


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main(argv=None) -> int:
    _security_gate().refuse("spike-s01-bulk-delete-probe", "host DuckDB LOAD of v1.5.6 extensions blocked")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    py = os.environ.get("PDR_S01_PYTHON")
    if not py:
        print("PDR_S01_PYTHON not set", file=sys.stderr)
        return 2
    srv, objects, seen = serve()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([py, "-I", "-c", CLIENT, str(srv.server_port), TOKEN, tmp], capture_output=True, text=True, timeout=120)
    finally:
        srv.shutdown()
        srv.server_close()
    res = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"stderr": r.stderr[-400:]}
    out = {"class": "simulation (local stand-in of the XML API), not Cloud Storage", "client": res,
           "bulk_delete_requests": [s for s in seen if s["method"] == "POST"],
           "single_deletes": sum(1 for s in seen if s["method"] == "DELETE")}
    text = json.dumps(out, indent=1, sort_keys=True)
    assert TOKEN not in text
    if a.json:
        with open(a.json, "w") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

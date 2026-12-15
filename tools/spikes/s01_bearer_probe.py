#!/usr/bin/env python3
"""Spike S-01 offline probe (backlog 0.3-02, A-07 §8.1): what DuckDB's httpfs sends to a GCS
endpoint when authenticated with a short-lived **bearer token** (no HMAC key), observed against a
local recording stand-in of the XML API. Level: simulation of request shapes only. It does not
show that real Cloud Storage accepts these requests, nor GCSFuse behaviour.

    tools/spikes/s01_bearer_probe.py --python <python with duckdb> [--out probe.json]

The stand-in implements just enough of the S3-style XML API (PUT, GET with Range, HEAD, multipart
initiate/part/complete, DELETE, list) to let DuckDB write and read Parquet files and a DuckLake
catalog's data files; it records method, path, query keys and the Authorization scheme (never the
token value). Local loopback only.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

TOKEN = "probe-token-" + uuid.uuid4().hex  # stand-in only; recorded as a scheme, never as a value


class Store:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.uploads: dict[str, dict[int, bytes]] = {}
        self.log: list[dict] = []
        self.lock = threading.Lock()


def handler(store: Store):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _rec(self, status):
            u = urlsplit(self.path)
            auth = self.headers.get("Authorization", "")
            with store.lock:
                store.log.append({"method": self.command, "path": re.sub(r"/[0-9a-f-]{36}", "/<uuid>", u.path),
                                  "query": sorted(parse_qs(u.query, keep_blank_values=True)),
                                  "auth_scheme": auth.split(" ", 1)[0] if auth else None,
                                  "token_matches": auth == f"Bearer {TOKEN}", "status": status})

        def _send(self, status, body=b"", headers=None):
            self._rec(status)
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

        def _authorized(self):
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                self._send(401, b"<Error><Code>AuthenticationRequired</Code></Error>")
                return False
            return True

        def do_PUT(self):
            if not self._authorized():
                return
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            q = self._q()
            if "uploadId" in q:
                store.uploads[q["uploadId"][0]][int(q["partNumber"][0])] = body
                return self._send(200, headers={"ETag": f'"{uuid.uuid4().hex}"'})
            store.objects[self._key()] = body
            self._send(200, headers={"ETag": f'"{uuid.uuid4().hex}"'})

        def do_POST(self):
            if not self._authorized():
                return
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            q = self._q()
            key = self._key()
            if "uploads" in q:
                uid = uuid.uuid4().hex
                store.uploads[uid] = {}
                return self._send(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId>"
                                       f"</InitiateMultipartUploadResult>".encode())
            if "uploadId" in q:
                parts = store.uploads.pop(q["uploadId"][0])
                store.objects[key] = b"".join(parts[i] for i in sorted(parts))
                return self._send(200, b"<CompleteMultipartUploadResult/>")
            self._send(400)

        def do_HEAD(self):
            if not self._authorized():
                return
            obj = store.objects.get(self._key())
            if obj is None:
                return self._send(404)
            self._send(200, headers={"Content-Length-Real": str(len(obj)), "Last-Modified": "Thu, 10 Dec 2026 00:00:00 GMT",
                                     "ETag": '"x"'}, body=b"")

        def do_GET(self):
            if not self._authorized():
                return
            key, q = self._key(), self._q()
            if "prefix" in q or "list-type" in q or key.count("/") == 0:
                bucket = key.split("/", 1)[0]
                prefix = q.get("prefix", [""])[0]
                keys = [k.split("/", 1)[1] for k in sorted(store.objects) if k.startswith(f"{bucket}/{prefix}")]
                xml = "".join(f"<Contents><Key>{k}</Key><Size>{len(store.objects[bucket + '/' + k])}</Size>"
                              f"<LastModified>2026-12-10T00:00:00.000Z</LastModified></Contents>" for k in keys)
                return self._send(200, f"<ListBucketResult><IsTruncated>false</IsTruncated>{xml}</ListBucketResult>".encode())
            obj = store.objects.get(key)
            if obj is None:
                return self._send(404)
            rng = self.headers.get("Range")
            if rng:
                a, b = rng.split("=")[1].split("-")
                part = obj[int(a): int(b) + 1]
                return self._send(206, part, {"Content-Range": f"bytes {a}-{int(a) + len(part) - 1}/{len(obj)}"})
            self._send(200, obj)

        def do_DELETE(self):
            if not self._authorized():
                return
            store.objects.pop(self._key(), None)
            self._send(204)

    return H


CLIENT = r"""
import duckdb, json, sys
port, token, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
c = duckdb.connect()
c.execute("INSTALL httpfs; LOAD httpfs; INSTALL ducklake; LOAD ducklake;")
c.execute(f"CREATE SECRET g (TYPE gcs, BEARER_TOKEN '{token}', ENDPOINT 'localhost:{port}', URL_STYLE 'path', USE_SSL false)")
out = {}
def step(name, sql):
    try:
        r = c.execute(sql).fetchall(); out[name] = {"ok": True, "rows": r[:3]}
    except Exception as e:
        out[name] = {"ok": False, "error": str(e)[:300]}
step("write_parquet", "COPY (SELECT range AS id, md5(range::text) AS v FROM range(50000)) TO 'gs://pdr-probe/raw/t.parquet' (FORMAT parquet)")
step("read_parquet", "SELECT count(*), max(id) FROM 'gs://pdr-probe/raw/t.parquet'")
step("glob", "SELECT count(*) FROM glob('gs://pdr-probe/raw/*.parquet')")
step("ducklake_attach", f"ATTACH 'ducklake:{tmp}/catalog.ducklake' AS lake (DATA_PATH 'gs://pdr-probe/lake/')")
step("ducklake_create", "CREATE TABLE lake.claims AS SELECT range AS id, range % 7 AS kind FROM range(20000)")
step("ducklake_insert", "INSERT INTO lake.claims SELECT range + 20000, 1 FROM range(1000)")
step("ducklake_read", "SELECT count(*), sum(kind) FROM lake.claims")
step("ducklake_snapshots", "SELECT count(*) FROM lake.snapshots()")
print(json.dumps({"duckdb": duckdb.__version__, "steps": out}))
"""


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main() -> int:
    _security_gate().refuse("spike-s01-bearer-probe", "host DuckDB INSTALL/LOAD of v1.5.6 extensions blocked")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    store = Store()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(store))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "client.py"
        script.write_text(CLIENT)
        r = subprocess.run([a.python, "-I", str(script), str(srv.server_address[1]), TOKEN, tmp],
                           capture_output=True, text=True, timeout=600)
    srv.shutdown()
    try:
        client = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        client = {"error": (r.stderr or r.stdout)[-1500:]}
    shapes: dict[str, int] = {}
    for e in store.log:
        k = f"{e['method']} {'?' + '&'.join(e['query']) if e['query'] else ''}".strip()
        shapes[k] = shapes.get(k, 0) + 1
    rep = {
        "level": "simulation: local XML-API stand-in; not real Cloud Storage",
        "client": client,
        "requests": len(store.log),
        "request_shapes": shapes,
        "auth_schemes": sorted({str(e["auth_scheme"]) for e in store.log}),
        "every_request_carried_the_bearer_token": all(e["token_matches"] for e in store.log),
        "statuses": sorted({e["status"] for e in store.log}),
        "objects_written": sorted(k for k in store.objects),
    }
    text = json.dumps(rep, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if isinstance(client, dict) and "steps" in client else 1


if __name__ == "__main__":
    sys.exit(main())

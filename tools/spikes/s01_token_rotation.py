#!/usr/bin/env python3
"""Spike S-01 offline, token expiry (fifth brief §5): what DuckDB 1.5.6 + DuckLake do when the GCS
bearer token they hold stops being accepted — during a write, during a read and in the middle of
a multi-request write — and whether replacing the secret recovers without corrupting the DuckLake
catalog. Level: **simulation** against the local XML-API stand-in of `s01_bearer_probe.py` (a
token is "expired" when the stand-in stops accepting it, as GCS does after 1 h [D]); it does not
show real Cloud Storage behaviour or token issuance on Cloud Run.

    tools/spikes/s01_token_rotation.py --python <python with duckdb 1.5.6> [--out rotation.json]

Token values are random, local and never recorded; the report records only whether a token value
appeared in any error message (exposure check).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import s01_bearer_probe as P  # noqa: E402

TOKENS = ["rot-" + uuid.uuid4().hex for _ in range(4)]


class Control:
    """Rotation: `/rotate?to=i` makes token i the only accepted one; `/expire_after?n=k&to=i` keeps
    the current token for k more data requests, then rotates (expiry in the middle of a write)."""

    def __init__(self, store: P.Store):
        self.store, self.countdown, self.next = store, None, None
        P.TOKEN = TOKENS[0]
        orig = store.log.append

        def counting_append(entry):
            orig(entry)
            if self.countdown is not None:
                self.countdown -= 1
                if self.countdown <= 0:
                    P.TOKEN, self.countdown = TOKENS[self.next], None
        store.log.append = counting_append  # type: ignore[method-assign]

    def handler(self):
        ctl = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                q = parse_qs(urlsplit(self.path).query)
                if self.path.startswith("/rotate"):
                    P.TOKEN = TOKENS[int(q["to"][0])]
                elif self.path.startswith("/expire_after"):
                    ctl.countdown, ctl.next = int(q["n"][0]), int(q["to"][0])
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
        return H


class LogList(list):
    """A list whose `append` the rotation control can wrap (a plain list's cannot be replaced)."""


CLIENT = r"""
import duckdb, json, sys, urllib.request
port, ctl, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
tokens = json.loads(sys.argv[4])
c = duckdb.connect()
c.execute("INSTALL httpfs; LOAD httpfs; INSTALL ducklake; LOAD ducklake;")
def secret(i):
    c.execute(f"CREATE OR REPLACE SECRET g (TYPE gcs, BEARER_TOKEN '{tokens[i]}', ENDPOINT 'localhost:{port}', URL_STYLE 'path', USE_SSL false)")
def control(path):
    urllib.request.urlopen(f"http://127.0.0.1:{ctl}{path}").read()
out = []
def step(name, sql):
    try:
        r = c.execute(sql).fetchall(); out.append({"step": name, "ok": True, "rows": [list(x) for x in r[:3]]})
    except Exception as e:
        msg = str(e)
        out.append({"step": name, "ok": False, "error_class": type(e).__name__, "error": msg[:240],
                    "token_in_error": any(t in msg for t in tokens)})
secret(0)
step("attach", f"ATTACH 'ducklake:{tmp}/catalog.ducklake' AS lake (DATA_PATH 'gs://pdr-probe/lake/')")
step("create", "CREATE TABLE lake.claims AS SELECT range AS id, range % 7 AS kind FROM range(20000)")
step("snapshots_0", "SELECT count(*) FROM lake.snapshots()")
# A. expiry before a write
control("/rotate?to=1")
step("A_insert_with_expired_token", "INSERT INTO lake.claims SELECT range + 20000, 1 FROM range(1000)")
step("A_snapshots_after_failure", "SELECT count(*) FROM lake.snapshots()")
step("A_read_with_expired_token", "SELECT count(*) FROM lake.claims")
secret(1)
step("A_insert_after_secret_replaced", "INSERT INTO lake.claims SELECT range + 20000, 1 FROM range(1000)")
step("A_count", "SELECT count(*), count(DISTINCT id) FROM lake.claims")
step("A_snapshots", "SELECT count(*) FROM lake.snapshots()")
# B. expiry in the middle of a multi-request (multipart) write, then the catalog commit
step("B_create_big", "CREATE TABLE lake.big (id BIGINT, v VARCHAR)")
step("B_snapshots_before", "SELECT count(*) FROM lake.snapshots()")
control("/expire_after?n=2&to=2")
step("B_big_insert_token_expires_midway", "INSERT INTO lake.big SELECT range, md5(range::text) || md5((range+1)::text) FROM range(3000000)")
secret(2)
step("B_snapshots_after_failure", "SELECT count(*) FROM lake.snapshots()")
step("B_count_after_failure", "SELECT count(*) FROM lake.big")
step("B_retry_same_insert", "INSERT INTO lake.big SELECT range, md5(range::text) || md5((range+1)::text) FROM range(3000000)")
step("B_count_after_retry", "SELECT count(*), count(DISTINCT id) FROM lake.big")
step("B_snapshots_after_retry", "SELECT count(*) FROM lake.snapshots()")
# C. expiry during a read
control("/rotate?to=3")
step("C_read_with_expired_token", "SELECT sum(kind) FROM lake.claims")
secret(3)
step("C_read_after_secret_replaced", "SELECT sum(kind) FROM lake.claims")
step("files_claims", "SELECT count(*) FROM ducklake_list_files('lake', 'claims')")
step("files_big", "SELECT count(*) FROM ducklake_list_files('lake', 'big')")
print(json.dumps({"duckdb": duckdb.__version__, "steps": out}))
"""


def _shapes(log) -> dict:
    out: dict[str, int] = {}
    for e in log:
        k = f"{e['method']} {'?' + '&'.join(e['query']) if e['query'] else ''} {e['status']}".strip()
        out[k] = out.get(k, 0) + 1
    return out


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main() -> int:
    _security_gate().refuse("spike-s01-token-rotation", "host DuckDB INSTALL/LOAD of v1.5.6 extensions blocked")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    store = P.Store()
    store.log = LogList()
    ctl = Control(store)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), P.handler(store))
    csrv = ThreadingHTTPServer(("127.0.0.1", 0), ctl.handler())
    for s in (srv, csrv):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "client.py"
        script.write_text(CLIENT)
        r = subprocess.run([a.python, "-I", str(script), str(srv.server_address[1]), str(csrv.server_address[1]), tmp,
                            json.dumps(TOKENS)], capture_output=True, text=True, timeout=900)
    srv.shutdown()
    csrv.shutdown()
    try:
        client = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        client = {"error": (r.stderr or r.stdout)[-1500:]}
    rep = {"level": "simulation: local XML-API stand-in; expiry = the stand-in stops accepting the token",
           "client": client, "requests": len(store.log),
           "statuses": sorted({e["status"] for e in store.log}),
           "rejected_requests": sum(1 for e in store.log if e["status"] == 401),
           "request_shapes": _shapes(store.log),
           "objects_left_in_store": len(store.objects),
           "token_value_in_any_error": any(s.get("token_in_error") for s in client.get("steps", [])),
           "token_value_in_client_output": any(t in r.stdout + r.stderr for t in TOKENS)}
    text = json.dumps(rep, indent=1)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if "steps" in client else 1


if __name__ == "__main__":
    sys.exit(main())

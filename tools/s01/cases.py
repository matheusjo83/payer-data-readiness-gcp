"""S-01 case battery (A-09 §5.5; doc 28 §3). Imported by spike.py `cases`.

Phase A (valid tokens): authenticated read/write, DuckLake catalog, commit, read after commit,
durations of the long statements (used to time phase B), concurrency.
Phase B (real expiry: impersonated tokens with --lifetime=300, four programs in parallel): expiry
during a read, a write, a DuckLake commit and a multipart upload; cache-served versus remote reads;
renewal by replacing the secret on the same connection; retry.
Phase C: new connection, catalog and object integrity, orphans (DuckLake files, multipart uploads),
safe removal, negative permissions (reader, unbound identity, invalid and revoked tokens), and the
search for every token value in every output, log and evidence file.

Every case records: objective, preconditions, identity, operation, expected, observed, status
codes, evidence, duration, classification (pass, fail, recorded, not provoked). A read served by
the cache is never counted as authenticated; a missing commit is never counted as "no residue".
"""

from __future__ import annotations

import datetime as dt
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from tools.s01 import spike as S

FORCE_REMOTE = ["SET enable_external_file_cache=false", "SET enable_http_metadata_cache=false",
                "SET parquet_metadata_cache=false"]
CODE = re.compile(r"\b(4\d\d|5\d\d)\b")


class Case:
    def __init__(self, num, objective, identity, operation, expected, preconditions=""):
        self.d = {"case": num, "objective": objective, "preconditions": preconditions, "identity": identity,
                  "operation": operation, "expected": expected, "started_at": S.iso()}
        self.t0 = time.monotonic()

    def done(self, observed, classification, codes=(), evidence=""):
        self.d.update(observed=observed, classification=classification, status_codes=sorted({str(c) for c in codes}),
                      evidence=evidence, duration_s=round(time.monotonic() - self.t0, 1))
        print(f"  case {self.d['case']}: {classification} — {observed[:200]}", flush=True)
        return self.d


def step(res: dict, name: str) -> dict:
    return next((s for s in res.get("steps", []) if s.get("name") == name), {"ok": None, "error": "step missing"})


def codes(*steps) -> list[str]:
    out = []
    for s in steps:
        out += CODE.findall(s.get("error") or "")
    return out


def desc(s: dict) -> str:
    if s.get("ok"):
        return f"ok ({s.get('s')} s{', rows ' + str(s.get('rows')) if s.get('rows') else ''})"
    return f"error {s.get('error_class')}: {(s.get('error') or '')[:160]} ({s.get('s')} s)"


class Battery:
    def __init__(self, st: dict, gc: S.Gcloud, tag: str, phase_tag: str | None = None):
        self.st, self.gc, self.tag = st, gc, tag
        self.n = S.names(st)
        self.b = self.n["bucket"]
        self.phase_tag = phase_tag or tag
        self.p = f"s01/{tag}"
        self.g = f"gs://{self.b}/{self.p}"
        self.tok = S.Tokens(gc, st)
        self.work = S.WORK / self.phase_tag
        self.work.mkdir(parents=True, exist_ok=True)
        self.work_main = S.WORK / tag
        self.cases: list[dict] = []
        self.raw: dict[str, dict] = {}
        self.owner = self.tok.issue("owner")

    def client(self, label: str, uses: list[str], steps: list[dict], settings=None, http_log=False) -> dict:
        prog = {"uses": uses, "steps": steps, "settings": settings or [],
                "http_log": str(self.work / f"http-{label}.log") if http_log else None}
        res = S.run_client(prog, self.tok)
        self.raw[label] = res
        return res

    def add(self, d):
        self.cases.append(d)

    # --- owner-side REST checks (JSON and XML APIs) -------------------------------------------------
    def list_objects(self, prefix: str) -> list[dict]:
        items, page = [], None
        while True:
            q = {"prefix": prefix, "fields": "items(name,size,crc32c,timeCreated),nextPageToken"}
            if page:
                q["pageToken"] = page
            code, body = S.api(self.tok, self.owner, "GET",
                               f"https://storage.googleapis.com/storage/v1/b/{self.b}/o?{urllib.parse.urlencode(q)}")
            if code != 200:
                raise RuntimeError(f"object listing HTTP {code}")
            d = json.loads(body or b"{}")
            items += d.get("items", [])
            page = d.get("nextPageToken")
            if not page:
                return items

    def list_uploads(self, prefix: str) -> tuple[int, list[dict]]:
        code, body = S.api(self.tok, self.owner, "GET",
                           f"https://storage.googleapis.com/{self.b}?uploads&prefix={urllib.parse.quote(prefix)}")
        text = body.decode(errors="replace")
        ups = [{"key": k, "upload_id": u, "initiated": i} for k, u, i in
               re.findall(r"<Upload>.*?<Key>(.*?)</Key>.*?<UploadId>(.*?)</UploadId>.*?<Initiated>(.*?)</Initiated>.*?</Upload>",
                          text, re.S)]
        return code, ups

    def abort(self, key: str, upload_id: str) -> int:
        code, _ = S.api(self.tok, self.owner, "DELETE", f"https://storage.googleapis.com/{self.b}/"
                        f"{urllib.parse.quote(key)}?uploadId={urllib.parse.quote(upload_id)}")
        return code

    def head(self, name: str) -> tuple[int, dict]:
        code, body = S.api(self.tok, self.owner, "GET", f"https://storage.googleapis.com/storage/v1/b/{self.b}/o/"
                           f"{urllib.parse.quote(name, safe='')}?fields=name,size,crc32c")
        return code, (json.loads(body) if code == 200 else {})

    def wait_for_iam(self, limit_s: int = 420) -> None:
        """IAM bindings propagate in seconds to minutes: wait until the writer can list the bucket."""
        t0 = time.monotonic()
        tok = None
        while True:
            if tok is None:
                try:
                    tok = self.tok.issue("writer", 900)
                    self.impersonation_ready_s = round(time.monotonic() - t0, 1)
                except RuntimeError:  # token creator grant not yet propagated (IAM_PERMISSION_DENIED)
                    if time.monotonic() - t0 > limit_s:
                        raise
                    time.sleep(15)
                    continue
            code, _ = S.api(self.tok, tok, "GET", f"https://storage.googleapis.com/storage/v1/b/{self.b}/o?maxResults=1")
            if code == 200:
                for ident in ("reader", "denied"):  # their token-creator grants propagate independently
                    while True:
                        try:
                            self.tok.issue(ident, 300)
                            break
                        except RuntimeError:
                            if time.monotonic() - t0 > limit_s:
                                raise
                            time.sleep(15)
                self.iam_ready_s = round(time.monotonic() - t0, 1)
                print(f"  IAM ready after {self.iam_ready_s} s", flush=True)
                return
            if time.monotonic() - t0 > limit_s:
                raise RuntimeError(f"writer still refused (HTTP {code}) after {limit_s} s")
            time.sleep(15)

    # --- phase A -----------------------------------------------------------------------------------
    def phase_a(self) -> dict:
        w = self.tok.issue("writer", 1800)
        cat = self.work / "lake.ducklake"
        steps = [
            {"op": "secret", "token": w},
            {"op": "sql", "name": "write", "sql": f"COPY (SELECT range AS id, md5(range::text) AS v FROM range(100000)) TO '{self.g}/basic/t.parquet' (FORMAT parquet)"},
            {"op": "sql", "name": "read", "sql": f"SELECT count(*), max(id) FROM '{self.g}/basic/t.parquet'"},
            {"op": "sql", "name": "threads", "sql": "SET threads=1"},
            {"op": "sql", "name": "stage_many", "sql": f"COPY (SELECT range AS id, range % 300 AS k, md5(range::text) AS v FROM range(60000)) TO '{self.g}/many' (FORMAT parquet, PARTITION_BY (k))"},
            {"op": "sql", "name": "attach", "sql": f"ATTACH 'ducklake:{cat}' AS lake (DATA_PATH '{self.g}/lake/')"},
            {"op": "sql", "name": "create", "sql": "CREATE TABLE lake.claims (id BIGINT, kind INTEGER)"},
            {"op": "sql", "name": "commit", "sql": "INSERT INTO lake.claims SELECT range, range % 7 FROM range(20000)"},
            {"op": "sql", "name": "snapshots", "sql": "SELECT count(*) FROM lake.snapshots()"},
            {"op": "sql", "name": "read_after_commit", "sql": "SELECT count(*), sum(kind) FROM lake.claims"},
            {"op": "sql", "name": "partitioned", "sql": "ALTER TABLE lake.claims SET PARTITIONED BY (kind)"},
            {"op": "sql", "name": "many_files_commit", "sql": "INSERT INTO lake.claims SELECT range + 1000000, range % 300 FROM range(30000)"},
            *[{"op": "sql", "name": n, "sql": s} for n, s in zip(("nocache1", "nocache2", "nocache3"), FORCE_REMOTE)],
            {"op": "sql", "name": "long_read", "sql": f"SELECT count(*) FROM read_parquet('{self.g}/many/*/*.parquet')"},
            {"op": "sql", "name": "mpu_settings", "sql": "SET s3_uploader_max_filesize='50GB'"},
            {"op": "sql", "name": "mpu_threads", "sql": "SET s3_uploader_thread_limit=1"},
            {"op": "sql", "name": "multipart", "sql": f"COPY (SELECT range AS id, md5(range::text) || md5((range * 7)::text) AS v FROM range(1500000)) TO '{self.g}/mpu/base.parquet' (FORMAT parquet)"},
        ]
        r = self.client("phase-a", [w], steps)
        dur = {k: step(r, n).get("s") for k, n in (("read", "long_read"), ("write", "stage_many"),
                                                    ("commit", "many_files_commit"), ("multipart", "multipart"))}
        c = Case("1", "authenticated read", "writer (impersonated, 1800 s token)", "read_parquet over gs://", "rows read")
        self.add(c.done(desc(step(r, "read")), "pass" if step(r, "read").get("ok") else "fail", codes(step(r, "read"))))
        c = Case("2", "authenticated write", "writer", "COPY TO gs:// (single file)", "object written")
        ok = step(r, "write").get("ok") and any(o["name"].endswith("basic/t.parquet") for o in self.list_objects(f"{self.p}/basic/"))
        self.add(c.done(desc(step(r, "write")) + "; object listed by the owner" * bool(ok), "pass" if ok else "fail", codes(step(r, "write"))))
        c = Case("3", "DuckLake catalog creation (local catalog, data on GCS)", "writer", "ATTACH ducklake + CREATE TABLE", "attached")
        ok = step(r, "attach").get("ok") and step(r, "create").get("ok")
        self.add(c.done(f"attach {desc(step(r, 'attach'))}; create {desc(step(r, 'create'))}", "pass" if ok else "fail"))
        c = Case("4", "data commit", "writer", "INSERT 20 000 rows", "snapshot added, data files on GCS")
        ok = step(r, "commit").get("ok") and len(self.list_objects(f"{self.p}/lake/")) > 0
        self.add(c.done(f"{desc(step(r, 'commit'))}; snapshots {step(r, 'snapshots').get('rows')}", "pass" if ok else "fail"))
        c = Case("5", "read after commit", "writer", "SELECT from the DuckLake table", "20 000 rows")
        rows = step(r, "read_after_commit").get("rows") or [[None]]
        self.add(c.done(desc(step(r, "read_after_commit")), "pass" if rows[0][0] == "20000" else "fail"))
        c = Case("16a", "multipart upload with a valid token (baseline)", "writer", "COPY of ~1.5 M rows, 5 MB parts, one upload thread",
                 "object complete")
        mp = [o for o in self.list_objects(f"{self.p}/mpu/") if o["name"].endswith("base.parquet")]
        self.add(c.done(f"{desc(step(r, 'multipart'))}; object size {mp[0]['size'] if mp else 'absent'}",
                        "pass" if step(r, "multipart").get("ok") and mp else "fail", codes(step(r, "multipart"))))
        return dur

    def concurrency(self) -> None:
        c = Case("15", "concurrency: two writers and one reader at once, separate tokens and connections",
                 "writer ×2, reader", "COPY ×2 + read in parallel", "all succeed, no interference")
        toks = [self.tok.issue("writer", 900), self.tok.issue("writer", 900), self.tok.issue("reader", 900)]
        progs = [(f"conc-w{i}", [toks[i]], [{"op": "secret", "token": toks[i]}, {"op": "sql", "name": "w", "sql":
                  f"COPY (SELECT range AS id FROM range(200000)) TO '{self.g}/conc/w{i}.parquet' (FORMAT parquet)"}]) for i in (0, 1)]
        progs.append(("conc-r", [toks[2]], [{"op": "secret", "token": toks[2]},
                                            {"op": "sql", "name": "w", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"}]))
        res = {}
        th = [threading.Thread(target=lambda lab=lab, u=u, s=s: res.__setitem__(lab, self.client(lab, u, s))) for lab, u, s in progs]
        for t in th:
            t.start()
        for t in th:
            t.join()
        oks = {k: step(v, "w").get("ok") for k, v in res.items()}
        self.add(c.done(json.dumps(oks), "pass" if all(oks.values()) else "fail"))

    # --- phase B: real expiry ------------------------------------------------------------------------
    def phase_b(self, dur: dict) -> None:
        cat_c = self.work / "lake-c.ducklake"

        def start_at(tok: str, d: float | None) -> float:
            # start so that the expiry falls ~60 % into the statement; at least 20 s before expiry
            d = d or 30.0
            return self.tok.expires(tok) - max(20.0, 0.6 * d)

        sr, sw, sc, sm = (self.tok.issue("writer", S.SHORT_LIFETIME_S) for _ in range(4))
        fresh = {k: self.tok.issue("writer", 1800) for k in ("r", "w", "c", "m")}
        progs = {
            "exp-read": ([sr, fresh["r"]], [
                {"op": "secret", "token": sr},
                {"op": "sql", "name": "warm", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
                {"op": "sql", "name": "threads", "sql": "SET threads=1"},
                *[{"op": "sql", "name": f"nc{i}", "sql": s} for i, s in enumerate(FORCE_REMOTE)],
                {"op": "sleep_until", "epoch": start_at(sr, dur.get("read"))},
                {"op": "sql", "name": "long_read", "sql": f"SELECT count(*) FROM read_parquet('{self.g}/many/*/*.parquet')"},
                {"op": "sleep_until", "epoch": self.tok.expires(sr) + 15},
                {"op": "sql", "name": "cache_on", "sql": "SET enable_external_file_cache=true"},
                {"op": "sql", "name": "cached_read", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
                {"op": "sql", "name": "cache_off", "sql": "SET enable_external_file_cache=false"},
                {"op": "sql", "name": "remote_read", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
                {"op": "secret", "token": fresh["r"]},
                {"op": "sql", "name": "after_renewal", "sql": f"SELECT count(*) FROM read_parquet('{self.g}/many/*/*.parquet')"},
            ]),
            "exp-write": ([sw, fresh["w"]], [
                {"op": "secret", "token": sw},
                {"op": "sql", "name": "threads", "sql": "SET threads=1"},
                {"op": "sleep_until", "epoch": start_at(sw, dur.get("write"))},
                {"op": "sql", "name": "write", "sql": f"COPY (SELECT range AS id, range % 300 AS k, md5(range::text) AS v FROM range(60000)) TO '{self.g}/wexp' (FORMAT parquet, PARTITION_BY (k))"},
                {"op": "secret", "token": fresh["w"]},
                {"op": "sql", "name": "retry", "sql": f"COPY (SELECT range AS id, range % 300 AS k, md5(range::text) AS v FROM range(60000)) TO '{self.g}/wexp' (FORMAT parquet, PARTITION_BY (k), OVERWRITE_OR_IGNORE)"},
                {"op": "sql", "name": "count", "sql": f"SELECT count(*), count(DISTINCT id) FROM read_parquet('{self.g}/wexp/*/*.parquet')"},
            ]),
            "exp-commit": ([sc, fresh["c"]], [
                {"op": "secret", "token": sc},
                {"op": "sql", "name": "threads", "sql": "SET threads=1"},
                {"op": "sql", "name": "attach", "sql": f"ATTACH 'ducklake:{cat_c}' AS lc (DATA_PATH '{self.g}/lakec/')"},
                {"op": "sql", "name": "create", "sql": "CREATE TABLE lc.t (id BIGINT, k INTEGER)"},
                {"op": "sql", "name": "part", "sql": "ALTER TABLE lc.t SET PARTITIONED BY (k)"},
                {"op": "sql", "name": "seed", "sql": "INSERT INTO lc.t SELECT range, 0 FROM range(1000)"},
                {"op": "sql", "name": "snap_before", "sql": "SELECT count(*) FROM lc.snapshots()"},
                {"op": "sleep_until", "epoch": start_at(sc, dur.get("commit"))},
                {"op": "sql", "name": "insert", "sql": "INSERT INTO lc.t SELECT range + 1000000, range % 300 FROM range(30000)"},
                {"op": "secret", "token": fresh["c"]},
                {"op": "sql", "name": "snap_after_failure", "sql": "SELECT count(*) FROM lc.snapshots()"},
                {"op": "sql", "name": "count_after_failure", "sql": "SELECT count(*), count(DISTINCT id) FROM lc.t"},
                {"op": "sql", "name": "orphans_dry", "sql": "SELECT count(*) FROM ducklake_delete_orphaned_files('lc', dry_run => true, older_than => now())"},
                {"op": "sql", "name": "retry", "sql": "INSERT INTO lc.t SELECT range + 1000000, range % 300 FROM range(30000)"},
                {"op": "sql", "name": "count_after_retry", "sql": "SELECT count(*), count(DISTINCT id) FROM lc.t"},
                {"op": "sql", "name": "snap_after_retry", "sql": "SELECT count(*) FROM lc.snapshots()"},
                {"op": "sql", "name": "orphans_delete", "sql": "SELECT count(*) FROM ducklake_delete_orphaned_files('lc', older_than => now())"},
                {"op": "sql", "name": "orphans_left", "sql": "SELECT count(*) FROM ducklake_delete_orphaned_files('lc', dry_run => true, older_than => now())"},
                {"op": "sql", "name": "count_final", "sql": "SELECT count(*), count(DISTINCT id) FROM lc.t"},
            ]),
            "exp-multipart": ([sm, fresh["m"]], [
                {"op": "secret", "token": sm},
                {"op": "sql", "name": "mpu1", "sql": "SET s3_uploader_max_filesize='50GB'"},
                {"op": "sql", "name": "mpu2", "sql": "SET s3_uploader_thread_limit=1"},
                {"op": "sleep_until", "epoch": start_at(sm, dur.get("multipart"))},
                {"op": "sql", "name": "upload", "sql": f"COPY (SELECT range AS id, md5(range::text) || md5((range * 7)::text) AS v FROM range(1500000)) TO '{self.g}/mpu/exp.parquet' (FORMAT parquet)"},
            ]),
        }
        res: dict[str, dict] = {}
        th = [threading.Thread(target=lambda k=k, u=u, s=s: res.__setitem__(k, self.client(k, u, s))) for k, (u, s) in progs.items()]
        for t in th:
            t.start()
        for t in th:
            t.join()
        exp = {k: S.iso(dt.datetime.fromtimestamp(self.tok.expires(t), dt.UTC)) for k, t in
               (("read", sr), ("write", sw), ("commit", sc), ("multipart", sm))}
        self.expiries = exp

        def crossed(s: dict, tok: str) -> str:
            end = s.get("start", 0) + (s.get("s") or 0)
            e = self.tok.expires(tok)
            return "expiry inside the statement" if s.get("start", 0) < e < end else \
                ("statement ended before expiry" if end <= e else "statement started after expiry")

        r = res["exp-read"]
        lr = step(r, "long_read")
        c = Case("6", "token expiry during a read (no cache)", "writer, 300 s token", "long read over 300 files, one thread",
                 "the read fails once the token expires", f"expiry {exp['read']}")
        cl = "pass" if not lr.get("ok") and crossed(lr, sr) == "expiry inside the statement" else \
            ("not provoked" if lr.get("ok") else "recorded")
        self.add(c.done(f"{desc(lr)}; {crossed(lr, sr)}", cl, codes(lr)))
        cr, rr = step(r, "cached_read"), step(r, "remote_read")
        c = Case("19", "read served by the cache after expiry", "writer, expired token", "re-read of a file read before expiry, cache on",
                 "recorded: success here proves nothing about authentication")
        self.add(c.done(desc(cr), "recorded", codes(cr)))
        c = Case("20", "read that must reach Cloud Storage after expiry", "writer, expired token", "same file, external cache off",
                 "401/403")
        self.add(c.done(desc(rr), "pass" if not rr.get("ok") else "fail", codes(rr)))
        ar = step(r, "after_renewal")
        c = Case("9", "token renewal", "writer, new token", "fresh impersonated token after expiry", "reads succeed again")
        self.add(c.done(desc(ar), "pass" if ar.get("ok") else "fail"))
        c = Case("10", "secret update on the same connection", "writer", "CREATE OR REPLACE SECRET, same connection, same statement re-run",
                 "succeeds without reconnecting")
        self.add(c.done(f"after renewal {desc(ar)} (no reconnect in this program)", "pass" if ar.get("ok") else "fail"))

        r = res["exp-write"]
        wr, rt, cnt = step(r, "write"), step(r, "retry"), step(r, "count")
        objs = self.list_objects(f"{self.p}/wexp/")
        c = Case("7", "token expiry during a write", "writer, 300 s token", "COPY partitioned into 300 files, one thread",
                 "fails part-way; some objects already written", f"expiry {exp['write']}")
        cl = "pass" if not wr.get("ok") and crossed(wr, sw) == "expiry inside the statement" else ("not provoked" if wr.get("ok") else "recorded")
        self.add(c.done(f"{desc(wr)}; {crossed(wr, sw)}; retry {desc(rt)}; count {cnt.get('rows')}; objects now {len(objs)}", cl, codes(wr)))

        r = res["exp-commit"]
        ins, sb, sa, cf = step(r, "insert"), step(r, "snap_before"), step(r, "snap_after_failure"), step(r, "count_after_failure")
        c = Case("8", "token expiry during a DuckLake commit (data files, then the catalog commit)", "writer, 300 s token",
                 "partitioned INSERT writing ~300 data files", "statement fails; no snapshot; files already uploaded stay as orphans",
                 f"expiry {exp['commit']}")
        cl = "pass" if not ins.get("ok") and sb.get("rows") == sa.get("rows") else ("not provoked" if ins.get("ok") else "fail")
        self.add(c.done(f"{desc(ins)}; {crossed(ins, sc)}; snapshots {sb.get('rows')} → {sa.get('rows')}; rows {cf.get('rows')}", cl, codes(ins)))
        rt, ca, od, ok_, ol, cfin = (step(r, n) for n in ("retry", "count_after_retry", "orphans_dry", "orphans_delete", "orphans_left", "count_final"))
        c = Case("14", "idempotent retry after a failed commit", "writer, new token", "the same INSERT again", "rows exactly once")
        exact = (ca.get("rows") or [[0, 0]])[0] == ["31000", "31000"]
        self.add(c.done(f"retry {desc(rt)}; rows {ca.get('rows')}", "pass" if rt.get("ok") and exact else "fail"))
        c = Case("12", "catalog integrity after failures", "writer", "snapshots and counts before/after failure and retry",
                 "failure adds no snapshot; retry adds one; counts exact")
        self.add(c.done(f"snapshots before {sb.get('rows')}, after failure {sa.get('rows')}, after retry {step(r, 'snap_after_retry').get('rows')}; final rows {cfin.get('rows')}",
                        "pass" if sb.get("rows") == sa.get("rows") and exact else "fail"))
        c = Case("17", "orphan identification (DuckLake data files and multipart uploads)", "writer; owner (XML API)",
                 "ducklake_delete_orphaned_files dry run; ListMultipartUploads", "orphans listed")
        mstat, ups = self.list_uploads(f"{self.p}/mpu/")
        self.orphan_uploads = ups
        self.add(c.done(f"DuckLake orphan files (dry run) {od.get('rows') or desc(od)}; incomplete multipart uploads under the prefix: {len(ups)} (HTTP {mstat})",
                        "pass" if od.get("ok") and mstat == 200 else "recorded", [mstat]))
        c = Case("18", "safe removal of orphans", "writer (DuckLake); owner (abort)",
                 "delete orphaned data files older than now; abort only this run's uploads, under its prefix, initiated before the failure",
                 "orphans gone; table intact")
        aborted = []
        mp_end = time.time()
        for u in ups:
            init = dt.datetime.fromisoformat(u["initiated"].replace("Z", "+00:00")).timestamp()
            if u["key"].startswith(f"{self.p}/mpu/") and init < mp_end:
                aborted.append(self.abort(u["key"], u["upload_id"]))
        _s, left = self.list_uploads(f"{self.p}/mpu/")
        self.add(c.done(f"DuckLake orphans deleted {ok_.get('rows') or desc(ok_)}, left {ol.get('rows')}; uploads aborted {aborted}, left {len(left)}; final rows {cfin.get('rows')}",
                        "pass" if ok_.get("ok") and not left and exact else "recorded", aborted))

        r = res["exp-multipart"]
        up = step(r, "upload")
        c = Case("16", "multipart upload interrupted by token expiry", "writer, 300 s token",
                 "COPY of ~1.5 M rows in 5 MB parts, one upload thread", "fails; an incomplete upload remains; no object",
                 f"expiry {exp['multipart']}")
        exists = any(o["name"].endswith("mpu/exp.parquet") for o in self.list_objects(f"{self.p}/mpu/"))
        cl = "pass" if not up.get("ok") and not exists else ("not provoked" if up.get("ok") else "recorded")
        self.add(c.done(f"{desc(up)}; {crossed(up, sm)}; final object present: {exists}; incomplete uploads found before abort: {len(ups)}", cl, codes(up)))

    # --- phase C ------------------------------------------------------------------------------------
    def phase_c(self) -> None:
        f = self.tok.issue("writer", 900)
        cat = self.work / "lake.ducklake"
        r = self.client("new-connection", [f], [
            {"op": "secret", "token": f},
            {"op": "sql", "name": "attach", "sql": f"ATTACH 'ducklake:{cat}' AS lake (DATA_PATH '{self.g}/lake/')"},
            {"op": "sql", "name": "count", "sql": "SELECT count(*), count(DISTINCT id) FROM lake.claims"},
            {"op": "sql", "name": "files", "sql": "SELECT data_file, data_file_size_bytes FROM ducklake_list_files('lake', 'claims')"},
            {"op": "sql", "name": "files_all", "sql": "SELECT list(data_file || '|' || data_file_size_bytes) FROM ducklake_list_files('lake', 'claims')"},
        ])
        c = Case("11", "recovery through a new connection", "writer, new token", "new process, new secret, re-attach the catalog",
                 "catalog and data readable")
        self.add(c.done(f"{desc(step(r, 'count'))}", "pass" if step(r, "count").get("ok") else "fail"))
        c = Case("13", "integrity of the persisted objects", "owner (JSON API)", "every data file in the catalog exists with its size",
                 "all present, sizes equal")
        listed = (step(r, "files_all").get("rows") or [[""]])[0][0]
        pairs = re.findall(r"([^,\[\]' ]+\.parquet)\|(\d+)", listed or "")
        bad = []
        for path, size in pairs:
            name = path.split(f"gs://{self.b}/", 1)[-1]
            code, meta = self.head(name)
            if code != 200 or str(meta.get("size")) != size:
                bad.append((name[-40:], code))
        self.add(c.done(f"{len(pairs)} catalog files checked, mismatches {len(bad)} {bad[:3]}", "pass" if pairs and not bad else "fail"))
        # negatives
        rd, dn, inv = self.tok.issue("reader", 600), self.tok.issue("denied", 600), self.tok.issue("writer", 600)
        self.tok.values["invalid-0"] = ("ya29.invalid-" + "x" * 40, time.time(), 600)
        rev_code, _b = self._revoke(inv)
        steps = [
            {"op": "secret", "token": rd},
            {"op": "sql", "name": "reader_reads", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            {"op": "sql", "name": "reader_writes", "sql": f"COPY (SELECT 1 AS x) TO '{self.g}/neg/reader.parquet' (FORMAT parquet)"},
            *[{"op": "sql", "name": f"nc{i}", "sql": s} for i, s in enumerate(FORCE_REMOTE)],
            {"op": "secret", "token": dn},
            {"op": "sql", "name": "denied_reads", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            {"op": "secret", "token": "invalid-0"},
            {"op": "sql", "name": "invalid_reads", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            {"op": "secret", "token": inv},
            {"op": "sql", "name": "revoked_reads", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
        ]
        r = self.client("negatives", [rd, dn, "invalid-0", inv], steps)
        c = Case("22", "negative permissions and invalid credentials", "reader; unbound identity; invalid token; revoked token",
                 "read and write attempts", "reader reads only; others refused; codes distinguish invalid/expired/revoked")
        obs = {n: desc(step(r, n)) for n in ("reader_reads", "reader_writes", "denied_reads", "invalid_reads", "revoked_reads")}
        ok = step(r, "reader_reads").get("ok") and not any(step(r, n).get("ok") for n in ("reader_writes", "denied_reads", "invalid_reads"))
        self.add(c.done(json.dumps(obs) + f"; revoke endpoint HTTP {rev_code}", "pass" if ok else "fail",
                        codes(*(step(r, n) for n in obs)) + [rev_code]))

    def _revoke(self, tok: str):
        data = urllib.parse.urlencode({"token": self.tok.value(tok)}).encode()
        req = urllib.request.Request("https://oauth2.googleapis.com/revoke", data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, b""
        except urllib.error.HTTPError as e:
            return e.code, b""

    def leak_scan(self, extra_files: list[Path]) -> None:
        c = Case("21", "no credential in logs or outputs", "-", "search every token value issued in this run in client outputs, "
                 "error messages, the gcloud journal, the evidence files and the DuckDB HTTP debug logs",
                 "no value in any output; HTTP debug logs reported separately")
        values = [v[0] for v in self.tok.values.values() if not v[0].startswith("ya29.invalid-")]
        def has(t):
            return any(v in t for v in values)
        outputs = []
        for p in [S.JOURNAL, *extra_files]:
            if p.is_file() and has(p.read_text(errors="replace")):
                outputs.append(p.name)
        if has(json.dumps(self.raw)):
            outputs.append("client results")
        http_logs = sorted(p.name for p in S.WORK.glob("*/http-*.log") if has(p.read_text(errors="replace")))
        self.add(c.done(f"{len(values)} token values searched; found in outputs/errors/journal/evidence: {outputs or 'none'}; "
                        f"DuckDB HTTP debug logs (local, mode 600, deleted at cleanup) containing a token: {len(http_logs)} of "
                        f"{len(list(S.WORK.glob('*/http-*.log')))} - DuckDB 1.5.6 logs the Authorization header in clear when "
                        "HTTP logging is enabled", "pass (outputs) / finding (HTTP debug log)" if not outputs else "fail"))

    # --- supplement (after the main run): exact expiry, post-rejection reads, killed multipart, orphans -----
    def tokeninfo(self, tok: str) -> dict:
        data = urllib.parse.urlencode({"access_token": self.tok.value(tok)}).encode()
        req = urllib.request.Request("https://oauth2.googleapis.com/tokeninfo", data=data, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError as e:
            return {"http": e.code, "error": e.read().decode(errors="replace")[:200]}
        return {"http": 200, "exp": int(d.get("exp", 0)), "expires_in": int(d.get("expires_in", 0))}

    def supplement(self) -> None:
        import signal
        import subprocess
        e = self.tok.issue("writer", S.SHORT_LIFETIME_S)
        fresh = self.tok.issue("writer", 1800)
        info = self.tokeninfo(e)
        exp = info.get("exp") or self.tok.expires(e)
        self.exact_expiry = {"tokeninfo": info, "exp": S.iso(dt.datetime.fromtimestamp(exp, dt.UTC))}
        probe_url = f"https://storage.googleapis.com/storage/v1/b/{self.b}/o/{urllib.parse.quote(self.p + '/basic/t.parquet', safe='')}?fields=size"
        probes = []
        def probe():
            while time.time() < exp + 420:
                code, body = S.api(self.tok, e, "GET", probe_url)
                probes.append({"t_rel_exp_s": round(time.time() - exp, 1), "http": code,
                               "body": "" if code == 200 else body.decode(errors="replace")[:160]})
                if code == 401 and sum(1 for p in probes if p["http"] == 401) >= 3:
                    return
                time.sleep(5 if time.time() > exp - 20 else 20)
        steps = [
            {"op": "secret", "token": e},
            {"op": "sql", "name": "warm", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            {"op": "sql", "name": "threads", "sql": "SET threads=1"},
            *[{"op": "sql", "name": f"nc{i}", "sql": q} for i, q in enumerate(FORCE_REMOTE)],
            {"op": "sleep_until", "epoch": exp - 30},
            {"op": "sql", "name": "long_read", "sql": f"SELECT count(*) FROM read_parquet('{self.g}/many/*/*.parquet')"},
            {"op": "sleep_until", "epoch": exp + 240},
            {"op": "sql", "name": "cache_on", "sql": "SET enable_external_file_cache=true"},
            {"op": "sql", "name": "cached_read", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            *[{"op": "sql", "name": f"nc2{i}", "sql": q} for i, q in enumerate(FORCE_REMOTE)],
            {"op": "sql", "name": "remote_read", "sql": f"SELECT count(*) FROM '{self.g}/basic/t.parquet'"},
            {"op": "sql", "name": "remote_read_other", "sql": f"SELECT count(*) FROM '{self.g}/conc/w0.parquet'"},
            {"op": "secret", "token": fresh},
            {"op": "sql", "name": "after_renewal", "sql": f"SELECT count(*) FROM '{self.g}/conc/w0.parquet'"},
        ]
        res = {}
        th = [threading.Thread(target=probe),
              threading.Thread(target=lambda: res.__setitem__("x", self.client("sup-expiry", [e, fresh], steps)))]
        for t in th:
            t.start()
        # meanwhile: multipart interrupted by killing the writer process (deterministic interruption)
        k = self.tok.issue("writer", 900)
        prog = {"tokens": {k: self.tok.value(k)}, "settings": [], "http_log": None, "steps": [
            {"op": "secret", "token": k},
            {"op": "sql", "name": "m1", "sql": "SET s3_uploader_max_filesize='50GB'"},
            {"op": "sql", "name": "m2", "sql": "SET s3_uploader_thread_limit=1"},
            {"op": "sql", "name": "upload", "sql": f"COPY (SELECT range AS id, md5(range::text) || md5((range * 7)::text) AS v FROM range(1500000)) TO '{self.g}/mpu/killed.parquet' (FORMAT parquet)"}]}
        pr = subprocess.Popen([S.PY, "-I", str(S.REPO / "tools/s01/client.py")], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
        pr.stdin.write(json.dumps(prog))
        pr.stdin.close()
        time.sleep(35)
        pr.send_signal(signal.SIGKILL)
        pr.wait()
        killed_at = time.time()
        time.sleep(5)
        code, ups = self.list_uploads(f"{self.p}/mpu/")
        parts = None
        if ups:
            pc, body = S.api(self.tok, self.owner, "GET", f"https://storage.googleapis.com/{self.b}/{urllib.parse.quote(ups[0]['key'])}?uploadId={urllib.parse.quote(ups[0]['upload_id'])}")
            parts = len(re.findall(r"<Part>", body.decode(errors="replace")))
        obj = any(o["name"].endswith("mpu/killed.parquet") for o in self.list_objects(f"{self.p}/mpu/"))
        c = Case("16", "interrupted multipart upload (writer process killed after 35 s)", "writer", "COPY of 105 MB in 5 MB parts, SIGKILL",
                 "an incomplete upload with parts remains; no object")
        self.add(c.done(f"incomplete uploads under the prefix: {len(ups)} (HTTP {code}); parts in the first: {parts}; final object present: {obj}",
                        "pass" if ups and not obj else "fail", [code]))
        c = Case("17b", "orphan multipart identification", "owner (XML API)", "GET ?uploads&prefix, GET ?uploadId", "listed with key, id, initiation")
        self.add(c.done(json.dumps([{"key": u["key"].split("/s01/")[-1][-40:], "initiated": u["initiated"]} for u in ups]),
                        "pass" if ups else "fail"))
        aborted = []
        for u in ups:
            init = dt.datetime.fromisoformat(u["initiated"].replace("Z", "+00:00")).timestamp()
            if u["key"].startswith(f"{self.p}/mpu/") and init < killed_at:
                aborted.append(self.abort(u["key"], u["upload_id"]))
        _c, left = self.list_uploads(f"{self.p}/mpu/")
        c = Case("18b", "safe removal of incomplete uploads", "owner", "abort only uploads under this run's prefix initiated before the kill",
                 "none left; other objects untouched")
        base_ok = any(o["name"].endswith("mpu/base.parquet") for o in self.list_objects(f"{self.p}/mpu/"))
        self.add(c.done(f"aborted {aborted}; left {len(left)}; completed object of 16a still present: {base_ok}",
                        "pass" if aborted and not left and base_ok else "fail", aborted))
        # DuckLake orphan files: list with the dry run, delete one object at a time, verify
        o = self.tok.issue("writer", 900)
        cat_c = self.work_main / "lake-c.ducklake"
        r = self.client("sup-orphans", [o], [
            {"op": "secret", "token": o},
            {"op": "sql", "name": "attach", "sql": f"ATTACH 'ducklake:{cat_c}' AS lc (DATA_PATH '{self.g}/lakec/')"},
            {"op": "sql", "name": "list", "sql": "SELECT list(path) FROM ducklake_delete_orphaned_files('lc', dry_run => true, older_than => now())"},
            {"op": "sql", "name": "count", "sql": "SELECT count(*), count(DISTINCT id) FROM lc.t"}], http_log=False)
        paths = re.findall(r"gs://[^,\]\['\s]+", str(step(r, "list").get("rows") or ""))
        deleted = []
        for pth in paths:
            name = pth.split(f"gs://{self.b}/", 1)[-1]
            code, _ = S.api(self.tok, o, "DELETE", f"https://storage.googleapis.com/storage/v1/b/{self.b}/o/{urllib.parse.quote(name, safe='')}")
            deleted.append(code)
        r2 = self.client("sup-orphans-after", [o], [
            {"op": "secret", "token": o},
            {"op": "sql", "name": "attach", "sql": f"ATTACH 'ducklake:{cat_c}' AS lc (DATA_PATH '{self.g}/lakec/')"},
            {"op": "sql", "name": "left", "sql": "SELECT count(*) FROM ducklake_delete_orphaned_files('lc', dry_run => true, older_than => now())"},
            {"op": "sql", "name": "count", "sql": "SELECT count(*), count(DISTINCT id) FROM lc.t"}], http_log=False)
        c = Case("18c", "safe removal of DuckLake orphan files", "writer",
                 "paths from ducklake_delete_orphaned_files(dry_run); per-object DELETE (JSON API); the bulk delete of the function itself failed with HTTP 400 on GCS",
                 "orphans gone; table intact")
        hist = {str(k): deleted.count(k) for k in set(deleted)}
        self.add(c.done(f"orphans listed {len(paths)}; DELETE status {hist}; left {step(r2, 'left').get('rows')}; rows {step(r2, 'count').get('rows')} (before {step(r, 'count').get('rows')})",
                        "pass" if paths and step(r2, "left").get("rows") == [["0"]] and step(r2, "count").get("rows") == step(r, "count").get("rows") else "recorded"))
        for t in th:
            t.join()
        x = res["x"]
        rej = next((p["t_rel_exp_s"] for p in probes if p["http"] == 401), None)
        last_ok = max((p["t_rel_exp_s"] for p in probes if p["http"] == 200), default=None)
        self.probes = probes
        c = Case("E", "exact acceptance of an expired token by Cloud Storage", "writer, 300 s token, exp from tokeninfo",
                 "JSON API GET every 5 s around exp", "first 401 at or shortly after exp")
        self.add(c.done(f"exp {self.exact_expiry['exp']}; last 200 at exp{last_ok:+} s; first 401 at exp{rej:+} s; 401 body: {next((p['body'] for p in probes if p['http'] == 401), '')[:120]}"
                        if rej is not None else f"no 401 within the probe window; last 200 at exp{last_ok:+} s", "recorded", [p["http"] for p in probes]))
        lr = step(x, "long_read")
        c = Case("6", "expiry during a read (statement starts 30 s before exp; no cache)", "writer, 300 s token", "long read over 300 files, one thread",
                 "fails once Cloud Storage rejects the token")
        self.add(c.done(f"{desc(lr)}; statement start exp{lr.get('start', 0) - exp:+.0f} s", "pass" if lr.get("ok") is False else "recorded", codes(lr)))
        cr, rr, ro, ar = (step(x, n) for n in ("cached_read", "remote_read", "remote_read_other", "after_renewal"))
        c = Case("19", "cache-served read after rejection", "expired token", "re-read of a file read before expiry, cache on, at exp+240 s",
                 "recorded: a success is not authentication")
        self.add(c.done(desc(cr), "recorded", codes(cr)))
        c = Case("20", "read that must reach Cloud Storage after rejection", "expired token", "same file and an unread file, caches off, at exp+240 s", "401")
        self.add(c.done(f"same file: {desc(rr)}; unread file: {desc(ro)}", "pass" if rr.get("ok") is False and ro.get("ok") is False else "fail", codes(rr, ro)))
        c = Case("9b", "renewal after rejection, same connection", "writer, new token", "CREATE OR REPLACE SECRET, re-read", "succeeds")
        self.add(c.done(desc(ar), "pass" if ar.get("ok") else "fail"))


def cmd_cases(a) -> int:
    st = S.load_state()
    if st.get("phase") not in ("provisioned", "cases"):
        print(f"phase {st.get('phase')}: provision first")
        return 1
    S.deadline_ok("stop_new_tests")
    if not S.PY:
        raise S.Refused("PDR_S01_PYTHON (the Python with duckdb 1.5.6) is not set")
    gc = S.Gcloud(st)
    now = dt.datetime.now(dt.UTC).strftime("%H%M%S")
    st["phase"] = "cases"
    S.save_state(st)
    started = S.iso()
    if getattr(a, "supplement", None):
        b = Battery(st, gc, a.supplement, phase_tag=f"{a.supplement}-sup-{now}")
        b.supplement()
        S.deadline_ok("stop_new_tests")
        b.phase_c()
        name = f"cases-{a.supplement}-supplement"
        out = {"started_at": started, "tag": a.supplement, "exact_expiry": b.exact_expiry, "expiry_probes": b.probes,
               "class": "A (real Cloud Storage, DuckDB 1.5.6 local, synthetic data)", "cases": b.cases}
    else:
        b = Battery(st, gc, now)
        b.wait_for_iam()
        dur = b.phase_a()
        S.deadline_ok("stop_new_tests")
        b.concurrency()
        S.deadline_ok("stop_new_tests")
        b.phase_b(dur)
        S.deadline_ok("stop_new_tests")
        b.phase_c()
        name = f"cases-{now}"
        out = {"started_at": started, "tag": now, "iam_propagation_s": getattr(b, "iam_ready_s", None),
               "impersonation_ready_s": getattr(b, "impersonation_ready_s", None), "durations_phase_a_s": dur,
               "token_expiries": getattr(b, "expiries", {}), "token_lifetime_s": S.SHORT_LIFETIME_S,
               "class": "A (real Cloud Storage, DuckDB 1.5.6 local, synthetic data)", "cases": b.cases}
    S.evidence_write(f"{name}.json", out, st)
    S.evidence_write(f"client-results-{name}.json", b.raw, st)
    b.leak_scan([S.EVIDENCE / f"{name}.json", S.EVIDENCE / f"client-results-{name}.json"])
    out["cases"] = b.cases
    out["finished_at"] = S.iso()
    S.evidence_write(f"{name}.json", out, st)
    st.setdefault("timeline", {})[f"{name}_started_at"], st["timeline"][f"{name}_finished_at"] = started, out["finished_at"]
    S.save_state(st)
    return 0

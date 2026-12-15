"""S-02 case battery (doc 29 §1 cases 1–9, A-11 §3.6). Run by `spike.py cases` after provisioning.

Every case records: what was run, the outcome, timings, and a level: M (measured on Cloud SQL in
this run), L (local PostgreSQL 16.16, from the earlier drill, for comparison only), D, H. A case
that cannot run is recorded as such; a permission is never widened to make a case pass.

Bounds fixed before execution (A-11 §3.6): synthetic data only (upstream's generator, its default
sizes); WAL written by the stalled-slot case at most 1 GiB and 10 min; every case checks the
stop-new-tests deadline first; slots are dropped at the end and verified absent.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import psycopg

from tools.s02 import spike as S
from tools.security.credential_guard import Guard

UPSTREAM = Path(os.environ.get("PDR_UPSTREAM", ""))
CATALOG_PORT = 55434
CATALOG_CONTAINER = "pdrs02-lakehouse-catalog"
CATALOG_IMAGE = "postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
WAL_LIMIT_BYTES = 1 << 30
STALL_LIMIT_S = 600
PROBE_TABLE = "pdr_s02_probe"
OPTIONS = ["format-version", "2", "include-timestamp", "1", "include-transaction", "1", "include-lsn", "1"]


def conn(user: str, dbname: str = S.DATABASE, autocommit: bool = True, timeout: int = 10):
    return psycopg.connect(host="127.0.0.1", port=S.PORT, dbname=dbname, user=user, passfile=str(S.PGPASS),
                           sslmode="disable", connect_timeout=timeout, autocommit=autocommit)


def lsn_int(lsn: str) -> int:
    hi, lo = lsn.split("/")
    return (int(hi, 16) << 32) + int(lo, 16)


def wait_listening(port: int, limit_s: float) -> bool:
    import socket
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit_s:
        with socket.socket() as sk:
            sk.settimeout(1)
            if sk.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.5)
    return False


AUTHZ_MARKERS = ("NOT_AUTHORIZED", "403", "PERMISSION_DENIED", "cloudsql.instances.connect", "not authorized")


def authz_denied_in_log(log: Path, offset: int) -> bool:
    """True when the proxy log, after `offset`, shows an authorization refusal."""
    try:
        with open(log, "rb") as fh:
            fh.seek(offset)
            text = fh.read().decode("utf-8", "replace")
    except OSError:
        return False
    return any(m in text for m in AUTHZ_MARKERS)


class Battery:
    def __init__(self, st: dict):
        self.st = st
        self.guard = Guard()
        for line in S.PGPASS.read_text().splitlines():
            self.guard.add(line.rsplit(":", 1)[-1])
        self.gc = S.Gcloud(st)
        self.tokens = S.Tokens(self.gc, st, self.guard)
        self.results = []
        self.proxy = None

    # --- plumbing ---------------------------------------------------------------------------------
    def case(self, cid: str, title: str, fn):
        try:
            S.deadline_ok("stop_new_tests")
        except S.Refused as exc:
            self.results.append({"id": cid, "title": title, "status": "not run", "reason": str(exc)})
            return
        t0 = time.monotonic()
        rec = {"id": cid, "title": title, "started": S.iso()}
        try:
            rec.update(fn() or {})
            rec.setdefault("status", "passed")
        except Exception as exc:  # noqa: BLE001 - recorded; the battery continues
            rec.update(status="error", error=self.guard.redact(f"{type(exc).__name__}: {exc}")[:500])
        rec["s"] = round(time.monotonic() - t0, 1)
        self.results.append(rec)
        print(self.guard.safe_text(json.dumps({k: rec[k] for k in ("id", "status", "s")})), flush=True)
        self.save()

    def save(self):
        S.evidence_write("cases.json", {"generated": S.iso(), "cases": self.results}, self.st)

    def ensure_proxy(self):
        if self.proxy is None or self.proxy.poll() is not None:
            self.proxy = S.start_proxy(self.st)
            for _ in range(60):
                try:
                    with conn("postgres", "postgres", timeout=5):
                        return
                except psycopg.OperationalError:
                    time.sleep(2)
            raise RuntimeError("proxy did not come up")

    def q(self, c, sql, args=None):
        return c.execute(sql, args).fetchall()

    def try_sql(self, user, sql, dbname=S.DATABASE):
        try:
            with conn(user, dbname) as c:
                cur = c.execute(sql)
                rows = cur.fetchall() if cur.description else []
            return {"ok": True, "rows": [list(map(str, r)) for r in rows[:3]]}
        except psycopg.Error as exc:
            return {"ok": False, "sqlstate": exc.sqlstate, "error": self.guard.redact(str(exc).splitlines()[0])[:200]}

    # --- cases ------------------------------------------------------------------------------------
    def c01_server(self):
        with conn("postgres", "postgres") as c:
            r = {k: self.q(c, f"SHOW {k}")[0][0] for k in ("server_version", "wal_level", "max_replication_slots",
                                                             "max_wal_senders", "max_slot_wal_keep_size", "wal_keep_size")}
            r["postgres_rolsuper"] = self.q(c, "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")[0][0]
            r["postgres_member_of"] = [x[0] for x in self.q(c, "SELECT b.rolname FROM pg_auth_members m JOIN pg_roles b "
                                                               "ON m.roleid = b.oid JOIN pg_roles u ON m.member = u.oid "
                                                               "WHERE u.rolname = current_user ORDER BY 1")]
        return {"observed": r, "level": "M",
                "status": "passed" if r["server_version"].startswith("16.") and r["wal_level"] == "logical" else "failed"}

    def c02_setup(self):
        out = {}
        with conn("postgres", "postgres") as c:
            for name, sql in (("replication_attribute", "ALTER ROLE legacy WITH REPLICATION"),
                              ("membership_for_owner_change", "GRANT legacy TO postgres"),
                              ("database_owner", f"ALTER DATABASE {S.DATABASE} OWNER TO legacy")):
                try:
                    c.execute(sql)
                    out[name] = "ok"
                except psycopg.Error as exc:
                    out[name] = f"refused {exc.sqlstate}"
        schema = (UPSTREAM / "legacy_db/init/01_schema.sql").read_text()
        with conn("legacy") as c:
            c.execute(schema)
            c.execute(f"CREATE TABLE {PROBE_TABLE} (id int PRIMARY KEY, v text)")
            out["tables"] = [x[0] for x in self.q(c, "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1")]
        return {"observed": out, "level": "M",
                "status": "passed" if out["replication_attribute"] == "ok" else "failed"}

    def c03_negative(self):
        r = {"norepl_create_slot": self.try_sql("pdr_norepl", "SELECT pg_create_logical_replication_slot('pdr_neg','wal2json')"),
             "norepl_read_probe": self.try_sql("pdr_norepl", f"SELECT count(*) FROM {PROBE_TABLE}"),
             "legacy_create_role": self.try_sql("legacy", "CREATE ROLE pdr_should_fail"),
             "legacy_alter_system": self.try_sql("legacy", "ALTER SYSTEM SET wal_level = 'replica'")}
        denied = all(not v["ok"] for v in r.values())
        return {"observed": r, "level": "M", "status": "passed" if denied else "failed",
                "expectation": "every operation denied to the identities that lack the right"}

    def _changes(self, c, slot, fn="peek", upto=None):
        opts = OPTIONS + ["add-tables", f"public.{PROBE_TABLE}"]
        arglist = ", ".join(["%s"] * len(opts))
        rows = self.q(c, f"SELECT lsn::text, xid::text, data FROM pg_logical_slot_{fn}_changes(%s, NULL, %s, {arglist})",
                      [slot, upto, *opts])
        return [(lsn, xid, json.loads(d)) for lsn, xid, d in rows]

    def c04_wal2json(self):
        with conn("legacy") as c:
            lsn = self.q(c, "SELECT lsn::text FROM pg_create_logical_replication_slot('pdr_s02_probe', 'wal2json')")[0][0]
            c.execute(f"BEGIN; INSERT INTO {PROBE_TABLE} VALUES (1,'a'),(2,'b'); UPDATE {PROBE_TABLE} SET v='c' WHERE id=1; COMMIT")
            c.execute(f"BEGIN; DELETE FROM {PROBE_TABLE} WHERE id=2; COMMIT")
            peek = self._changes(c, "pdr_s02_probe")
            raw_actions = [d.get("action") for _l, _x, d in peek]
            actions = []  # empty transactions (B immediately followed by C) are not the probe's
            for a_ in raw_actions:
                if a_ == "C" and actions and actions[-1] == "B":
                    actions.pop()
                else:
                    actions.append(a_)
            lsns = [lsn_int(lv) for lv, _x, _d in peek]
            got = self._changes(c, "pdr_s02_probe", "get")
            again = self._changes(c, "pdr_s02_probe")
            slot = self.q(c, "SELECT plugin, slot_type, confirmed_flush_lsn::text, wal_status FROM pg_replication_slots "
                             "WHERE slot_name='pdr_s02_probe'")[0]
            c.execute(f"INSERT INTO {PROBE_TABLE} VALUES (3,'d')")
            adv = self.q(c, "SELECT end_lsn::text FROM pg_replication_slot_advance('pdr_s02_probe', pg_current_wal_lsn())")[0][0]
            after_adv = self._changes(c, "pdr_s02_probe")
            self.q(c, "SELECT pg_drop_replication_slot('pdr_s02_probe')")
            gone = self.q(c, "SELECT count(*) FROM pg_replication_slots WHERE slot_name='pdr_s02_probe'")[0][0]
        ok = (actions == ["B", "I", "I", "U", "C", "B", "D", "C"] and lsns == sorted(lsns) and len(got) == len(peek)
              and not again and not after_adv and gone == 0 and slot[0] == "wal2json")
        return {"observed": {"created_at_lsn": "<lsn>" if lsn else None, "actions": actions, "lsn_non_decreasing": lsns == sorted(lsns),
                             "consumed": len(got), "peek_after_get": len(again), "slot": [slot[0], slot[1], slot[3]],
                             "advanced": bool(adv), "peek_after_advance": len(after_adv), "dropped": gone == 0,
                             "sample_change": peek[1][2] if len(peek) > 1 else None},
                "level": "M", "status": "passed" if ok else "failed",
                "local_reference": "same options and actions on local PostgreSQL 16.16 + wal2json 2.7 (L, drill evidence)"}

    def c05_superuser_functions(self):
        r = {}
        with conn("postgres", "postgres") as c:
            for name, sql in (("switch_wal_as_postgres", "SELECT pg_switch_wal()"), ("checkpoint_as_postgres", "CHECKPOINT"),
                              ("grant_switch_wal", "GRANT EXECUTE ON FUNCTION pg_switch_wal() TO legacy"),
                              ("grant_pg_checkpoint", "GRANT pg_checkpoint TO legacy")):
                try:
                    c.execute(sql)
                    r[name] = "ok"
                except psycopg.Error as exc:
                    r[name] = f"refused {exc.sqlstate}: {self.guard.redact(str(exc).splitlines()[0])[:120]}"
        r["switch_wal_as_legacy"] = self.try_sql("legacy", "SELECT pg_switch_wal()")
        r["checkpoint_as_legacy"] = self.try_sql("legacy", "CHECKPOINT")
        r["emit_message_as_legacy"] = self.try_sql("legacy", "SELECT pg_logical_emit_message(true, 'pdr', 'x')")
        return {"observed": r, "level": "M", "status": "observed",
                "note": "the upstream drill needs pg_switch_wal (superuser locally); the outcome decides the drill's adaptation"}

    def c06_flags(self):
        r = self.gc.run(["sql", "flags", "list", "--database-version=POSTGRES_16",
                         "--format=json(name,type,minValue,maxValue,requiresRestart)"], check=False)
        flags = {f["name"]: f for f in json.loads(r.stdout or "[]")} if r.returncode == 0 else {}
        want = ("max_slot_wal_keep_size", "wal_keep_size", "max_replication_slots", "max_wal_senders",
                "cloudsql.logical_decoding", "wal_sender_timeout")
        return {"observed": {k: flags.get(k, "not settable") for k in want}, "level": "M (Admin API flag list)",
                "status": "observed"}

    def c07_consumer_interruption(self):
        with conn("legacy") as c:
            self.q(c, "SELECT pg_create_logical_replication_slot('pdr_s02_consumer', 'wal2json')")
            for i in range(3):
                c.execute(f"INSERT INTO {PROBE_TABLE} VALUES ({100 + i}, 'tx{i}')")
            first = self._changes(c, "pdr_s02_consumer")
            commits = [lv for lv, _x, d in first if d.get("action") == "C"]
            # the consumer applies transaction 1, advances to its commit, then "crashes"
            self.q(c, "SELECT pg_replication_slot_advance('pdr_s02_consumer', %s::pg_lsn)", [commits[0]])
        with conn("legacy") as c:  # a new consumer process
            rest = self._changes(c, "pdr_s02_consumer")
            lag = self.q(c, "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint FROM pg_replication_slots "
                            "WHERE slot_name='pdr_s02_consumer'")[0][0]
            self.q(c, "SELECT pg_drop_replication_slot('pdr_s02_consumer')")
        ids_rest = [d.get("columns", [{}])[0].get("value") for _l, _x, d in rest if d.get("action") == "I"]
        ok = ids_rest == [101, 102]
        return {"observed": {"transactions": len(commits), "after_restart_inserts": ids_rest, "lag_bytes": lag,
                             "no_loss_no_duplicate": ok}, "level": "M", "status": "passed" if ok else "failed"}

    def _catalog(self, up: bool):
        if up:
            from tools.security.gate import guard as security_gate  # A-24a-R3: SG5 before the container starts
            image_id = security_gate.require_image(CATALOG_IMAGE, "s02-catalog")
            subprocess.run(["docker", "run", "--pull=never", "--platform", image_id.platform, "-d", "--name", CATALOG_CONTAINER, "--label", "pdr-spike=s02",
                            "-p", f"127.0.0.1:{CATALOG_PORT}:5432", "-e", "POSTGRES_DB=lakehouse", "-e", "POSTGRES_USER=lakehouse",
                            "-e", "POSTGRES_PASSWORD=lakehouse", image_id], check=True, capture_output=True)
            for _ in range(60):
                if subprocess.run(["docker", "exec", CATALOG_CONTAINER, "pg_isready", "-U", "lakehouse"],
                                  capture_output=True).returncode == 0:
                    return
                time.sleep(2)
            raise RuntimeError("local catalog not ready")
        subprocess.run(["docker", "rm", "-f", CATALOG_CONTAINER], capture_output=True)

    def upstream_env(self) -> dict:
        lake = S.CONFIG / "lakehouse"
        lake.mkdir(exist_ok=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "GOOGLE_", "CLOUDSDK_"))}
        env.update(LEGACY_PG_DSN=f"host=127.0.0.1 port={S.PORT} dbname={S.DATABASE} user=legacy passfile={S.PGPASS} sslmode=disable",
                   LAKEHOUSE_CATALOG=f"host=127.0.0.1 port={CATALOG_PORT} dbname=lakehouse user=lakehouse password=lakehouse",
                   LAKEHOUSE_DATA_PATH=str(lake))
        return env

    def run_upstream(self, args: list[str], timeout: int = 1200) -> dict:
        t0 = time.monotonic()
        r = subprocess.run([sys.executable, *args], cwd=UPSTREAM, env=self.upstream_env(), capture_output=True, text=True,
                           timeout=timeout)
        tail = self.guard.redact((r.stdout + r.stderr)[-600:])
        return {"cmd": " ".join(args), "rc": r.returncode, "s": round(time.monotonic() - t0, 1), "tail": tail}

    def c08_upstream_unchanged(self):
        self._catalog(True)
        steps = [self.run_upstream(["legacy_db/seed/generate_legacy_data.py"]),
                 self.run_upstream(["ingestion/cdc_legacy.py", "snapshot"]),
                 self.run_upstream(["legacy_db/seed/simulate_changes.py", "--events", "200", "--duration", "20"]),
                 self.run_upstream(["ingestion/cdc_legacy.py", "sync"]),
                 self.run_upstream(["ingestion/cdc_legacy.py", "slot-status"])]
        ok = all(s["rc"] == 0 for s in steps)
        return {"observed": {"steps": steps}, "level": "M (upstream code unchanged, Cloud SQL through the proxy)",
                "status": "passed" if ok else "failed"}

    def _slot(self, name="lakehouse_cdc"):
        with conn("postgres", S.DATABASE) as c:
            r = self.q(c, "SELECT confirmed_flush_lsn::text, wal_status, pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint "
                          "FROM pg_replication_slots WHERE slot_name=%s", [name])
        return r[0] if r else None

    def _wait_db(self, limit_s=900) -> float:
        t0 = time.monotonic()
        while time.monotonic() - t0 < limit_s:
            try:
                with conn("postgres", "postgres", timeout=5):
                    return round(time.monotonic() - t0, 1)
            except psycopg.OperationalError:
                time.sleep(5)
        raise RuntimeError("database not reachable again in time")

    def c09_restart(self):
        before = self._slot()
        t0 = time.monotonic()
        s, op = S.api(self.tokens, "admin", "POST", f"{S.SQLADMIN}/projects/{self.st['project']}/instances/{S.INSTANCE}/restart")
        ok_op, op_s = S.wait_op(self.tokens, self.st, op, 900) if s == 200 else (False, 0)
        back = self._wait_db()
        after = self._slot()
        sync = self.run_upstream(["ingestion/cdc_legacy.py", "sync"])
        kept = before is not None and after is not None and after[0] == before[0]
        return {"observed": {"restart_operation_ok": ok_op, "operation_s": op_s, "reachable_after_s": back,
                             "total_s": round(time.monotonic() - t0, 1), "slot_kept": after is not None,
                             "confirmed_flush_lsn_kept": kept, "sync_after_restart_rc": sync["rc"]},
                "level": "M", "status": "passed" if ok_op and kept and sync["rc"] == 0 else "failed"}

    def c10_stalled_slot(self):
        samples, t0, written = [], time.monotonic(), 0
        payload = "x" * (256 * 1024)
        with conn("legacy") as c:
            start = self._slot()
            while time.monotonic() - t0 < STALL_LIMIT_S and written < WAL_LIMIT_BYTES:
                for _ in range(16):
                    c.execute("SELECT pg_logical_emit_message(true, 'pdr-s02', %s)", [payload])
                    written += len(payload)
                if int(time.monotonic() - t0) // 30 > len(samples) - 1:
                    s = self._slot()
                    samples.append({"t_s": round(time.monotonic() - t0), "retained_bytes": s[2] if s else None,
                                    "wal_status": s[1] if s else None})
        end = self._slot()
        dur = time.monotonic() - t0
        rate = (end[2] - start[2]) / dur * 3600 / (1 << 30) if end and start else None
        sync = self.run_upstream(["ingestion/cdc_legacy.py", "sync"], timeout=900)
        after = self._slot()
        return {"observed": {"written_bytes": written, "duration_s": round(dur), "samples": samples,
                             "retained_growth_gib_per_h": round(rate, 2) if rate is not None else None,
                             "wal_status_end": end[1] if end else None, "sync_rc": sync["rc"],
                             "retained_after_sync": after[2] if after else None},
                "limits": {"wal_bytes": WAL_LIMIT_BYTES, "seconds": STALL_LIMIT_S}, "level": "M", "status": "observed"}

    def c11_adapter(self):
        sys.path.insert(0, str(S.REPO / "runtime"))
        from pdr_step import shim

        def transport(method, url, headers, body):
            headers = dict(headers, Authorization=f"Bearer {self.tokens.get('admin')}")
            req = urllib.request.Request(url, data=body, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return r.status, dict(r.headers), r.read()
            except urllib.error.HTTPError as e:
                return e.code, dict(e.headers), e.read()

        be = shim.CloudSqlBackend({"payer-legacy-db": S.INSTANCE}, self.st["project"], transport, lambda: "unused",
                                  timeout_s=900, poll_s=5)
        t0 = time.monotonic()
        rc_stop = be("stop", "payer-legacy-db")
        stop_s = round(time.monotonic() - t0, 1)
        refused = self.try_sql("postgres", "SELECT 1", "postgres")
        t1 = time.monotonic()
        rc_start = be("start", "payer-legacy-db")
        start_s = round(time.monotonic() - t1, 1)
        back = self._wait_db()
        slot = self._slot()
        return {"observed": {"stop_rc": rc_stop, "stop_s": stop_s, "connection_while_stopped": refused,
                             "start_rc": rc_start, "start_s": start_s, "reachable_after_start_s": back,
                             "slot_after": slot is not None},
                "level": "M", "status": "passed" if rc_stop == 0 and rc_start == 0 and not refused["ok"] else "failed"}

    def c12_revocation(self):
        r = {"norepl_after_revoke": None}
        with conn("postgres", "postgres") as c:
            c.execute("ALTER ROLE legacy WITH NOREPLICATION")
        r["create_slot_without_replication"] = self.try_sql(
            "legacy", "SELECT pg_create_logical_replication_slot('pdr_s02_neg2','wal2json')")
        n = S.names(self.st)
        self.gc.run(["projects", "remove-iam-policy-binding", self.st["project"], f"--member=serviceAccount:{n['sa_client']}",
                     "--role=roles/cloudsql.client", "--condition=None"], project_scoped=False)
        t0 = time.monotonic()
        existing = self.try_sql("postgres", "SELECT 1", "postgres")
        if self.proxy:
            self.proxy.terminate()
            self.proxy.wait(30)
        log_mark = (S.CONFIG / "proxy.log").stat().st_size if (S.CONFIG / "proxy.log").exists() else 0
        self.proxy = S.start_proxy(self.st)
        # found in the run (2026-12-12): a query issued before the new proxy listens fails at once
        # and was counted as a denial. Wait for the local listener first; count a failure as a
        # denial only when the proxy log attributes it to authorization.
        listening = wait_listening(S.PORT, 30)
        denied_after, last_error = None, None
        while listening and time.monotonic() - t0 < 300:
            x = self.try_sql("postgres", "SELECT 1", "postgres")
            if not x["ok"]:
                last_error = x.get("error")
                if authz_denied_in_log(S.CONFIG / "proxy.log", log_mark):
                    denied_after = round(time.monotonic() - t0, 1)
                    break
            time.sleep(15)
        r["new_proxy_listening"] = listening
        r["last_error"] = last_error
        r.update(existing_proxy_right_after=existing["ok"], new_proxy_denied_after_s=denied_after,
                 within_limit=denied_after is not None)
        return {"observed": r, "level": "M",
                "status": "passed" if not r["create_slot_without_replication"]["ok"] and denied_after else "observed",
                "note": "connector authorization propagation measured up to 300 s; beyond it, recorded as not observed"}

    def c13_drop_slots(self):
        try:
            with conn("postgres", S.DATABASE, timeout=10) as c:
                slots = [x[0] for x in self.q(c, "SELECT slot_name FROM pg_replication_slots")]
                for s in slots:
                    self.q(c, "SELECT pg_drop_replication_slot(%s)", [s])
                left = self.q(c, "SELECT count(*) FROM pg_replication_slots")[0][0]
            return {"observed": {"dropped": slots, "left": left}, "status": "passed" if left == 0 else "failed", "level": "M"}
        except psycopg.OperationalError as exc:
            return {"observed": {"reachable": False, "error": self.guard.redact(str(exc).splitlines()[0])[:200]},
                    "status": "not verifiable: unreachable (slots end with the instance in cleanup)", "level": "M"}
        except psycopg.Error as exc:  # reachable, but the drop failed: never reported as unreachable
            return {"observed": {"reachable": True, "sqlstate": exc.sqlstate,
                                 "error": self.guard.redact(str(exc).splitlines()[0])[:200]},
                    "status": "failed", "level": "M"}


def cmd_cases(a) -> int:
    st = S.load_state()
    if st.get("phase") != "provisioned":
        print("provision first")
        return 1
    if not (UPSTREAM / "legacy_db/init/01_schema.sql").exists():
        print("PDR_UPSTREAM must point at the upstream checkout at the pinned SHA")
        return 1
    b = Battery(st)
    b.ensure_proxy()
    try:
        b.case("C01", "server version and replication settings", b.c01_server)
        b.case("C02", "replication attribute, owner, upstream schema", b.c02_setup)
        b.case("C03", "operations denied to identities without the right", b.c03_negative)
        b.case("C04", "wal2json format-version 2: create, peek, get, advance, drop; ordering", b.c04_wal2json)
        b.case("C05", "pg_switch_wal, CHECKPOINT, pg_checkpoint without superuser", b.c05_superuser_functions)
        b.case("C06", "settable flags (max_slot_wal_keep_size and others)", b.c06_flags)
        b.case("C07", "consumer interrupted and restarted: no loss, no duplicate", b.c07_consumer_interruption)
        b.case("C08", "upstream seed, snapshot, changes, sync, slot-status unchanged", b.c08_upstream_unchanged)
        b.case("C09", "instance restart: slot and confirmed_flush_lsn kept; sync continues", b.c09_restart)
        b.case("C10", "stalled slot: WAL retention under a bounded write loop", b.c10_stalled_slot)
        b.case("C11", "Cloud SQL adapter (S-03 checks 6-7): stop and start with post-condition", b.c11_adapter)
        b.case("C13", "drop every slot, verify none left (before access is revoked)", b.c13_drop_slots)
        b.case("C12", "revocation: NOREPLICATION and cloudsql.client removed", b.c12_revocation)
    finally:
        if not any(r["id"] == "C13" and r.get("status") == "passed" for r in b.results):
            b.results.append({"id": "C13b", "title": "drop every slot (best effort)", **b.c13_drop_slots()})
        b.save()
        b._catalog(False)
        if b.proxy:
            b.proxy.terminate()
    return 0

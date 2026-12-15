"""Local drill [L] of the S-02B logic against a throwaway PostgreSQL 16 container (A-17 §3, §10).

    PDR python with psycopg:  python tools/s02b/local_drill.py --out docs/evidence/s02b-offline/local-drill.json

Level L: local PostgreSQL, not Cloud SQL. It checks that the SQL in tools/s02b runs and that the
decision code classifies real server errors. It proves nothing about Cloud SQL (Admin-API user
attributes, the connector, IAM). `cloudsqlsuperuser` and the Cloud SQL `postgres` are imitated by
local roles; the imitation is described in the output.

The container is this script's own (fixed name, loopback port, pinned image digest already
present locally; no pull). It is removed at the end, also on failure. Secrets are generated at
runtime, passed by environment or parameters, and never printed or written.
"""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import psycopg  # noqa: E402
from psycopg import sql  # noqa: E402

from tools.s02b import errors as E  # noqa: E402
from tools.s02b import privileges as P  # noqa: E402
from tools.s02b import slots as SL  # noqa: E402

IMAGE = "postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
NAME = "pdrs02b-local-drill"
PORT = 55436


def attempt_of(exc: Exception | None, listener_up: bool = True) -> E.Attempt:
    if exc is None:
        return E.Attempt(ok=True, listener_up=listener_up)
    return E.Attempt(ok=False, listener_up=listener_up, exception=type(exc).__name__, sqlstate=getattr(exc, "sqlstate", None),
                     message=str(exc).splitlines()[0][:200] if str(exc) else "", timed_out="timeout" in str(exc).lower())


class Drill:
    def __init__(self):
        self.pw = {u: secrets.token_urlsafe(18) for u in ("superuser", "admin_like", "cdc_a", "cdc_b", "norepl")}

    def dsn(self, user, db="postgres"):
        return {"host": "127.0.0.1", "port": PORT, "user": user, "password": self.pw.get("superuser" if user == "postgres" else user),
                "dbname": db, "connect_timeout": 5}

    def conn(self, user, db="postgres", autocommit=True):
        return psycopg.connect(**self.dsn(user, db), autocommit=autocommit)

    def try_sql(self, user, stmt, args=None) -> tuple[str, str | None]:
        try:
            with self.conn(user) as c:
                c.execute(stmt, args)
            return E.OK, None
        except psycopg.Error as exc:
            return E.classify(attempt_of(exc)), exc.sqlstate

    def start(self):
        subprocess.run(["docker", "image", "inspect", IMAGE], check=True, capture_output=True)
        subprocess.run(["docker", "run", "-d", "--rm", "--name", NAME, "-p", f"127.0.0.1:{PORT}:5432", "-e", "POSTGRES_PASSWORD",
                        IMAGE, "-c", "wal_level=logical", "-c", "max_replication_slots=8", "-c", "max_wal_senders=8"],
                       check=True, capture_output=True, env={"POSTGRES_PASSWORD": self.pw["superuser"], "PATH": "/usr/bin:/bin"})
        for _ in range(60):
            try:
                with self.conn("postgres"):
                    return
            except psycopg.OperationalError:
                time.sleep(1)
        raise RuntimeError("local PostgreSQL did not start")

    def stop(self):
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)

    def setup(self):
        with self.conn("postgres") as c:
            c.execute("CREATE ROLE cloudsqlsuperuser NOLOGIN CREATEROLE CREATEDB")
            c.execute(sql.SQL("CREATE ROLE admin_like LOGIN CREATEROLE CREATEDB REPLICATION PASSWORD {}").format(sql.Literal(self.pw["admin_like"])))
            c.execute("GRANT cloudsqlsuperuser TO admin_like WITH ADMIN OPTION")
            c.execute(sql.SQL("CREATE ROLE cdc_a LOGIN REPLICATION CREATEROLE CREATEDB PASSWORD {}").format(sql.Literal(self.pw["cdc_a"])))
            c.execute("GRANT cloudsqlsuperuser TO cdc_a")
            c.execute(sql.SQL("CREATE ROLE norepl LOGIN PASSWORD {}").format(sql.Literal(self.pw["norepl"])))
        with self.conn("admin_like") as c:  # variant B, created by the non-superuser admin, as on Cloud SQL
            c.execute(sql.SQL(P.create_role_sql("cdc_b") + " PASSWORD {}").format(sql.Literal(self.pw["cdc_b"])))

    def evaluate(self, role) -> dict:
        with self.conn("postgres") as c:
            cur = c.execute(P.ROLE_ATTRIBUTES_SQL, [role])
            cols = [d.name for d in cur.description]
            attrs = dict(zip(cols, cur.fetchone()))
            mem = c.execute(P.MEMBERSHIPS_SQL, [role]).fetchall()
        denied = {}
        for op, stmt in P.DENIED_OPERATIONS.items():
            cls, st = self.try_sql(role, stmt)
            denied[op] = {"ok": cls == E.OK, "sqlstate": st, "class": cls}
        r = P.evaluate_role(attrs, [(m[0], m[1]) for m in mem], denied)
        return {**r, "attributes": attrs, "denied": denied}

    def slots_case(self) -> dict:
        with self.conn("cdc_b") as c:
            c.execute("SELECT pg_create_logical_replication_slot('lakehouse_cdc', 'test_decoding')")

        def connect_check():
            try:
                with self.conn("postgres") as c:
                    c.execute("SELECT 1")
                return E.OK
            except psycopg.Error as exc:
                return E.classify(attempt_of(exc))

        def list_slots():
            try:
                with self.conn("postgres") as c:
                    cur = c.execute(SL.LIST_SLOTS_SQL)
                    cols = [d.name for d in cur.description]
                    return E.OK, [dict(zip(cols, r)) for r in cur.fetchall()]
            except psycopg.Error as exc:
                return E.classify(attempt_of(exc)), []

        def drop(name, user):
            return self.try_sql(user, SL.DROP_SQL, [name])[0]

        def walsenders():
            with self.conn("postgres") as c:
                return E.OK, c.execute(SL.WALSENDERS_SQL).fetchone()[0]

        neg = {"drop_missing_slot": self.try_sql("cdc_b", SL.DROP_SQL, ["does_not_exist"]),
               "create_slot_without_replication": self.try_sql("norepl", "SELECT pg_create_logical_replication_slot('x', 'test_decoding')")}
        # an active consumer: a replication-protocol client inside the container streams from 'held'
        with self.conn("cdc_b") as c:
            c.execute("SELECT pg_create_logical_replication_slot('held', 'test_decoding')")
        subprocess.Popen(["docker", "exec", "-e", f"PGPASSWORD={self.pw['cdc_b']}", NAME, "pg_recvlogical", "-h", "127.0.0.1",
                          "-U", "cdc_b", "-d", "postgres", "--slot", "held", "--start", "-f", "/dev/null"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(20):
            if any(r["slot_name"] == "held" and r["active"] for r in list_slots()[1]):
                break
            time.sleep(0.5)
        neg["drop_active_slot"] = self.try_sql("cdc_b", SL.DROP_SQL, ["held"])
        while_active = SL.run(connect_check, list_slots, drop, walsenders, expected=["lakehouse_cdc", "held"], owner="cdc_b")
        # stop the consumer (scaffolding of this drill, done as the local superuser): C13 itself never forces
        with self.conn("postgres") as c:
            c.execute("SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots WHERE active_pid IS NOT NULL")
        for _ in range(20):
            if not any(r["active"] for r in list_slots()[1]):
                break
            time.sleep(0.5)
        with self.conn("cdc_b") as c:
            c.execute("SELECT pg_create_logical_replication_slot('lakehouse_cdc', 'test_decoding')")
        res = SL.run(connect_check, list_slots, drop, walsenders, expected=["lakehouse_cdc", "held"], owner="cdc_b")
        res["scenario_while_consumer_active"] = {k: while_active.get(k) for k in ("result", "reason", "drops", "left")}
        return {"c13": res, "negatives": {k: {"class": v[0], "sqlstate": v[1]} for k, v in neg.items()}}

    def revocation_sql(self) -> dict:
        with self.conn("cdc_b") as c:
            c.execute("SELECT pg_create_logical_replication_slot('rev', 'test_decoding')")
        existing = psycopg.connect(**self.dsn("cdc_b"), autocommit=True)
        try:
            existing.execute("SELECT * FROM pg_logical_slot_peek_changes('rev', NULL, NULL)")
            with self.conn("admin_like") as c:
                c.execute("ALTER ROLE cdc_b NOREPLICATION")
            try:
                existing.execute("SELECT * FROM pg_logical_slot_peek_changes('rev', NULL, NULL)")
                ex = (E.OK, None)
            except psycopg.Error as exc:
                ex = (E.classify(attempt_of(exc)), exc.sqlstate)
        finally:
            existing.close()
        new = self.try_sql("cdc_b", "SELECT pg_create_logical_replication_slot('rev2', 'test_decoding')")
        with self.conn("postgres") as c:
            c.execute("SELECT pg_drop_replication_slot('rev')")
            left = c.execute("SELECT count(*) FROM pg_replication_slots").fetchone()[0]
        return {"existing_session_next_decoding_call": {"class": ex[0], "sqlstate": ex[1]},
                "new_session_create_slot": {"class": new[0], "sqlstate": new[1]}, "slots_left_after_cleanup": left}

    def connection_errors(self) -> dict:
        out = {}
        try:
            psycopg.connect(**dict(self.dsn("cdc_a"), password="wrong-" + secrets.token_hex(4)))
        except psycopg.Error as exc:
            out["wrong_password"] = E.classify(attempt_of(exc))
        try:
            psycopg.connect(**dict(self.dsn("postgres"), port=PORT + 1, connect_timeout=2))
        except psycopg.Error as exc:
            out["closed_port"] = E.classify(attempt_of(exc))
        return out


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main(argv=None) -> int:
    _security_gate().refuse("s02b-local-drill", "S-02B drill blocked: S-02B not authorized")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    d = Drill()
    d.stop()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        d.start()
        with d.conn("postgres") as c:
            version = c.execute("SHOW server_version").fetchone()[0]
        d.setup()
        a_res, b_res = d.evaluate("cdc_a"), d.evaluate("cdc_b")
        out = {"level": "L", "generated": started, "image": IMAGE, "server_version": version, "psycopg": psycopg.__version__,
               "imitation": {"cloudsqlsuperuser": "local NOLOGIN role with CREATEROLE CREATEDB",
                             "postgres_on_cloud_sql": "admin_like: LOGIN CREATEROLE CREATEDB REPLICATION, not superuser, member of cloudsqlsuperuser",
                             "variant_A": "cdc_a: CREATEROLE CREATEDB REPLICATION and member of cloudsqlsuperuser (what S-02 measured on Cloud SQL)",
                             "variant_B": "cdc_b: tools/s02b/privileges.create_role_sql run by admin_like",
                             "variant_C": "not reproducible locally (IAM database authentication is Cloud SQL only)"},
               "privileges": {"A": a_res, "B": b_res, "comparison": P.compare_variants({"A": a_res, "B": b_res})},
               "slots": d.slots_case(), "revocation_sql": d.revocation_sql(), "connection_errors": d.connection_errors(),
               "not_shown": ["Cloud SQL Admin API user attributes", "connector authorization and its propagation time", "IAM database authentication",
                             "disk-full behaviour", "Cloud Monitoring and Logging"]}
    finally:
        d.stop()
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, sort_keys=True, default=str) + "\n")
    print(json.dumps({"c03": out["privileges"]["comparison"], "c13": out["slots"]["c13"]["result"],
                      "c13_while_active": out["slots"]["c13"]["scenario_while_consumer_active"]["result"],
                      "negatives": out["slots"]["negatives"], "revocation_sql": out["revocation_sql"],
                      "connection_errors": out["connection_errors"]}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

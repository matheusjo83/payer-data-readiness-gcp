"""S-01 DuckDB program runner (run with the Python that has duckdb 1.5.6; `-I`). Reads one JSON
program on **stdin** (tokens never on the command line, never in the environment), runs its steps
on one DuckDB connection, prints one JSON result line. Tokens are referred to by name.

Credential controls (A-10 §4, incident INC-2026-12-11-02, doc 31), all through
`tools/security/credential_guard.py`:
- every error message, every result row and the final output are redacted and re-checked (exact
  values, fragments of at least 12 characters, credential shapes) before they leave the process;
- SQL that turns on DuckDB HTTP logging is refused inside steps;
- the HTTP debug log is **off by default**; when a program asks for it (`http_log`), each entry is
  redacted (the `Authorization` header included) and verified before it is written, mode 600;
- DuckDB's temporary directory is a private directory given by the program, so it can be scanned.

Program: {"tokens": {name: value}, "http_log": path|null, "temp_dir": path|null, "steps": [
  {"op": "secret", "token": name, "type": "gcs"|"http"}  CREATE OR REPLACE SECRET (BEARER_TOKEN)
  {"op": "sql", "name": n, "sql": "..."}                   run, record rows (first 3) or the error
  {"op": "sleep_until", "epoch": t}                        wait until a wall-clock time
  {"op": "reconnect"}                                      close and open a new connection (secret lost)
]}
"""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # -I drops the script directory
from tools.security.credential_guard import CredentialExposure, Guard  # noqa: E402

from tools.security.gate import guard as security_gate  # noqa: E402  A-24a-R3 preventive gate (doc 45)
# Host DuckDB: the extensions this program LOADs are hashed first; blocked or unapproved -> GateBlocked
# before duckdb is even imported (A-24a-R3 section 11; no host load is approved today).
security_gate.require_host_load(security_gate.duckdb_extension_files(["httpfs", "ducklake"]))

import duckdb  # noqa: E402


def main() -> int:
    prog = json.loads(sys.stdin.read())
    tokens = prog["tokens"]
    guard = Guard(tokens.values())
    log = prog.get("http_log")
    out = []

    def connect():
        c = duckdb.connect()
        c.execute("LOAD httpfs; LOAD ducklake;")
        if prog.get("temp_dir"):
            c.execute(f"SET temp_directory = '{prog['temp_dir']}'")
        for s in prog.get("settings", []):
            guard.check_sql(s)
            c.execute(s)
        if log:
            c.execute("CALL enable_logging('HTTP')")  # the only place allowed; output goes through safe_write
        return c

    dump_errors: list[str] = []

    def dump_log(c):
        if not log:
            return
        try:
            # timestamp cast in SQL: a TIMESTAMPTZ converted to Python needs the optional pytz module
            # (A-20: its absence made the dump fail silently and no log was written)
            rows = c.execute("SELECT CAST(timestamp AS VARCHAR), type, message FROM duckdb_logs()").fetchall()
        except Exception as exc:  # noqa: BLE001 - recorded, never silent; class name only (no message, no token)
            dump_errors.append(type(exc).__name__)
            return
        guard.safe_write(Path(log), "".join(" | ".join(str(x) for x in r) + "\n" for r in rows), mode="a")

    c = connect()
    for st in prog["steps"]:
        t0 = time.time()
        rec = {"op": st["op"], "name": st.get("name") or st.get("token") or st["op"], "start": round(t0, 3)}
        try:
            if st["op"] == "secret":
                kind = st.get("type", "gcs")
                if kind not in ("gcs", "http"):
                    raise ValueError("secret type must be gcs or http")
                c.execute(f"CREATE OR REPLACE SECRET s (TYPE {kind}, BEARER_TOKEN '{tokens[st['token']]}')")
                rec["ok"] = True
            elif st["op"] == "sql":
                guard.check_sql(st["sql"])
                rows = c.execute(st["sql"]).fetchall()
                rec.update(ok=True, rows=[[guard.redact(str(x)) for x in r] for r in rows[:3]], nrows=len(rows))
            elif st["op"] == "sleep_until":
                time.sleep(max(0.0, st["epoch"] - time.time()))
                rec["ok"] = True
            elif st["op"] == "reconnect":
                dump_log(c)
                c.close()
                c = connect()
                rec["ok"] = True
        except Exception as exc:  # noqa: BLE001 - every error is a recorded outcome
            msg = str(exc)
            rec.update(ok=False, error_class=type(exc).__name__, token_in_error=bool(guard.findings(msg)),
                       error=guard.redact(msg)[:400])
        rec["s"] = round(time.time() - t0, 2)
        out.append(rec)
    dump_log(c)
    c.close()
    log_check = None
    if log:
        hits = guard.scan_paths([log])
        log_check = {"bytes": Path(log).stat().st_size if Path(log).exists() else 0, "credential_findings": hits[0][1] if hits else [],
                     "dump_errors": dump_errors}
    temp_check = guard.scan_paths([prog["temp_dir"]]) if prog.get("temp_dir") else None
    result = json.dumps({"duckdb": duckdb.__version__, "steps": out, "http_log": log_check,
                         "temp_dir_findings": [k for _p, k in temp_check] if temp_check else []})
    try:
        print(guard.safe_text(result))
    except CredentialExposure as exc:
        print(json.dumps({"error": str(exc)}))
        return 3
    return 0


def _entry() -> int:
    """A-11 §7: a failure before the guard exists, or outside a step, never prints a traceback or
    a message that could hold a token: only the exception class."""
    try:
        return main()
    except BaseException as exc:  # noqa: BLE001
        if isinstance(exc, SystemExit):
            raise
        print(json.dumps({"error": f"client failed before or outside a step: {type(exc).__name__}"}))
        return 4


if __name__ == "__main__":
    sys.exit(_entry())

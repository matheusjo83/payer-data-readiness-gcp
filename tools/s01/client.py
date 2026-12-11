"""S-01 DuckDB program runner (run with the Python that has duckdb 1.5.6; `-I`). Reads one JSON
program on **stdin** (tokens never on the command line, never in the environment), runs its steps
on one DuckDB connection, prints one JSON result line. Tokens are referred to by name; every error
message and the DuckDB HTTP log are checked for any token value and the values are never echoed.

Program: {"tokens": {name: value}, "http_log": path|null, "steps": [
  {"op": "secret", "token": name}                      CREATE OR REPLACE SECRET (TYPE gcs, BEARER_TOKEN)
  {"op": "sql", "name": n, "sql": "..."}                run, record rows (first 3) or the error
  {"op": "sleep_until", "epoch": t}                     wait until a wall-clock time
  {"op": "reconnect"}                                   close and open a new connection (secret lost)
]}
"""

import json
import sys
import time

import duckdb


def main() -> int:
    prog = json.loads(sys.stdin.read())
    tokens = prog["tokens"]
    log = prog.get("http_log")
    out = []

    def connect():
        c = duckdb.connect()
        c.execute("LOAD httpfs; LOAD ducklake;")
        for s in prog.get("settings", []):
            c.execute(s)
        if log:
            c.execute("CALL enable_logging('HTTP')")
        return c

    def dump_log(c):
        """Append this connection's HTTP log (duckdb_logs) to the log file; the file is searched for tokens."""
        if not log:
            return
        try:
            rows = c.execute("SELECT timestamp, type, message FROM duckdb_logs()").fetchall()
        except Exception:  # noqa: BLE001
            return
        with open(log, "a", encoding="utf-8") as f:
            for r in rows:
                f.write(" | ".join(str(x) for x in r) + "\n")

    def leaked(text: str) -> bool:
        return any(v and v in text for v in tokens.values())

    c = connect()
    for st in prog["steps"]:
        t0 = time.time()
        rec = {"op": st["op"], "name": st.get("name") or st.get("token") or st["op"], "start": round(t0, 3)}
        try:
            if st["op"] == "secret":
                c.execute(f"CREATE OR REPLACE SECRET s (TYPE gcs, BEARER_TOKEN '{tokens[st['token']]}')")
                rec["ok"] = True
            elif st["op"] == "sql":
                rows = c.execute(st["sql"]).fetchall()
                rec.update(ok=True, rows=[[str(x) for x in r] for r in rows[:3]], nrows=len(rows))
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
            rec.update(ok=False, error_class=type(exc).__name__, token_in_error=leaked(msg),
                       error=("<token value found in the message: withheld>" if leaked(msg) else msg[:400]))
        rec["s"] = round(time.time() - t0, 2)
        out.append(rec)
    dump_log(c)
    c.close()
    log_leak = None
    if log:
        try:
            with open(log, encoding="utf-8", errors="replace") as f:
                text = f.read()
            log_leak = {"bytes": len(text), "token_found": leaked(text), "authorization_header_lines":
                        sum(1 for line in text.splitlines() if "authorization" in line.lower())}
        except FileNotFoundError:
            log_leak = {"bytes": 0, "token_found": False, "authorization_header_lines": 0}
    print(json.dumps({"duckdb": duckdb.__version__, "steps": out, "http_log": log_leak}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

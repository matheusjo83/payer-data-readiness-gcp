"""Local bench: a write whose COMMIT reply is lost, and what `commit_recovery` makes of it (doc 107).

    python3 tools/bench/commit_faults.py              # prints the results
    python3 tools/bench/commit_faults.py --write      # writes docs/evidence/commit-faults/local.json

**What is real:** transactions of SQLite in a server process, TCP connections cut at the COMMIT, processes killed, files on disk.
**What is a model:** the writer `Lake`. It does what the original project saw DuckLake do: the same error in both cases, and its own files
deleted after any error of a COMMIT. **What is not here:** DuckDB, DuckLake, PostgreSQL, Cloud Storage, Cloud SQL. A pass shows that the
rules hold for this model. It is no evidence about those systems.

The proxy that cuts at the COMMIT is the idea of `spikes/engine/lost_commit.py` of the original project (provisional commit f930b4f; MIT License,
Copyright (c) 2026 Matheus Julio de Oliveira), written again for this server. Standard library only; no network beyond 127.0.0.1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("", "lifecycle"):
    sys.path.insert(0, str(ROOT / p))

from pdr_lifecycle import commit_recovery as R  # noqa: E402

PATIENT = {"looks": 100, "pause": lambda n: time.sleep(0.05)}  # up to 5 s for the server to see that a client is gone, on a slow machine
EVIDENCE = ROOT / "docs/evidence/commit-faults/local.json"
SCHEMA = """CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY, key TEXT);
CREATE TABLE IF NOT EXISTS file (path TEXT, sha TEXT, added INTEGER, removed INTEGER);
INSERT OR IGNORE INTO snapshot VALUES (0, NULL);"""


# --- the catalog: a server process, one SQLite connection per client ---------------------------------------------------------------------

class _Client(socketserver.StreamRequestHandler):
    def handle(self):
        con = sqlite3.connect(self.server.db, isolation_level=None, timeout=5)
        try:
            for line in self.rfile:
                sql, args = json.loads(line)
                try:
                    answer = {"rows": con.execute(sql, args).fetchall()}
                except sqlite3.Error as exc:
                    answer = {"error": type(exc).__name__}
                self.wfile.write(json.dumps(answer).encode() + b"\n")
        except OSError:
            pass
        finally:
            con.close()  # an open transaction is rolled back


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


def serve(db: str) -> None:
    con = sqlite3.connect(db)
    con.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;" + SCHEMA)
    con.close()
    with _Server(("127.0.0.1", 0), _Client) as s:
        s.db = db
        print(s.server_address[1], flush=True)
        s.serve_forever()


class Lost(Exception):
    """The one error a writer sees, whatever happened at the other end."""


class Session:
    def __init__(self, port: int):
        try:
            self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        except OSError:
            raise Lost from None
        self.file = self.sock.makefile("rb")

    def __call__(self, sql: str, *args) -> list:
        try:
            self.sock.sendall(json.dumps([sql, args]).encode() + b"\n")
            line = self.file.readline()
        except OSError:
            line = b""
        if not line:
            raise Lost
        answer = json.loads(line)
        if "error" in answer:
            raise Lost
        return answer["rows"]

    def close(self):
        self.file.close()
        self.sock.close()


class Cut:
    """A stand-in for the network. `plan` holds one word for each COMMIT to come; an empty plan passes everything on.
    before: the COMMIT never arrives. after: it is done, and the answer is lost. held: the client is cut, and the COMMIT arrives only at
    `release()`. kill: it is done, and the catalog dies before it answers."""

    def __init__(self, bench: "Bench"):
        self.bench, self.plan, self.done, self.released = bench, [], [], threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client = self.listener.accept()[0]
            except OSError:
                return
            threading.Thread(target=self._pass, args=(client,), daemon=True).start()

    def _pass(self, client):
        client_file = client.makefile("rb")
        try:
            server = socket.create_connection(("127.0.0.1", self.bench.port), timeout=10)
        except OSError:
            client_file.close()
            return client.close()
        server_file = server.makefile("rb")

        def hang_up():
            client.shutdown(socket.SHUT_RDWR)

        try:
            for line in client_file:
                how = (self.plan.pop(0) if self.plan else "") if json.loads(line)[0] == "COMMIT" else ""
                if how:
                    self.done.append(how)
                if how == "before":
                    break
                if how == "held":
                    hang_up()
                    self.released.wait(20)
                server.sendall(line)
                answer = server_file.readline()
                if how == "kill":
                    self.bench.kill()
                if how or not answer:
                    break
                client.sendall(answer)
        except OSError:
            pass
        finally:
            for s in (client, server):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()


# --- the files, and the writer ------------------------------------------------------------------------------------------------------------

class Store:
    """Files on local disk. `rule` is what the writer may do: delete; refuse (a writer without the right to delete); keep (a deleted file can
    be brought back)."""

    def __init__(self, root: Path, rule: str = "delete"):
        self.root, self.rule, self.gone = root, rule, root.with_name("gone")
        for d in (self.root, self.gone):
            d.mkdir(parents=True, exist_ok=True)

    def delete(self, path: str) -> None:
        if self.rule == "refuse":
            raise PermissionError(path)
        if self.rule == "keep":
            shutil.move(self.root / path, self.gone / path)
        else:
            (self.root / path).unlink(missing_ok=True)

    def bring_back(self) -> int:
        names = [f.name for f in self.gone.iterdir()]
        for n in names:
            shutil.move(self.gone / n, self.root / n)
        return len(names)

    def sha(self, path: str) -> str | None:
        f = self.root / path
        return hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None


class Lake:
    """The model of a DuckLake writer: files first, then the catalog in one transaction, then the files deleted if the COMMIT gave an error."""

    def __init__(self, port: int, store: Store):
        self.port, self.store = port, store

    def _commit(self, key: str, rows: list, replace: bool) -> None:
        path = f"{uuid.uuid4()}.json"
        (self.store.root / path).write_text(json.dumps(rows))
        try:
            s = Session(self.port)
            try:
                s("BEGIN IMMEDIATE")
                new = s("SELECT max(id) + 1 FROM snapshot")[0][0]
                s("INSERT INTO snapshot VALUES (?, ?)", new, key)
                if replace:
                    s("UPDATE file SET removed = ? WHERE removed IS NULL", new)
                s("INSERT INTO file VALUES (?, ?, ?, NULL)", path, self.store.sha(path), new)
                s("COMMIT")
            finally:
                s.close()
        except Lost:
            try:
                self.store.delete(path)
            except PermissionError:
                pass
            raise

    def write(self, key: str, rows: list) -> None:
        self._commit(key, rows, False)

    def restore(self, key: str, snapshot: int) -> None:
        with Direct(self.port, self.store) as view:
            rows = view.rows(snapshot)
        self._commit(key, rows, True)


class Direct:
    """The `View` of `commit_recovery`, on a connection of its own."""
    LIVE = "FROM file WHERE added <= ? AND (removed IS NULL OR removed > ?)"

    def __init__(self, port: int, store: Store):
        self.ask, self.store = Session(port), store

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.ask.close()

    def snapshots(self):
        return [tuple(r) for r in self.ask("SELECT id, key FROM snapshot ORDER BY id")]

    def missing(self, snapshot: int):
        return [(p, by) for p, sha, by in self.ask(f"SELECT path, sha, added {self.LIVE}", snapshot, snapshot) if self.store.sha(p) != sha]

    def referenced(self):
        return {r[0] for r in self.ask("SELECT path FROM file")}

    def quiet(self):
        try:
            self.ask("PRAGMA busy_timeout = 1000")  # SQLite also holds the lock for a moment while a finished connection closes
            self.ask("BEGIN IMMEDIATE")  # refused while another session holds the right to write
            self.ask("ROLLBACK")
            return True
        except Lost:
            return False

    def rows(self, snapshot: int | None = None) -> list:
        snapshot = self.snapshots()[-1][0] if snapshot is None else snapshot
        if self.missing(snapshot):
            raise FileNotFoundError("the table cannot be read")
        return sorted(x for (p,) in self.ask(f"SELECT path {self.LIVE}", snapshot, snapshot) for x in json.loads((self.store.root / p).read_text()))


class Bench:
    def __init__(self, rule: str = "delete"):
        self.dir = Path(tempfile.mkdtemp(prefix="pdr-commit-"))
        self.store = Store(self.dir / "data", rule)
        self.server = None
        self.start()
        self.cut = Cut(self)
        self.lake = Lake(self.cut.port, self.store)  # the writer goes through the cut; the looks do not
        self.expected: list = []
        self.lake.write("seed", ["seed"])
        self.expected.append("seed")

    def start(self):
        self.server = subprocess.Popen([sys.executable, "-B", __file__, "--serve", str(self.dir / "catalog.db")], stdout=subprocess.PIPE, text=True)
        self.port = int(self.server.stdout.readline())

    def kill(self):
        self.server.send_signal(signal.SIGKILL)
        self.server.wait()
        self.server.stdout.close()

    def close(self):
        self.cut.released.set()
        self.cut.listener.close()
        if self.server.returncode is None:
            self.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def view(self):
        return Direct(self.port, self.store)

    def read(self, what: str, *args):
        with self.view() as view:
            return getattr(view, what)(*args)

    def since(self) -> int:
        return self.read("snapshots")[-1][0]

    def settle(self, key: str, plan=(), **kw) -> R.Outcome:
        self.cut.plan[:] = plan
        kw = {"since": self.since(), **PATIENT, **kw}
        out = R.settle(self.view, key, lambda k: self.lake.write(k, [key]), **kw)
        if key not in self.expected and out.status == R.COMMITTED:
            self.expected.append(key)
        return out

    def recover(self, key: str, since: int, plan=(), **kw) -> R.Outcome:
        self.cut.plan[:] = plan
        out = R.recover(self.view, key, self.lake.restore, lambda k: self.lake.write(k, [key]), since=since, approved_by="bench",
                        **{**PATIENT, **kw})
        if key not in self.expected and out.status == R.COMMITTED:
            self.expected.append(key)
        return out

    def table(self):
        try:
            return self.read("rows")
        except FileNotFoundError:
            return "unreadable"

    def exact(self) -> bool:
        return self.table() == sorted(self.expected)

    def files(self, age: float = 1e6):
        return [(f.name, age) for f in self.store.root.iterdir()]


# --- the cases of the evidence ------------------------------------------------------------------------------------------------------------

def _case(plan, rule="delete") -> dict:
    with Bench(rule) as b:
        since, out = b.since(), b.settle("w", plan)
        got = {"cuts": list(plan), "store": rule, "status": out.status, "damaged": out.damaged, "writes": out.writes, "exact_rows": b.exact()}
        if out.damaged:
            if rule == "keep":
                b.store.bring_back()
                out = b.settle("w", since=since)
                got["way_back"] = "files brought back"
            else:
                out = b.recover("w", since)
                got["way_back"] = "snapshot before, and the write again"
            got |= {"status_after": out.status, "exact_rows_after": b.exact()}
        return got


def _blind(plan, rule="delete") -> dict:
    """Control: the usual loop that tries again after an error, without asking."""
    with Bench(rule) as b:
        b.cut.plan[:] = plan
        for n in range(3):
            try:
                b.lake.write(f"w-{n}", ["w"])
                break
            except Lost:
                pass
        rows = b.table()
        return {"cuts": list(plan), "store": rule, "table": rows if rows == "unreadable" else f"{rows.count('w')} time(s)"}


def _campaign(seed: int, writes: int) -> dict:
    """Many writes under random cuts, then a recovery for each damaged one. The rows must be exact after every write."""
    rnd, tally = random.Random(seed), {"writes": 0, "cuts": 0, "recoveries": 0, "not_exact": 0, "confirmed_files_deleted_by_clean": 0}
    with Bench() as b:
        for n in range(writes):
            plan = [rnd.choice(("", "", "before", "after")) for _ in range(8)]
            since = b.since()
            out = b.settle(f"w{n}", plan)
            for _ in range(5):
                if not out.damaged:
                    break
                tally["recoveries"] += 1
                out = b.recover(f"w{n}", since, [rnd.choice(("", "", "before", "after")) for _ in range(8)])
            b.cut.plan[:] = []
            if out.status == R.NOT_COMMITTED:
                out = b.settle(f"w{n}", since=since)
            tally["writes"] += 1
            tally["not_exact"] += not (out.status == R.COMMITTED and b.exact())
            named = {p for p, _ in b.files()} & b.read("referenced")
            R.clean(b.view, b.files(), b.store.delete, unsettled=[], min_age_s=1)
            tally["confirmed_files_deleted_by_clean"] += len(named - {p for p, _ in b.files()})
        tally["cuts"] = len([x for x in b.cut.done if x])
    return tally


def results() -> dict:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as pool:
        cases = [pool.submit(_case, *a) for a in ((["before"],), (["after"],), (["before", "before"],), (["before", "after"],), (["before"] * 3,),
                                                  (["after"], "refuse"), (["after"], "keep"))]
        blind = [pool.submit(_blind, *a) for a in ((["before"],), (["after"],), (["after"], "refuse"))]
        runs = [pool.submit(_campaign, s, 12) for s in (1, 2, 3)]
        return {"schema": "pdr.commit-faults/1", "level": "local model: SQLite, TCP and files; no DuckDB, DuckLake, PostgreSQL or Google Cloud",
                "cases": [c.result() for c in cases], "control_blind_retry": [c.result() for c in blind],
                "random": dict(zip(("seed 1", "seed 2", "seed 3"), (r.result() for r in runs)))}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--serve", metavar="DB")
    args = ap.parse_args()
    if args.serve:
        serve(args.serve)
        return 0
    text = json.dumps(results(), indent=1) + "\n"
    print(text, end="")
    if args.write:
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

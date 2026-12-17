"""R1 DuckDB D: in-container equivalence and safety checks (the candidate image's command). pdr: security-relevant

Runs inside the container SG5 approved (network none, read-only root, a tmpfs for the work directory). Prints
one JSON document and exits 0 only when every check passes. Synthetic data only; nothing is downloaded.

| Check | Pass only if (ADR 0018 §5, §8; doc 51 §18) |
|---|---|
| version | `duckdb.__version__` is `1.5.6` |
| source | `pragma_version().source_id` starts with the pinned DuckDB commit `069cc9f9` |
| extensions | httpfs, postgres_scanner and ducklake are loaded and `STATICALLY_LINKED` (never from a file) |
| settings | `autoinstall_known_extensions` and `allow_unsigned_extensions` are false |
| extension_dir | the extension directory has no file |
| functions | `postgres_scan` and `ducklake_snapshots` exist; the httpfs setting `s3_region` exists (no network use) |
| ducklake | write, snapshot, read back and time travel on a local catalog equal the expected rows |

Cross-reading DuckLake catalogs written by the official 1.5.6 and the A-23 rows that need PostgreSQL, dbt or
Splink are **not** here: they run in the local campaign of doc 58 §4 after this image is accepted.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile

ENGINE_COMMIT = "069cc9f9"
EXTENSIONS = ("httpfs", "postgres_scanner", "ducklake")
FUNCTIONS = {"postgres_scanner": "postgres_scan", "ducklake": "ducklake_snapshots"}
HTTPFS_SETTING = "s3_region"  # httpfs registers settings rather than table functions
EXPECTED_ROWS = [[1, "a"], [2, "b"], [3, "c"]]


def checks(duckdb, work: str) -> dict:
    out: dict = {}
    out["version"] = duckdb.__version__ == "1.5.6"
    con = duckdb.connect(config={"autoinstall_known_extensions": "false", "autoload_known_extensions": "false",
                                 "allow_unsigned_extensions": "false",
                                 "extension_directory": os.path.join(work, "ext")})
    out["source"] = str(con.execute("select source_id from pragma_version()").fetchone()[0]).startswith(ENGINE_COMMIT)
    rows = {r[0]: r[1:] for r in con.execute(
        "select extension_name, loaded, install_mode from duckdb_extensions() where extension_name in "
        "('httpfs','postgres_scanner','ducklake')").fetchall()}
    out["extensions"] = all(rows.get(e) == (True, "STATICALLY_LINKED") for e in EXTENSIONS)
    out["settings"] = all(str(con.execute(f"select current_setting('{s}')").fetchone()[0]).lower() == "false"
                          for s in ("autoinstall_known_extensions", "allow_unsigned_extensions"))
    ext = os.path.join(work, "ext")
    out["extension_dir"] = not os.path.exists(ext) or not any(files for _, _, files in os.walk(ext))
    names = {r[0] for r in con.execute("select distinct function_name from duckdb_functions()").fetchall()}
    settings = {r[0] for r in con.execute("select name from duckdb_settings()").fetchall()}
    out["functions"] = all(f in names for f in FUNCTIONS.values()) and HTTPFS_SETTING in settings
    meta, data = os.path.join(work, "lake.ducklake"), os.path.join(work, "lake-data")
    con.execute(f"attach 'ducklake:{meta}' as lake (data_path '{data}')")
    con.execute("create table lake.t (id integer, v varchar)")
    con.execute("insert into lake.t values (1, 'a'), (2, 'b')")
    con.execute("insert into lake.t values (3, 'c')")
    now = [list(r) for r in con.execute("select id, v from lake.t order by id").fetchall()]
    first = [list(r) for r in con.execute("select id, v from lake.t at (version => 2) order by id").fetchall()]
    out["ducklake"] = now == EXPECTED_ROWS and first == EXPECTED_ROWS[:2]
    con.close()
    return out


def main() -> int:
    import duckdb  # the package under test; imported only here
    with tempfile.TemporaryDirectory(prefix="pdr-selfcheck-") as work:
        try:
            res = checks(duckdb, work)
        except Exception as e:  # noqa: BLE001 - any error is a failed check, reported
            res = {"error": type(e).__name__}
    ok = bool(res) and "error" not in res and all(res.values())
    print(json.dumps({"schema": "pdr.duckdb-d-selfcheck/1.0", "pass": ok, "checks": res}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

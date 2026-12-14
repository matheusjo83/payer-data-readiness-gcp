"""Neutral extractor for the 0.5-02 campaign (doc 42 §4). Runs INSIDE each side's container with that
side's interpreter (both DuckDB 1.5.6), from the upstream checkout's root, read-only:

    python /opt/eqtools/extract.py <out_dir> [--legacy] [--lakehouse]

Writes one JSON Lines file per table: first line {"table", "columns": [{name, type, nullable}],
"primary_key", "rows": n}, then one canonical JSON object per row, rows sorted by their canonical
text. Values are rendered losslessly: Decimal and big integers as strings with a type tag,
date/time as ISO text, bytes as hex. Nothing is normalized here; the harness applies the declared
rules afterwards, so the raw export stays available.
"""

from __future__ import annotations

import datetime as dt
import decimal
import json
import os
import sys
import uuid
from pathlib import Path

SCHEMAS = ("bronze", "silver", "gold", "main")


def render(v):
    if v is None or isinstance(v, (bool, str)):
        return v
    if isinstance(v, int):
        return v if abs(v) < 2**53 else {"int": str(v)}
    if isinstance(v, float):
        return {"float": repr(v)}
    if isinstance(v, decimal.Decimal):
        return {"decimal": str(v)}
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        return {type(v).__name__: v.isoformat()}
    if isinstance(v, dt.timedelta):
        return {"interval": str(v)}
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"bytes": bytes(v).hex()}
    if isinstance(v, uuid.UUID):
        return {"uuid": str(v)}
    if isinstance(v, (list, tuple)):
        return [render(x) for x in v]
    if isinstance(v, dict):
        return {str(k): render(x) for k, x in v.items()}
    return {"repr": repr(v)}


def write_table(out: Path, name: str, columns: list[dict], pk: list[str], rows) -> None:
    lines = sorted(json.dumps({c["name"]: render(v) for c, v in zip(columns, r)}, sort_keys=True, ensure_ascii=False) for r in rows)
    with open(out / f"{name}.jsonl", "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"table": name, "columns": columns, "primary_key": pk, "rows": len(lines)}, sort_keys=True) + "\n")
        for ln in lines:
            fh.write(ln + "\n")


def legacy(out: Path) -> None:
    import psycopg
    dsn = os.environ["LEGACY_PG_DSN"]
    with psycopg.connect(dsn) as conn:
        tables = [r[0] for r in conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1")]
        for t in tables:
            cols = [{"name": n, "type": ty, "nullable": nl == "YES"} for n, ty, nl in conn.execute(
                "SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema='public' "
                "AND table_name=%s ORDER BY ordinal_position", (t,))]
            pk = [r[0] for r in conn.execute(
                "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=ANY(i.indkey) "
                "WHERE i.indrelid=%s::regclass AND i.indisprimary ORDER BY array_position(i.indkey, a.attnum)", (f"public.{t}",))]
            rows = conn.execute(f'SELECT * FROM public."{t}"').fetchall()
            write_table(out, f"legacy.{t}", cols, pk, rows)


def lakehouse(out: Path) -> None:
    sys.path.insert(0, str(Path.cwd() / "ingestion"))
    import lakehouse as lk
    con = lk.connect(read_only=True)
    tables = con.execute(
        "SELECT table_schema, table_name FROM information_schema.tables WHERE table_catalog='lakehouse' "
        "AND table_type IN ('BASE TABLE', 'VIEW') ORDER BY 1, 2").fetchall()
    for schema, t in tables:
        if schema not in SCHEMAS:
            continue
        cols = [{"name": n, "type": ty, "nullable": nl == "YES"} for n, ty, nl in con.execute(
            "SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_catalog='lakehouse' "
            "AND table_schema=? AND table_name=? ORDER BY ordinal_position", [schema, t]).fetchall()]
        rows = con.execute(f'SELECT * FROM lakehouse."{schema}"."{t}"').fetchall()
        write_table(out, f"{schema}.{t}", cols, [], rows)
    con.close()


def main(argv: list[str]) -> int:
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    if "--legacy" in argv:
        legacy(out)
    if "--lakehouse" in argv:
        lakehouse(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

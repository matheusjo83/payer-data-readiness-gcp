"""Normalization rules (0.5-01; doc 41 §6). Each rule is declared, scoped and tested.

A rule only touches what it names: a text pattern in logs, or a JSON path in a document. Rules
are opt-in per case (`normalize: [rule ids]`); unknown ids are refused. No rule may name a
business field (PROTECTED): identifiers of business records, codes, amounts, dates of service,
statuses and outcomes are never normalized. Every application is counted and reported, so a rule
that removes more than expected is visible.

Each rule records: justification, scope, fields affected, risk of masking a real divergence.
Positive and negative tests live in tests/test_equivalence_harness.py (`Normalization`).
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    scope: str                     # "text" (logs), "json" (documents), "tree" (file lists) or "rows" (extracted tables)
    justification: str
    affects: tuple[str, ...]       # patterns or JSON paths
    risk: str
    pattern: str | None = None     # text rules
    replacement: str | None = None
    paths: tuple[str, ...] = field(default_factory=tuple)   # json rules: "a.b" exact, "**.key" any depth


PROTECTED = frozenset({"id", "identifier", "code", "system", "value", "amount", "status", "outcome", "passed", "total",
                       "failures", "count", "rows", "member_id", "patient", "subject", "reference", "date", "period",
                       "servicedDate", "billablePeriod", "total_failures", "resourceType"})

RULES = {r.id: r for r in [
    Rule("tmp-paths", "text", "temporary directories are created per run by tempfile and differ between runs",
         ("/tmp/tmpXXXXXXXX paths",), "low: only the random tempfile component is replaced; the rest of the path stays",
         pattern=r"/tmp/tmp[A-Za-z0-9_]{6,12}", replacement="<tmpdir>"),
    Rule("workdir-paths", "text", "each side runs in its own checkout directory (host work directory vs /opt/upstream)",
         ("absolute checkout prefix",), "low: replaces only the declared prefixes passed by the runner",
         pattern=None, replacement="<checkout>"),
    Rule("unittest-timing", "text", "unittest prints wall-clock time ('Ran N tests in 0.415s'); timing is dimension E, not C",
         ("Ran N tests in Xs",), "low: the test count N is kept; only the seconds are replaced",
         pattern=r"(Ran \d+ tests? in )\d+(?:\.\d+)?s", replacement=r"\1<seconds>s"),
    Rule("trailing-whitespace", "text", "line-end whitespace and a final newline do not carry outcomes",
         ("line ends",), "very low", pattern=r"[ \t]+$", replacement=""),
    Rule("build-context-metadata", "tree", "Docker reads the build context's .dockerignore and does not copy it into the image; "
         "no upstream step reads it at run time", (".dockerignore",), "low: one exact root-level path; any other missing, extra or "
         "changed file still diverges, and the raw binary difference is reported with the file name", paths=(".dockerignore",)),
    Rule("load-operational-columns", "rows", "bronze loaders stamp each row with the wall-clock load time (_loaded_at), a random "
         "run id (_run_id, uuid4) and the source commit time (_commit_ts, the Postgres clock); they record when and by which run a "
         "row landed, not what it says (latency is dimension E)", ("_loaded_at", "_run_id", "_commit_ts"),
         "low: only these three column names; _op, _seq and every source column are compared; event order is kept by lsn-ordinal",
         paths=("_loaded_at", "_run_id", "_commit_ts")),
    Rule("lsn-ordinal", "rows", "_lsn and _snapshot_lsn are absolute WAL positions of each side's own Postgres instance; their "
         "values are not comparable between instances, their order and equalities are", ("_lsn", "_snapshot_lsn"),
         "low: each value is replaced by its rank among all LSN values of that side (one global ranking, so cross-table order "
         "and equality with the snapshot LSN are kept); an extra, missing or reordered event changes the ranks and diverges",
         paths=("_lsn", "_snapshot_lsn")),
    Rule("operational-tables", "rows", "tables whose rows are load timings, slot WAL bytes, LSN positions or latency (bronze._load_log, "
         "bronze._cdc_state, bronze._cdc_slot_status, gold.cdc_latency, gold.cdc_slot_lag, gold.load_reliability) describe the run, "
         "not the data (dimensions D/E)", ("whole table: schema and row count only",),
         "medium: a wrong value inside these tables is not seen; their schema and row counts are still compared and they never "
         "carry business data", paths=()),
    Rule("generated-at", "json", "report generation timestamps record when a file was written, not what it says",
         ("generated_at", "created_at", "written_at"), "low: only these keys, at any depth",
         paths=("**.generated_at", "**.created_at", "**.written_at")),
    Rule("fhir-meta-operational", "json", "FHIR meta.lastUpdated and meta.versionId are assigned by the server at write time",
         ("meta.lastUpdated", "meta.versionId"), "medium: a version bump caused by a real extra update would be hidden; "
         "the resource content itself is still compared", paths=("meta.lastUpdated", "meta.versionId")),
]}


class RuleError(ValueError):
    pass


def check_rules(ids: list[str]) -> list[Rule]:
    out = []
    for i in ids:
        if i not in RULES:
            raise RuleError(f"unknown normalization rule {i!r}")
        r = RULES[i]
        for p in r.paths:
            if p.rsplit(".", 1)[-1] in PROTECTED:
                raise RuleError(f"rule {i} names a protected business field ({p})")
        out.append(r)
    return out


def text(s: str, ids: list[str], prefixes: list[str] | None = None) -> tuple[str, dict]:
    counts: dict[str, int] = {}
    for r in check_rules(ids):
        if r.scope != "text":
            continue
        if r.id == "workdir-paths":
            n = 0
            for pre in sorted(prefixes or [], key=len, reverse=True):
                if pre:
                    n += s.count(pre)
                    s = s.replace(pre, r.replacement)
            counts[r.id] = n
            continue
        s, n = re.subn(r.pattern, r.replacement, s, flags=re.MULTILINE)
        counts[r.id] = n
    if "trailing-whitespace" in ids:  # the final newline is part of the declared rule, never implicit
        s = s.rstrip("\n") + "\n"
    return s, counts


def tree(diff: dict, ids: list[str]) -> tuple[dict, dict]:
    """Remove declared exact paths from a tree difference {"missing": [...], "extra": [...], "changed": [...]}."""
    counts: dict[str, int] = {}
    out = {k: list(v) for k, v in diff.items()}
    for r in check_rules(ids):
        if r.scope != "tree":
            continue
        n = 0
        for k in out:
            before = len(out[k])
            out[k] = [p for p in out[k] if p not in r.paths]
            n += before - len(out[k])
        counts[r.id] = n
    return out, counts


def _drop_any_depth(o, key: str) -> int:
    n = 0
    if isinstance(o, dict):
        if key in o:
            del o[key]
            n += 1
        for v in o.values():
            n += _drop_any_depth(v, key)
    elif isinstance(o, list):
        for v in o:
            n += _drop_any_depth(v, key)
    return n


def _drop(o, path: str) -> int:
    """`**.key`: the key at any depth; `a.b`: exactly that nested key."""
    if path.startswith("**."):
        return _drop_any_depth(o, path[3:])
    *parents, last = path.split(".")
    for k in parents:
        if not isinstance(o, dict) or k not in o:
            return 0
        o = o[k]
    if isinstance(o, dict) and last in o:
        del o[last]
        return 1
    return 0


def document(obj, ids: list[str]):
    """A normalized deep copy and the count of removed fields per rule."""
    obj = copy.deepcopy(obj)
    counts: dict[str, int] = {}
    for r in check_rules(ids):
        if r.scope != "json":
            continue
        n = 0
        for p in r.paths:
            n += _drop(obj, p)
        counts[r.id] = n
    return obj, counts


OPERATIONAL_TABLES = frozenset({"bronze._load_log", "bronze._cdc_state", "bronze._cdc_slot_status", "gold.cdc_latency",
                                "gold.cdc_slot_lag", "gold.load_reliability"})


def _lsn(v) -> int:
    """An extracted LSN: a plain int, or {"int": "..."} beyond 2**53 (tools/equivalence/extract.py)."""
    return int(v["int"]) if isinstance(v, dict) else int(v)


def lsn_ranks(tables: dict[str, dict]) -> dict[int, int]:
    """One global ranking of every LSN value of one side (all tables)."""
    values = set()
    for t in tables.values():
        names = [c["name"] for c in t["columns"]]
        for col in ("_lsn", "_snapshot_lsn"):
            if col in names:
                values.update(_lsn(r[col]) for r in t["rows"] if r.get(col) is not None)
    return {v: i for i, v in enumerate(sorted(values))}


def table_rows(name: str, table: dict, ids: list[str], ranks: dict | None = None) -> tuple[dict, dict]:
    """Apply declared row rules to one extracted table {"columns", "rows"}; returns a new table and counts."""
    rules = {r.id: r for r in check_rules(ids) if r.scope == "rows"}
    counts = {i: 0 for i in rules}
    cols = [dict(c) for c in table["columns"]]
    rows = [dict(r) for r in table["rows"]]
    if "operational-tables" in rules and name in OPERATIONAL_TABLES:
        counts["operational-tables"] = len(rows)
        return {"columns": cols, "rows": [], "row_count_only": len(rows)}, counts
    if "load-operational-columns" in rules:
        drop = set(rules["load-operational-columns"].paths)
        present = [c["name"] for c in cols if c["name"] in drop]
        cols = [c for c in cols if c["name"] not in drop]
        for r in rows:
            for k in present:
                r.pop(k, None)
        counts["load-operational-columns"] = len(present) * len(rows)
    if "lsn-ordinal" in rules:
        if ranks is None:
            raise RuleError("lsn-ordinal needs the side's global LSN ranking")
        for c in cols:
            if c["name"] in rules["lsn-ordinal"].paths:
                c["type"] = "LSN_ORDINAL"
                for r in rows:
                    if r.get(c["name"]) is not None:
                        r[c["name"]] = ranks[_lsn(r[c["name"]])]
                        counts["lsn-ordinal"] += 1
    return {"columns": cols, "rows": rows}, counts

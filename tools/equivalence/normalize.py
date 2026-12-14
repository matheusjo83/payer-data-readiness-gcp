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
    scope: str                     # "text" (logs), "json" (documents) or "tree" (checkout file lists)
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

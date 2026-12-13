#!/usr/bin/env python3
"""Dataset equivalence as a **multiset** (A-10 §13, A-11 §10).

Two datasets are equivalent when every record occurs the same number of times in both. A set or
DISTINCT comparison is wrong: [X, X, Y] and [X, Y, Y] have the same size and the same distinct
records, and are **not** equivalent.

Two levels, kept apart:
- `binary`: the raw lines (bytes) as a multiset; order ignored, nothing else normalised;
- `semantic`: each line parsed as JSON and re-serialised canonically (sorted keys, no whitespace).
  Key order and whitespace do not matter; types do (1, 1.0 and "1" differ), null differs from an
  absent key, and array order is kept (FHIR arrays are ordered). Unparseable lines make the
  comparison fail; they are never skipped.

    tools/images/dataset_equivalence.py A.ndjson B.ndjson [--level semantic|binary]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


class Unparseable(ValueError):
    pass


def canonical(line: bytes) -> str:
    try:
        return json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except ValueError as exc:
        raise Unparseable(f"not JSON: {exc.__class__.__name__}") from None


def multiset(lines, level: str = "semantic") -> Counter:
    lines = [ln for ln in lines if ln.strip()]
    if level == "binary":
        return Counter(ln.rstrip(b"\r\n") for ln in lines)
    if level == "semantic":
        return Counter(canonical(ln) for ln in lines)
    raise ValueError(level)


def compare(a_lines, b_lines, level: str = "semantic") -> dict:
    a, b = multiset(a_lines, level), multiset(b_lines, level)
    only_a, only_b = a - b, b - a  # Counter subtraction keeps multiplicity
    return {"level": level, "equal": a == b, "records_a": sum(a.values()), "records_b": sum(b.values()),
            "distinct_a": len(a), "distinct_b": len(b), "missing_in_b": sum(only_a.values()),
            "extra_in_b": sum(only_b.values()),
            "same_distinct_set": set(a) == set(b)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--level", default="semantic", choices=("semantic", "binary"))
    x = ap.parse_args(argv)
    r = compare(Path(x.a).read_bytes().splitlines(), Path(x.b).read_bytes().splitlines(), x.level)
    print(json.dumps(r, sort_keys=True))
    return 0 if r["equal"] else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Remove project numbers, service account e-mails, endpoints, keys and tokens from logs and
evidence (backlog 0.2-11; doc 07 §5; CLAUDE.md: no project numbers, SA emails or endpoints in
public files).

Provenance: copied from payer-data-readiness-aws `tools/security/sanitize.py` @
11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged). MIT License, Copyright (c) 2026 Matheus
Julio de Oliveira. Changes: this docstring only; the GCP kinds come from tools/security/patterns.py.

Each distinct value is replaced by a stable placeholder (`<account-1>`, `<arn-2>`, ...), the same
for the same value across all files of one run, so a sanitized log stays readable; the counts per
kind go into the evidence. Upstream's own redaction runs first and is not changed.

    python tools/security/sanitize.py FILE_OR_DIR... [--report sanitize.json]   (in place)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.security.patterns import REPLACE


class Sanitizer:
    def __init__(self):
        self.placeholders: dict[tuple[str, str], str] = {}
        self.counts: Counter = Counter()

    def _placeholder(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.placeholders:
            n = sum(1 for k in self.placeholders if k[0] == kind) + 1
            self.placeholders[key] = f"<{kind}-{n}>"
        return self.placeholders[key]

    def text(self, text: str) -> str:
        for kind, (rx, _) in REPLACE.items():
            def repl(m, kind=kind):
                self.counts[kind] += 1
                return self._placeholder(kind, m.group(0))
            text = rx.sub(repl, text)
        return text

    def file(self, path: Path) -> bool:
        try:
            original = path.read_text()
        except (UnicodeDecodeError, OSError):
            return False  # binary: not sanitized, listed by the caller
        cleaned = self.text(original)
        if cleaned != original:
            path.write_text(cleaned)
        return True

    def report(self) -> dict:
        return {"replacements": dict(sorted(self.counts.items())),
                "distinct_values": dict(sorted(Counter(k for k, _ in self.placeholders).items()))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--report", type=Path)
    args = ap.parse_args(argv)
    s, skipped = Sanitizer(), []
    for root in args.paths:
        for p in sorted([root] if root.is_file() else [x for x in root.rglob("*") if x.is_file()]):
            if not s.file(p):
                skipped.append(str(p))
    rep = {**s.report(), "binary_files_not_sanitized": skipped}
    if args.report:
        args.report.write_text(json.dumps(rep, indent=2) + "\n")
    print(json.dumps(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())

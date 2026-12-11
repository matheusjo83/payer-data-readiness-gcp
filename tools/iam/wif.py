#!/usr/bin/env python3
"""Workload Identity Federation provider condition: generation and offline evaluation
(backlog 0.2-06, ADR 0007, doc 12).

The provider's attribute condition is generated from infra/iam/policy.json, in exactly the form
infra/terraform/modules/wif renders it (a Terraform test compares both through
tests/fixtures/wif_condition.json). `evaluate` implements the small CEL subset the generator
emits (`==` on strings, `&&`, `||`, parentheses), with CEL's rule that a missing claim makes the
whole expression fail closed (an error rejects the token).

Level S evidence: it proves the generated condition accepts and rejects the claim sets in
tests/test_wif.py. Whether Google evaluates the same claims the same way is level A (G-07):
in particular the presence of `ref` and `job_workflow_ref` in environment-scoped tokens [H].

    python3 tools/iam/wif.py --owner-id N --repository-id N --repository OWNER/REPO
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.iam import model  # noqa: E402

ATTRIBUTE_MAPPING = {
    "google.subject": "assertion.sub",
    "attribute.repository_id": "assertion.repository_id",
    "attribute.owner_id": "assertion.repository_owner_id",
    "attribute.ref": "assertion.ref",
    "attribute.environment": "assertion.environment",
    "attribute.job_workflow_ref": "assertion.job_workflow_ref",
}
NUMERIC = re.compile(r"^[0-9]+$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def condition(policy: dict, owner_id: str, repository_id: str, repository: str) -> str:
    if not NUMERIC.match(owner_id) or not NUMERIC.match(repository_id):
        raise ValueError("owner and repository IDs must be the numeric GitHub IDs, never names")
    if not REPO.match(repository):
        raise ValueError("repository must be OWNER/REPO")
    ref = policy["github"]["ref"]
    pairs = [f'(assertion.environment == "{env}" && assertion.job_workflow_ref == '
             f'"{repository}/.github/workflows/{wf}@{ref}")'
             for env in sorted(policy["github"]["environments"])
             for wf in policy["github"]["environments"][env]["workflows"]]
    return " && ".join([
        f'assertion.repository_owner_id == "{owner_id}"',
        f'assertion.repository_id == "{repository_id}"',
        f'assertion.ref == "{ref}"',
        "(" + " || ".join(pairs) + ")",
    ])


# --- evaluation of the emitted subset ------------------------------------------------------------

TOKEN = re.compile(r'\s*(?:(?P<str>"[^"\\]*")|(?P<op>==|&&|\|\||\(|\))|(?P<id>assertion\.[a-z_]+))')


class Missing(Exception):
    pass


def _tokens(expr: str) -> list[tuple[str, str]]:
    pos, out = 0, []
    while pos < len(expr):
        m = TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            if expr[pos:].strip() == "":
                break
            raise ValueError(f"unsupported syntax at {expr[pos:pos + 20]!r}")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        pos = m.end()
    return out


def evaluate(expr: str, claims: dict) -> bool:
    """True if the condition accepts the claims; False if it rejects them or a claim is missing."""
    toks = _tokens(expr)
    i = 0

    def peek():
        return toks[i] if i < len(toks) else (None, None)

    def take(kind=None, value=None):
        nonlocal i
        k, v = peek()
        if k is None or (kind and k != kind) or (value and v != value):
            raise ValueError(f"expected {value or kind}, got {v!r}")
        i += 1
        return v

    def primary():
        k, v = peek()
        if v == "(":
            take("op", "(")
            r = disj()
            take("op", ")")
            return r
        name = take("id").removeprefix("assertion.")
        take("op", "==")
        literal = take("str")[1:-1]
        if name not in claims:
            raise Missing(name)
        return str(claims[name]) == literal

    def conj():
        r = primary()
        while peek()[1] == "&&":
            take("op", "&&")
            r = primary() and r  # both sides evaluated: a missing claim anywhere fails closed
        return r

    def disj():
        r = conj()
        while peek()[1] == "||":
            take("op", "||")
            r = conj() or r
        return r

    try:
        result = disj()
        if i != len(toks):
            raise ValueError("trailing tokens")
        return result
    except Missing:
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--owner-id", required=True)
    ap.add_argument("--repository-id", required=True)
    ap.add_argument("--repository", required=True)
    args = ap.parse_args(argv)
    print(condition(model.load(), args.owner_id, args.repository_id, args.repository))
    return 0


if __name__ == "__main__":
    sys.exit(main())

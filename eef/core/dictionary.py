"""Generate the field dictionary (Markdown) from the contract schema, so the documentation can
never drift from the schema (a test compares the committed file with a fresh rendering)."""

from __future__ import annotations

import json
from pathlib import Path

from eef.core.contract import CONTRACTS


def _type(s: dict, defs: dict) -> str:
    if "$ref" in s:
        return s["$ref"].split("/")[-1]
    if "const" in s:
        return f"const `{s['const']}`"
    if "enum" in s:
        vals = s["enum"]
        return "one of " + ", ".join(f"`{v}`" for v in vals[:20]) + (" ..." if len(vals) > 20 else "")
    t = s.get("type", "any")
    t = "/".join(t) if isinstance(t, list) else t
    if t == "array" and "items" in s:
        return f"array of {_type(s['items'], defs)}"
    if "pattern" in s:
        t += f" matching `{s['pattern']}`"
    return t


def _esc(text: str) -> str:
    return text.replace("|", "\\|")


def _walk(s: dict, prefix: str, defs: dict, rows: list, required: set):
    for name, sub in (s.get("properties") or {}).items():
        path = f"{prefix}.{name}" if prefix else name
        rows.append((path, _type(sub, defs), "yes" if name in required else "", sub.get("description", "")))
        target = sub
        if target.get("type") == "array" and isinstance(target.get("items"), dict) and "properties" in target["items"]:
            target = target["items"]
            path += "[]"
        if "properties" in target:
            _walk(target, path, defs, rows, set(target.get("required", [])))


def render(schema_path: Path | None = None) -> str:
    s = json.loads(Path(schema_path or CONTRACTS / "cec-v1.schema.json").read_text())
    defs = s.get("$defs", {})
    rows: list = []
    _walk(s, "", defs, rows, set(s.get("required", [])))
    out = [f"# Field dictionary: {s['$id']}", "",
           "Generated from `cec-v1.schema.json` by `python3 tools/eef/eef.py dictionary`; do not edit by hand.", "",
           "## Document fields", "", "| field | type | required | description |", "|---|---|---|---|"]
    out += ["| `" + p + "` | " + _esc(t) + f" | {r} | {d} |" for p, t, r, d in rows]
    out += ["", "## Shared definitions", ""]
    for name in sorted(defs):
        d = defs[name]
        out += [f"### `{name}`", "", d.get("description", "") or f"{_type(d, defs)}", ""]
        if "properties" in d:
            req = set(d.get("required", []))
            out += ["| field | type | required |", "|---|---|---|"]
            out += ["| `" + k + "` | " + _esc(_type(v, defs)) + " | " + ("yes" if k in req else "") + " |" for k, v in d["properties"].items()]
            out.append("")
    return "\n".join(out).rstrip() + "\n"

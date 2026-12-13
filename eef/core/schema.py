"""Minimal JSON Schema validator for the subset the Common Evidence Contract uses.

Supported keywords: type (string or list), enum, const, properties, required,
additionalProperties (bool or schema), items, pattern, minimum, minItems, anyOf, $ref to
"#/$defs/...". Anything else in a schema raises, so the contract cannot silently rely on an
unsupported keyword. No dependency beyond the standard library (source repository ADR 0015).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

SUPPORTED = {"$schema", "$id", "title", "description", "$defs", "type", "enum", "const", "properties",
             "required", "additionalProperties", "items", "pattern", "minimum", "minItems", "anyOf", "$ref"}
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is_type(v, t: str) -> bool:
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


class Schema:
    def __init__(self, schema: dict):
        self.root = schema
        self._check_keywords(schema, "#")

    @classmethod
    def load(cls, path: str | Path) -> "Schema":
        return cls(json.loads(Path(path).read_text()))

    def _check_keywords(self, s, where: str) -> None:
        if not isinstance(s, dict):
            return
        unknown = set(s) - SUPPORTED
        if unknown:
            raise ValueError(f"unsupported schema keywords at {where}: {sorted(unknown)}")
        for k in ("properties", "$defs"):
            for name, sub in (s.get(k) or {}).items():
                self._check_keywords(sub, f"{where}/{k}/{name}")
        for k in ("items", "additionalProperties"):
            if isinstance(s.get(k), dict):
                self._check_keywords(s[k], f"{where}/{k}")
        for i, sub in enumerate(s.get("anyOf", [])):
            self._check_keywords(sub, f"{where}/anyOf/{i}")

    def _resolve(self, ref: str) -> dict:
        if not ref.startswith("#/$defs/"):
            raise ValueError(f"only local $defs references are supported: {ref}")
        return self.root["$defs"][ref.split("/", 2)[2]]

    def errors(self, doc) -> list[str]:
        out: list[str] = []
        self._v(doc, self.root, "$", out)
        return out

    def _v(self, v, s: dict, path: str, out: list[str]) -> None:
        if "$ref" in s:
            s = self._resolve(s["$ref"])
        if "anyOf" in s:
            if not any(not self._sub(v, sub, path) for sub in s["anyOf"]):
                out.append(f"{path}: matches no alternative")
            return
        if "const" in s and v != s["const"]:
            out.append(f"{path}: must be {s['const']!r}")
        if "enum" in s and v not in s["enum"]:
            out.append(f"{path}: {v!r} not in {s['enum']}")
        if "type" in s:
            types = s["type"] if isinstance(s["type"], list) else [s["type"]]
            if not any(_is_type(v, t) for t in types):
                out.append(f"{path}: expected {'/'.join(types)}, got {type(v).__name__}")
                return
        if isinstance(v, str) and "pattern" in s and not re.search(s["pattern"], v):
            out.append(f"{path}: {v!r} does not match {s['pattern']}")
        if isinstance(v, (int, float)) and not isinstance(v, bool) and "minimum" in s and v < s["minimum"]:
            out.append(f"{path}: below minimum {s['minimum']}")
        if isinstance(v, dict):
            for r in s.get("required", []):
                if r not in v:
                    out.append(f"{path}: missing required '{r}'")
            props = s.get("properties", {})
            for k, sub in v.items():
                if k in props:
                    self._v(sub, props[k], f"{path}.{k}", out)
                elif s.get("additionalProperties") is False:
                    out.append(f"{path}: unknown field '{k}'")
                elif isinstance(s.get("additionalProperties"), dict):
                    self._v(sub, s["additionalProperties"], f"{path}.{k}", out)
        if isinstance(v, list):
            if "minItems" in s and len(v) < s["minItems"]:
                out.append(f"{path}: fewer than {s['minItems']} items")
            if "items" in s:
                for i, x in enumerate(v):
                    self._v(x, s["items"], f"{path}[{i}]", out)

    def _sub(self, v, s, path) -> list[str]:
        o: list[str] = []
        self._v(v, s, path, o)
        return o

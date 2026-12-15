"""Strict JSON reading for trust inputs (A24A-SIGN.2, B2). pdr: security-relevant

One reading for every security input: bytes of bounded size, ASCII only, valid JSON, no duplicate key
at any level (``json`` would keep the last one silently), no float, NaN or Infinity (one representation
per value). Anything else raises ``StrictJSONError``. Standard library only.
"""

from __future__ import annotations

import json


class StrictJSONError(ValueError):
    pass


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise StrictJSONError("duplicate key")
        out[k] = v
    return out


def _no_float(_):
    raise StrictJSONError("floats are not allowed")


def _no_const(_):
    raise StrictJSONError("NaN/Infinity are not allowed")


def loads(data: bytes, *, max_bytes: int):
    if not isinstance(data, (bytes, bytearray)):
        raise StrictJSONError("bytes expected")
    if len(data) > max_bytes:
        raise StrictJSONError(f"larger than {max_bytes} bytes")
    try:
        text = bytes(data).decode("ascii")
    except UnicodeDecodeError:
        raise StrictJSONError("not ASCII") from None
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_float=_no_float, parse_constant=_no_const)
    except json.JSONDecodeError as e:
        raise StrictJSONError(f"malformed JSON at offset {e.pos}") from None


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

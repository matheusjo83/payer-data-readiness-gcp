"""TODO: offline collectors for <cloud>. Each returns an eef.core.assemble fragment."""

from __future__ import annotations

from eef.core.status import V


class LiveCollectionNotAuthorized(RuntimeError):
    pass


def collect_inventory(raw: dict, status: str = "simulated", phase: str = "provisioned") -> dict:
    """Example normalizer: one resource per item of a provider inventory listing."""
    return {"resources": [{"id": r["id"], "category": r.get("category", "other"), "native_type": r["type"],
                           "layer": r.get("layer", "processing"), "phases": {phase: V(True, status, source="TODO inventory API")}}
                          for r in raw.get("items", [])]}


def collect(collector_id: str, raw: dict, mode: str = "offline", **kw) -> dict:
    if mode != "offline":
        raise LiveCollectionNotAuthorized(f"{collector_id}: live collection is not authorized")
    return {"inventory": collect_inventory}[collector_id](raw, **kw)

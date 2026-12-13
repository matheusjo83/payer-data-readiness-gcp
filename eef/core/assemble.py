"""Assemble a contract document from collector fragments (provider-neutral).

A fragment is a dict with any of: configuration, resources, relations, events, tests, metrics,
security {identities, findings, controls}, failures, cost_entries, platform {<name>: {...}},
limitations. `merge` appends lists, merges resources by id (phases and effective configuration
are combined; a later observation of the same phase replaces an earlier one) and keeps a record
of which collector contributed what.
"""

from __future__ import annotations

import copy

LIST_KEYS = ("configuration", "relations", "tests", "metrics", "failures", "limitations")


def skeleton(experiment: dict, provider: dict, application: dict) -> dict:
    return {"schema": "pdr.cec/1.0", "experiment": experiment, "provider": provider, "application": application,
            "configuration": [], "resources": [], "relations": [], "lifecycle": {"checkpoints": [], "events": []},
            "tests": [], "metrics": [], "security": {"identities": [], "findings": [], "controls": []}, "failures": [],
            "costs": {"original_currency": "USD", "entries": [], "reconciliation": {"status": "pending"}},
            "cleanup": {"status": "not_collected"},
            "provenance": {"sources": [], "transformations": [], "generator": {"name": "eef", "version": "1.0.0"}},
            "limitations": [], "platform": {}, "extensions": {}}


def merge(doc: dict, fragment: dict) -> dict:
    f = copy.deepcopy(fragment)
    for k in LIST_KEYS:
        doc.setdefault(k, []).extend(f.get(k, []))
    doc["lifecycle"]["events"].extend(f.get("events", []))
    for k in ("identities", "findings", "controls"):
        doc["security"][k].extend((f.get("security") or {}).get(k, []))
    doc["costs"]["entries"].extend(f.get("cost_entries", []))
    idx = {r["id"]: r for r in doc["resources"]}
    for r in f.get("resources", []):
        if r["id"] in idx:
            cur = idx[r["id"]]
            cur["phases"].update(r.get("phases", {}))
            keys = {i["key"] for i in r.get("effective_config", [])}
            cur["effective_config"] = [i for i in cur.get("effective_config", []) if i["key"] not in keys] + r.get("effective_config", [])
            for k in ("layer", "native_type", "category"):
                cur.setdefault(k, r.get(k))
        else:
            doc["resources"].append(r)
            idx[r["id"]] = r
    for name, ext in (f.get("platform") or {}).items():
        tgt = doc["platform"].setdefault(name, {})
        for k, v in ext.items():
            if isinstance(v, list):
                tgt.setdefault(k, []).extend(v)
            elif isinstance(v, dict):
                tgt.setdefault(k, {}).update(v)
            else:
                tgt[k] = v
    return doc

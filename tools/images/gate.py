#!/usr/bin/env python3
"""Image deployment gate (A-09 §6.5–§6.6; doc 27 §5). Distinct from the reference scan: the scan
shows every finding of every image; the gate decides, for `deployment_candidate` images only,
whether publication may proceed.

    tools/images/gate.py --inventory <vulnerability-inventory.json> [--policy tools/images/policy.json]
                         [--enforce IMAGE ...] [--today YYYY-MM-DD]

Rules:
- a candidate is **blocked** by every finding of a blocking severity (Critical) in it that has no
  valid exception;
- an exception is valid only if it names one finding (id, package, version) in one image, has every
  required field, an `approved_by`, and a `review_by` date not passed; an exception that matches no
  finding, or names no package or version (generic), is a policy error;
- `deployable.images` may list an image only while it passes: otherwise this exits 1 on every run
  (CI), so no image can be marked deployable with open Criticals;
- `--enforce IMAGE`: exit 1 if that image is blocked (the publication workflow, gate G-12).

Without `--enforce`, a blocked candidate is a reported verdict, not a CI failure: the verdict is
"blocked", never "approved", and the report says so. A pass of this script is not a security
approval of an image; it only says the policy holds.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def evaluate(inventory: dict, policy: dict, today: dt.date) -> dict:
    errors: list[str] = []
    block = set(policy["gate"]["block_severities"])
    required = policy["gate"]["require_fields"]
    findings = {(e["id"], e["package"], e["version"], img) for e in inventory["entries"] for img in e["images"]}
    valid: set[tuple] = set()
    for i, x in enumerate(policy.get("exceptions", [])):
        tag = f"exception[{i}] {x.get('id')}"
        missing = [f for f in required if not str(x.get(f) or "").strip()]
        if missing:
            errors.append(f"{tag}: missing {missing}")
            continue
        key = (x["id"], x["package"], x["version"], x["image"])
        if key not in findings:
            errors.append(f"{tag}: matches no finding (id, package, version, image) — generic exceptions are not allowed")
            continue
        try:
            review = dt.date.fromisoformat(x["review_by"])
        except ValueError:
            errors.append(f"{tag}: review_by is not a date")
            continue
        if review < today:
            errors.append(f"{tag}: review date {review} passed: exception expired")
            continue
        valid.add(key)
    verdicts = {}
    for img, meta in sorted(policy["images"].items()):
        if "deployment_candidate" not in meta.get("classes", []):
            continue
        blocking = sorted({f"{e['id']} {e['package']} {e['version']}" for e in inventory["entries"]
                           if img in e["images"] and e["severity"] in block
                           and (e["id"], e["package"], e["version"], img) not in valid})
        excepted = sorted({f"{k[0]} {k[1]} {k[2]}" for k in valid if k[3] == img})
        verdicts[img] = {"verdict": "blocked" if blocking else "pass (policy only; not a security approval)",
                         "blocking": blocking, "excepted": excepted}
    for img in policy.get("deployable", {}).get("images", []):
        if img not in verdicts:
            errors.append(f"deployable {img}: not a deployment_candidate")
        elif verdicts[img]["blocking"]:
            errors.append(f"deployable {img}: listed as deployable with {len(verdicts[img]['blocking'])} blocking finding(s)")
    scanned = set(inventory.get("occurrences_per_image", {}))
    for img in sorted(scanned - set(policy["images"])):
        errors.append(f"image {img}: scanned but not classified in the policy")
    return {"verdicts": verdicts, "errors": errors, "valid_exceptions": len(valid)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", type=Path, required=True)
    ap.add_argument("--policy", type=Path, default=REPO / "tools" / "images" / "policy.json")
    ap.add_argument("--enforce", nargs="*", default=[])
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.datetime.now(dt.UTC).date())
    a = ap.parse_args(argv)
    res = evaluate(json.loads(a.inventory.read_text()), json.loads(a.policy.read_text()), a.today)
    print(json.dumps(res, indent=1))
    if res["errors"]:
        return 1
    blocked = [i for i in a.enforce if res["verdicts"].get(i, {}).get("verdict") != "pass (policy only; not a security approval)"]
    if blocked:
        print(f"gate: blocked for publication: {blocked}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

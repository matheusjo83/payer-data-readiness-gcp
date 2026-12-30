#!/usr/bin/env python3
"""Record a read-only billing reconciliation in `cost/ledger.json` (A-10 §8, A-11 §2).

There is no read-only API that returns a project's actual cost without a billing export (and a
paid export is not authorized), so the figures are read by the owner in the Cloud Billing
**Reports** page (filter: the spike project; group by service; the period of the run; "Credits"
shown), and passed here as JSON. This tool only validates and records; it never queries GCP.

    tools/cost/reconcile.py reading.json [--ledger cost/ledger.json] [--now ISO]

`reading.json`: {"experiment": "G-08"|"S-01"|"S-02", "queried_at": ISO, "source": "...",
  "period": {"from": ISO, "to": ISO}, "currency": "BRL", "gross": x, "credits": c, "discounts": d,
  "net": n, "services": {name: gross}, "usd_per_brl": r, "rate_source": "...", "rate_date": "YYYY-MM-DD",
  "project_state": "...", "residual": "...", "complete": bool, "limitations": "...",
  "zero_evidence": "..."   (required only when gross is 0)}

Rules: no reading before the authorized time (24 h after the project's deletion); credits and
discounts are amounts subtracted from gross (gross - credits - discounts = net, to the cent); the
services add up to gross; USD conversion needs a rate, its source and date; zero is recorded only
with explicit evidence that the period had no charge; an incomplete reading keeps the entry
`pending` (the reading is kept as an observation, nothing is counted as spent).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EARLIEST = {"G-08": "2026-12-12T20:40:00Z", "S-01": "2026-12-12T22:42:00Z", "S-02": "2026-12-15T23:13:00Z"}
CAMPAIGN = {"G-08": "A-08", "S-01": "A-09", "S-02": "A-11"}
# kept verbatim in the observation when present (A-11 provisional reconciliation, 2026-12-12)
OPTIONAL = ("zero_evidence", "filters", "grouping", "observed", "provisional_decision", "next_reconciliation",
            "authorized_exposure_usd")
REQUIRED = ("experiment", "queried_at", "source", "period", "currency", "gross", "credits", "discounts", "net",
            "services", "usd_per_brl", "rate_source", "rate_date", "project_state", "residual", "complete", "limitations")


class Invalid(ValueError):
    pass


def _t(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def validate(r: dict, now: dt.datetime) -> list[str]:
    errs = [f"missing {k}" for k in REQUIRED if k not in r]
    if errs:
        return errs
    exp = r["experiment"]
    if exp not in CAMPAIGN:
        errs.append("unknown experiment")
    q = _t(r["queried_at"])
    if q > now + dt.timedelta(minutes=5):
        errs.append("queried_at is in the future")
    if exp in EARLIEST and q < _t(EARLIEST[exp]):
        errs.append(f"read before the authorized time {EARLIEST[exp]}")
    if r["currency"] != "BRL":
        errs.append("billing currency must be BRL (the account's)")
    nums = [r["gross"], r["credits"], r["discounts"], r["net"]]
    if any(not isinstance(x, (int, float)) or isinstance(x, bool) or x < 0 for x in nums):
        errs.append("gross, credits, discounts, net: non-negative numbers (credits and discounts as amounts subtracted)")
    elif abs(r["gross"] - r["credits"] - r["discounts"] - r["net"]) > 0.011:
        errs.append("gross - credits - discounts != net")
    if isinstance(r["services"], dict) and isinstance(r["gross"], (int, float)):
        if abs(sum(r["services"].values()) - r["gross"]) > 0.011 * max(1, len(r["services"])):
            errs.append("services do not add up to gross")
    else:
        errs.append("services must be an object")
    if not (isinstance(r["usd_per_brl"], (int, float)) and 0 < r["usd_per_brl"] < 1):
        errs.append("usd_per_brl must be a rate between 0 and 1")
    if not r["rate_source"] or not r["rate_date"]:
        errs.append("conversion needs a source and a date")
    if r["complete"] and r["gross"] == 0 and not r.get("zero_evidence"):
        errs.append("zero is recorded only with explicit evidence (zero_evidence)")
    return errs


def apply(ledger: dict, r: dict) -> dict:
    camp = CAMPAIGN[r["experiment"]]
    entry = next((e for e in ledger["entries"] if e["campaign"].startswith(camp)), None)
    if entry is None:
        raise Invalid(f"no ledger entry for {camp}")
    rate = r["usd_per_brl"]
    obs = {k: r[k] for k in REQUIRED if k != "experiment"} | {k: r.get(k) for k in OPTIONAL if k in r}
    obs.setdefault("zero_evidence", None)
    obs["usd"] = {k: round(r[k] * rate, 4) for k in ("gross", "credits", "discounts", "net")}
    entry.setdefault("reconciliation_readings", []).append(obs)
    if not r["complete"]:
        entry["label"] = "pending"
        entry["pending_reconciliation"] = True
        entry["gross_cost"] = None
        entry["source"] = f"partial reading {r['queried_at']} kept as an observation; still pending"
        if r.get("provisional_decision"):
            # the owner accepted the reading for a gate; the cost itself stays pending (never zero)
            entry["provisional_reconciliation"] = {"read": r["queried_at"], "observed": r.get("observed"),
                                                   "decision": r["provisional_decision"],
                                                   "next": r.get("next_reconciliation")}
        return entry
    entry.update(label="measured", pending_reconciliation=False, billed=True,
                 gross_cost=obs["usd"]["gross"], credits_consumed=obs["usd"]["credits"], discounts=obs["usd"]["discounts"],
                 net_cost=obs["usd"]["net"], observed_usd=obs["usd"]["net"],
                 source=f"{r['source']}, read {r['queried_at']}; BRL->USD {rate} ({r['rate_source']}, {r['rate_date']})")
    measured = [e for e in ledger["entries"] if e["label"] == "measured"]
    for line in ledger["spent_by_line"]:
        ledger["spent_by_line"][line] = round(sum(e["gross_cost"] for e in measured if e["line"] == line), 4)
    ledger["credits"].update(gross_cost=round(sum(e["gross_cost"] for e in measured), 4),
                             credits_consumed=round(sum(e["credits_consumed"] for e in measured), 4),
                             net_cost=round(sum(e["net_cost"] for e in measured), 4),
                             projection_without_credits=round(sum(e["gross_cost"] for e in measured), 4))
    return entry


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("reading", type=Path)
    ap.add_argument("--ledger", type=Path, default=ROOT / "cost/ledger.json")
    ap.add_argument("--now")
    a = ap.parse_args(argv)
    r = json.loads(a.reading.read_text())
    now = _t(a.now) if a.now else dt.datetime.now(dt.UTC)
    errs = validate(r, now)
    if errs:
        print("refused:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 2
    ledger = json.loads(a.ledger.read_text())
    e = apply(ledger, r)
    a.ledger.write_text(json.dumps(ledger, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"campaign": e["campaign"], "label": e["label"], "gross_usd": e["gross_cost"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Cost evidence from a ledger and from manual billing imports.

Kinds: authorized_envelope, estimate, provisional_observation, billed_gross, credits, discounts,
net, residual. Rules:
- a ledger value of null stays pending; it is never turned into zero;
- a provisional reading (a person read a billing page; not the definitive figure) becomes a
  `provisional_observation`, never a billed figure;
- a billed figure exists only when the ledger marks it measured and complete;
- the original currency, the exchange rate with its source, date and level are kept.

Ledger shape (the ledger format shared by the payer-data-readiness projects): entries with `authorized_usd`, `estimated_usd` {nominal, failure_case, run?}, `gross_cost`,
`credits_consumed`, `discounts`, `net_cost`, `label`, `reconciliation_readings` [...] and
`provisional_reconciliation`. Unknown fields are ignored. Manual CSV imports
(`import_billing_csv`) need no billing export, query service or extra infrastructure.
"""

from __future__ import annotations

import csv
import io
import re

from eef.core.status import V, pending


def _num(text) -> float | None:
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        return float(text)
    m = re.search(r"(-?[0-9]+(?:\.[0-9]+)?)", str(text or ""))
    return float(m.group(1)) if m else None


def from_ledger_entry(entry: dict, ledger_currency: str = "USD", ledger_source: str = "ledger") -> dict:
    """Contract `costs` object for one ledger entry."""
    out = []
    if entry.get("authorized_usd") is not None:
        out.append({"kind": "authorized_envelope", "currency": ledger_currency,
                    "value": V(entry["authorized_usd"], "observed", unit=ledger_currency, source="ledger: authorized envelope",
                               note="an authorization, not spending"), "source": ledger_source})
    est = entry.get("estimated_usd") or {}
    label = est.get("label", "estimate")
    for key in ("nominal", "failure_case", "run"):
        if key in est:
            n = _num(est[key])
            if n is not None:
                out.append({"kind": "estimate", "currency": ledger_currency, "source": ledger_source,
                            "value": V(n, "estimated", unit=ledger_currency, note=f"{key}; {label}")})
    for r in entry.get("reconciliation_readings", []) or []:
        cur = r.get("currency", "BRL")
        fx = None
        if r.get("usd_per_brl"):
            fx = {"rate": r["usd_per_brl"], "pair": "USD/BRL", "source": r.get("rate_source", ""), "date": r.get("rate_date", ""),
                  "status": "hypothesis" if "[H]" in r.get("rate_source", "") or "hypothesis" in r.get("rate_source", "") else "observed"}
        if r.get("complete"):
            continue  # complete readings are represented by the billed fields below
        c = {"kind": "provisional_observation", "currency": cur, "source": r.get("source", "manual reading"),
             "value": (V(r.get("gross"), "observed", unit=cur if cur in ("USD", "BRL", "EUR") else None,
                         note=f"provisional reading {r.get('queried_at', '')}: {r.get('observed', 'see source')}; not a definitive cost",
                         evidence=r.get("source", "manual reading"))
                       if r.get("gross") is not None else V(None, "not_collected", note="the reading gave no figure"))}
        p = r.get("period") or {}
        if p:
            c["period_note"] = f"{p.get('from', '?')} to {p.get('to', '?')}"
        if fx:
            c["fx"] = fx
        out.append(c)
    measured = entry.get("label") == "measured" and entry.get("pending_reconciliation") is False
    for kind, key in (("billed_gross", "gross_cost"), ("credits", "credits_consumed"), ("discounts", "discounts"), ("net", "net_cost")):
        val = entry.get(key)
        if measured and val is not None:
            out.append({"kind": kind, "currency": ledger_currency, "source": entry.get("source", ledger_source),
                        "value": V(val, "validated_authenticated", unit=ledger_currency, evidence=entry.get("source", "ledger"))})
        else:
            out.append({"kind": kind, "currency": ledger_currency, "source": ledger_source,
                        "value": pending("definitive billing not reconciled", unit=ledger_currency)})
    prov = entry.get("provisional_reconciliation") or {}
    rec = {"status": "validated_authenticated" if measured else "pending"}
    if prov.get("next"):
        rec["next_reading"] = prov["next"]
    if prov.get("decision"):
        rec["note"] = prov["decision"]
    return {"original_currency": (entry.get("billing_currency") or ledger_currency), "entries": out, "reconciliation": rec}


CSV_COLUMNS = ("service", "gross", "credits", "discounts", "net", "currency", "period_from", "period_to")


def import_billing_csv(text: str, source: str, complete: bool) -> list[dict]:
    """Manual billing CSV (one row per service). Empty cells stay pending. A zero row is accepted
    only from a complete reading and is marked with the source as evidence."""
    out = []
    for row in csv.DictReader(io.StringIO(text)):
        missing = [c for c in ("service", "currency") if not row.get(c)]
        if missing:
            raise ValueError(f"billing CSV row lacks {missing}")
        cur = row["currency"].strip().upper()
        for kind, col in (("billed_gross", "gross"), ("credits", "credits"), ("discounts", "discounts"), ("net", "net")):
            cell = (row.get(col) or "").strip()
            if cell == "":
                val = pending(f"{col} not in the imported report")
            elif not complete:
                # an incomplete reading: gross is a provisional observation; its components are partial
                st = "observed" if kind == "billed_gross" else "partial"
                val = V(float(cell), st, unit=cur if cur in ("USD", "BRL", "EUR") else None,
                        note="from an incomplete reading; provisional", evidence=source)
                kind = "provisional_observation" if kind == "billed_gross" else kind
            else:
                val = V(float(cell), "validated_authenticated", unit=cur if cur in ("USD", "BRL", "EUR") else None, evidence=source)
            e = {"kind": kind, "currency": cur, "service": row["service"].strip(), "value": val, "source": source}
            if row.get("period_from") and row.get("period_to"):
                e["period_note"] = f"{row['period_from']} to {row['period_to']}"
            out.append(e)
    return out

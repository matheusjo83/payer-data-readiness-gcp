"""PG-WAL-01 inputs from the EEF-19 collectors, and the safety time budget review (A-20 §8).

`sample_from()` turns one M06 (PostgreSQL slots, sizes) and one M08 (Monitoring disk) result into
a `wal_guard.Sample`, with a quality record: metric age, collection interval, availability delay,
completeness and the basis of each figure. A stale or missing Monitoring point is passed to the
guard as unknown (None), never as zero and never as the last good value, so the guard falls back
to its labelled SQL lower bound or to "capacity unknown -> stop new activity".

`safety_budget()` reviews how much warning the guard's cleanup line gives. Starting cleanup does
not stop WAL growth: growth continues until the writer stops (or the slot is dropped, a gated
action) and the instance is deleted. The lead time is therefore detection latency + time to stop
the writer + evidence export + cleanup up to instance deletion + margin. Figures are labelled
[M] measured in S-02, [D] documented, [H] hypothesis. Nothing here acts: modes stay observe and
simulate, `executed: False`.
"""

from __future__ import annotations

from tools.s02b import collectors as C
from tools.s02b import wal_guard as W

GIB = W.GIB

LEAD_TIME_S = {   # each with its basis
    "metric_delay": (210.0, "[D] Cloud SQL metrics can be visible up to about 210 s after sampling"),
    "collection_interval": (60.0, "[D] matrix M08: one read per minute"),
    "stop_writer": (60.0, "[H] the write loop is bounded by its own statement timeout; to be measured in S-02B"),
    "evidence_export": (360.0, "[P] doc 36 section 8.4 plans 6 min of export before cleanup"),
    "cleanup_to_instance_deleted": (138.0, "[M] S-02: cleanup 2.3 min, instance deletion 1 min 42 s"),
    "margin": (300.0, "[H] operator reaction and one retry"),
}


def _newest(series: dict | None, now: float) -> tuple[float | None, dict]:
    if not series or series.get("status") == "not_collected" or not series.get("points"):
        return None, {"basis": "not collected", "age_s": None, "reason": (series or {}).get("reason")}
    age = series.get("newest_age_s")
    if series.get("fresh") is False:
        return None, {"basis": "stale (treated as unknown)", "age_s": age}
    return series["points"][-1]["value"], {"basis": "Cloud Monitoring", "age_s": age, "complete": series.get("complete")}


def sample_from(t: float, m06: dict, m08: dict | None, configured_disk_bytes: int | None = None) -> tuple[W.Sample, dict]:
    series = {s["metric"].rsplit("/", 1)[-1]: s for s in ((m08 or {}).get("data") or {}).get("series", [])}
    now = (m06.get("data") or {}).get("t") or t
    used, q_used = _newest(series.get("bytes_used"), now)
    quota, q_quota = _newest(series.get("quota"), now)
    if quota is None and configured_disk_bytes:
        quota, q_quota = configured_disk_bytes, {"basis": "configured disk size (Monitoring quota unavailable)", "age_s": None}
    d = m06.get("data") or {}
    slots = []
    for row in d.get("slots") or []:
        if isinstance(row, dict):
            slots.append({k: row.get(k) for k in ("slot_name", "active", "wal_status", "retained_bytes", "lag_bytes")})
        else:  # tuple in READ_ONLY_QUERIES["slots"] column order
            slot_name, active, wal_status, _safe, retained, lag = row
            slots.append({"slot_name": slot_name, "active": active, "wal_status": wal_status, "retained_bytes": retained, "lag_bytes": lag})
    s = W.Sample(t=t, disk_quota_bytes=int(quota) if quota is not None else None, disk_used_bytes=int(used) if used is not None else None,
                 database_bytes=d.get("database_bytes"), slots=slots)
    lags = [x["lag_bytes"] for x in slots if x.get("lag_bytes") is not None]
    quality = {"t": t, "disk_used": q_used, "disk_quota": q_quota, "slots_status": m06.get("status"),
               "slots_read": d.get("slots") is not None, "max_lag_bytes": max(lags) if lags else None,
               "metric_max_age_s": C.METRIC_MAX_AGE_S}
    return s, quality


def assess_series(pairs: list[tuple[float, dict, dict | None]], configured_disk_bytes: int | None = None,
                  th: W.Thresholds = W.Thresholds()) -> dict:
    """Replay collected (t, M06, M08) triples through the guard in simulate mode."""
    hist, qual = [], []
    for t, m06, m08 in pairs:
        s, q = sample_from(t, m06, m08, configured_disk_bytes)
        hist.append(s)
        qual.append(q)
    assessments = W.simulate(hist, th) if hist else []
    return {"samples": [{"t": s.t, "retained_bytes": W.retained_total(s), "disk_used_bytes": s.disk_used_bytes} for s in hist],
            "quality": qual, "assessments": assessments, "rate": W.growth_rate(hist, th) if hist else None,
            "executed": False, "mode": "simulate"}


def safety_budget(quota_bytes: int = 10 * GIB, th: W.Thresholds = W.Thresholds(), rates_gib_h: tuple[float, ...] = (4.05, 8.1)) -> dict:
    lead = sum(v for v, _ in LEAD_TIME_S.values())
    line = th.cleanup_used_fraction * quota_bytes
    stop_line = th.stop_used_fraction * quota_bytes
    out = {"lead_time_s": lead, "lead_time_min": round(lead / 60, 1), "components": {k: {"s": v, "basis": b} for k, (v, b) in LEAD_TIME_S.items()},
           "cleanup_time_threshold_min": th.cleanup_minutes_to_cleanup_line, "status": "hypothesis",
           "note": "starting cleanup does not stop WAL growth; growth stops when the writer stops or the instance is deleted", "rates": []}
    for r in rates_gib_h:
        growth = r * GIB * lead / 3600
        out["rates"].append({
            "rate_gib_h": r, "basis": "[M] S-02 C10 loop only" if r == 4.05 else "[H] planning rate (2x)",
            "growth_during_lead_gib": round(growth / GIB, 2),
            "triggered_at_cleanup_fraction": {"ends_at_gib": round((line + growth) / GIB, 2), "fits": line + growth < quota_bytes},
            "triggered_at_stop_fraction": {"ends_at_gib": round((stop_line + growth) / GIB, 2), "fits": stop_line + growth < quota_bytes},
        })
    out["time_threshold_covers_lead"] = th.cleanup_minutes_to_cleanup_line * 60 >= lead
    out["findings"] = []
    if not out["time_threshold_covers_lead"]:
        out["findings"].append("the 20 min time threshold is shorter than the lead time")
    for x in out["rates"]:
        if not x["triggered_at_cleanup_fraction"]["fits"]:
            out["findings"].append(f"at {x['rate_gib_h']} GiB/h, acting only at the {th.cleanup_used_fraction:.0%} line could fill the disk "
                                   f"before the instance is deleted ({x['triggered_at_cleanup_fraction']['ends_at_gib']} GiB): stop the writer at "
                                   f"{th.stop_used_fraction:.0%} (stop_new_activity), not at the cleanup line")
    return out

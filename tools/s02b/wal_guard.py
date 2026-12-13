"""PG-WAL-01: WAL retention guard for campaign instances, in observation or simulation only (A-17 §4).

Facts this design rests on:
- [M] S-02 C10: one unconsumed logical slot under a bounded write loop retained WAL at about
  4.05 GiB/h for 604 s on db-custom-1-3840, 10 GiB SSD. This describes that loop on that
  instance, not Cloud SQL and not upstream's workload.
- [M] S-02 C06: `max_slot_wal_keep_size` is settable without a restart, but its minimum is
  102 400 MB (100 GiB). On a 10 GiB disk it cannot cap retention; it is not a guardrail there.
- [M] S-02: cleanup took 2.3 min (instance deletion 1 min 42 s); the run ended at +34.5 min.
- Plan: storage auto-resize off, so a runaway hits a fixed 10 GiB ceiling and does not raise
  cost. Behaviour of Cloud SQL at a full disk is not measured [H].
- Disk used and quota are only readable through Cloud Monitoring (`database/disk/bytes_used`,
  `database/disk/quota`) [D]. SQL alone gives a lower bound (database sizes plus retained WAL),
  never the real figure.

Every assessment records which inputs were measured. A time-to-threshold figure is an
**extrapolation** (status `hypothesis`, `extrapolation: true`), never a measurement. The guard decides a
level and **recommends**. It has no database or cloud access and cannot execute anything.
Dropping a slot or starting cleanup early stays a human or gated action (G-11).
"""

from __future__ import annotations

from dataclasses import dataclass, field

GIB = 1 << 30

OK, ALERT, STOP_NEW, EARLY_CLEANUP = "ok", "alert", "stop_new_activity", "early_cleanup"
LEVELS = (OK, ALERT, STOP_NEW, EARLY_CLEANUP)
MODES = ("observe", "simulate")

READ_ONLY_QUERIES = {
    "slots": ("SELECT slot_name, active, wal_status, safe_wal_size, "
              "pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint AS retained_bytes, "
              "pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint AS lag_bytes FROM pg_replication_slots"),
    "database_sizes": "SELECT coalesce(sum(pg_database_size(datname)), 0)::bigint FROM pg_database",
    "settings": "SELECT name, setting, unit FROM pg_settings WHERE name IN ('max_slot_wal_keep_size', 'wal_keep_size', 'max_wal_size')",
}


@dataclass(frozen=True)
class Thresholds:
    """Defaults for a 10 GiB campaign disk (doc 36 §4.3 gives the reasoning)."""
    alert_used_fraction: float = 0.50
    stop_used_fraction: float = 0.65
    cleanup_used_fraction: float = 0.80
    alert_inactive_retained_bytes: int = 1 * GIB
    stop_inactive_retained_bytes: int = 2 * GIB
    alert_minutes_to_cleanup_line: float = 90.0
    stop_minutes_to_cleanup_line: float = 45.0
    cleanup_minutes_to_cleanup_line: float = 20.0
    planning_rate_gib_h: float = 8.1          # 2 x the S-02 C10 rate [H]: sizing and an informative figure only
    unknown_overhead_bytes: int = 2 * GIB     # added to the SQL lower bound when Monitoring is unavailable [H]
    min_rate_window_s: float = 60.0
    min_rate_samples: int = 3


@dataclass
class Sample:
    t: float                                   # seconds since campaign T0
    disk_quota_bytes: int | None = None        # Monitoring database/disk/quota (or the configured size)
    disk_used_bytes: int | None = None         # Monitoring database/disk/bytes_used; None when not collected
    database_bytes: int | None = None          # sum of pg_database_size
    slots: list[dict] = field(default_factory=list)  # rows of READ_ONLY_QUERIES["slots"]


def retained_total(s: Sample) -> int:
    return sum(int(x.get("retained_bytes") or 0) for x in s.slots)


def used_bytes(s: Sample, th: Thresholds) -> tuple[int | None, str]:
    """(bytes, basis). Monitoring when present; otherwise the SQL lower bound plus a planning
    allowance, labelled as an estimate."""
    if s.disk_used_bytes is not None:
        return s.disk_used_bytes, "observed (Cloud Monitoring disk/bytes_used)"
    if s.database_bytes is None:
        return None, "not collected"
    return s.database_bytes + retained_total(s) + th.unknown_overhead_bytes, \
        "estimated (pg_database_size + retained WAL + planning allowance; Monitoring not available)"


def growth_rate(samples: list[Sample], th: Thresholds) -> dict:
    """Least-squares slope of retained WAL over the samples, in GiB/h. `observed` only for the
    window it was computed on; None when the window is too short."""
    pts = [(s.t, retained_total(s)) for s in samples if s.slots]
    if len(pts) < th.min_rate_samples or pts[-1][0] - pts[0][0] < th.min_rate_window_s:
        return {"value": None, "status": "not_collected", "note": "window too short for a rate"}
    n = len(pts)
    mt = sum(t for t, _ in pts) / n
    mv = sum(v for _, v in pts) / n
    den = sum((t - mt) ** 2 for t, _ in pts)
    slope = sum((t - mt) * (v - mv) for t, v in pts) / den if den else 0.0
    return {"value": round(slope * 3600 / GIB, 3), "status": "observed", "unit": "GiB/h",
            "window_s": [pts[0][0], pts[-1][0]], "samples": n,
            "note": "observed over this window and workload only"}


def assess(history: list[Sample], th: Thresholds = Thresholds(), mode: str = "observe") -> dict:
    """Level and recommendation for the latest sample. Never acts."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}; executing actions is out of scope (G-11)")
    s = history[-1]
    reasons: list[tuple[str, str]] = []
    used, basis = used_bytes(s, th)
    quota = s.disk_quota_bytes
    rate = growth_rate(history, th)
    out = {"t": s.t, "mode": mode, "inputs": {"disk_quota_bytes": quota, "used_bytes": used, "used_basis": basis,
                                               "retained_total_bytes": retained_total(s), "rate": rate}}
    if quota is None or used is None:
        reasons.append((STOP_NEW, "disk quota or usage unknown: capacity cannot be proven, so no new activity starts"))
        frac = None
    else:
        frac = used / quota
        out["inputs"]["used_fraction"] = round(frac, 4)
        for level, limit in ((EARLY_CLEANUP, th.cleanup_used_fraction), (STOP_NEW, th.stop_used_fraction), (ALERT, th.alert_used_fraction)):
            if frac >= limit:
                reasons.append((level, f"disk used {frac:.0%} ≥ {limit:.0%} ({basis.split(' ')[0]})"))
                break
    for x in s.slots:
        rb = int(x.get("retained_bytes") or 0)
        if not x.get("active"):
            if rb >= th.stop_inactive_retained_bytes:
                reasons.append((STOP_NEW, f"inactive slot {x['slot_name']} retains {rb / GIB:.2f} GiB"))
            elif rb >= th.alert_inactive_retained_bytes:
                reasons.append((ALERT, f"inactive slot {x['slot_name']} retains {rb / GIB:.2f} GiB"))
        if x.get("wal_status") in ("unreserved", "lost"):
            reasons.append((STOP_NEW, f"slot {x['slot_name']} wal_status {x['wal_status']}"))
    est = None
    if quota is not None and used is not None:
        room = max(th.cleanup_used_fraction * quota - used, 0)
        measured = rate["value"] if rate["status"] == "observed" and rate["value"] and rate["value"] > 0 else None
        est = {"status": "hypothesis", "extrapolation": True, "note": "extrapolation under a constant rate; not a measurement",
               "planning_minutes_to_cleanup_line": round(room / (th.planning_rate_gib_h * GIB) * 60, 1),
               "planning_rate_gib_h": th.planning_rate_gib_h}
        if measured:
            minutes = room / (measured * GIB) * 60
            est.update(minutes_to_cleanup_line=round(minutes, 1), rate_gib_h_used=measured, basis="measured window rate")
            for level, limit in ((EARLY_CLEANUP, th.cleanup_minutes_to_cleanup_line), (STOP_NEW, th.stop_minutes_to_cleanup_line),
                                 (ALERT, th.alert_minutes_to_cleanup_line)):
                if minutes <= limit:
                    reasons.append((level, f"estimated {minutes:.0f} min to the cleanup line ≤ {limit:.0f} (extrapolation)"))
                    break
        else:
            est.update(minutes_to_cleanup_line=None, basis="no measured rate yet: the planning figure is informative; fraction limits apply")
    out["estimate"] = est
    level = max((lv for lv, _ in reasons), key=LEVELS.index, default=OK)
    out["level"] = level
    out["reasons"] = [r for _, r in sorted(reasons, key=lambda x: -LEVELS.index(x[0]))]
    out["recommendation"] = recommend(level, s)
    out["executed"] = False
    return out


def recommend(level: str, s: Sample) -> list[str]:
    inactive = [x["slot_name"] for x in s.slots if not x.get("active")]
    if level == OK:
        return []
    rec = ["alert the operator; keep sampling"]
    if level in (STOP_NEW, EARLY_CLEANUP):
        rec.append("propose: start no new case or write loop")
        if inactive:
            rec.append(f"propose: drop inactive slot(s) {inactive} through C13's procedure (needs its own gate)")
    if level == EARLY_CLEANUP:
        rec.append("propose: export evidence now and start cleanup early (the operator or the deadline watcher acts; this guard does not)")
    return rec


def simulate(history: list[Sample], th: Thresholds = Thresholds()) -> list[dict]:
    """Replay samples offline; one assessment per sample, nothing executed."""
    return [assess(history[: i + 1], th, mode="simulate") for i in range(len(history))]

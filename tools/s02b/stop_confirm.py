"""PG-WAL-01: confirming the controlled stop of the experimental WAL writer (A-21 §6). Offline.

The guard's `stop_new_activity` level (65 % of the disk, or another stop criterion) asks the
operator to stop the campaign's own write loop. Stopping our own workload is a controlled,
non-destructive action; dropping a replication slot or deleting the instance are destructive and
stay gated. This module only **decides whether the stop is confirmed**; it never acts
(`executed: False`), and the escalation it returns is a recommendation for the runbook.

The writer is identified by a campaign-unique `application_name` (`pdr-s02b-writer-<run id>`)
set by our client; the client also records its backend pid and `backend_start` when it connects.
Matching is conservative: **any** session carrying the campaign-unique name counts as writer
activity (a restarted writer has a new pid, so pid alone would miss it), and a name match with a
different pid or start time is flagged `writer_restarted`. The pid is never used alone, so a
reused pid of an unrelated session cannot make the writer look present or absent.

A stop is **confirmed** only when all of these hold before the confirmation deadline:
1. the writer client process has exited (local observation of our own process);
2. no `pg_stat_activity` row matches the writer (application name and pid), read successfully;
3. the last two consecutive fresh samples of retained WAL (age <= max age, spaced at least
   `min_spacing_s` apart, both read successfully) differ by no more than `tolerance_bytes`.

Stopping the writer does **not** release WAL already retained: the slot keeps it until consumed
or dropped (gated) or the instance is deleted. The residual is reported, never assumed to fall.
If WAL keeps growing with the writer gone, another source is writing (checkpoints, autovacuum,
other sessions): the result says so and escalates. If samples are stale or missing, stability
cannot be shown: the stop is not confirmed. At the deadline, an unconfirmed stop escalates to
early cleanup (`escalate_early_cleanup`), subject to the campaign's authorization.
"""

from __future__ import annotations

from dataclasses import dataclass, field

MIB = 1 << 20
GIB = 1 << 30
WRITER_APP_PREFIX = "pdr-s02b-writer-"

# Read-only statement for the check (SELECT only; tested with the other collector statements).
ACTIVITY_SQL = ("SELECT pid, application_name, backend_start, state, backend_type FROM pg_stat_activity "
                "WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()")


@dataclass(frozen=True)
class StopPolicy:
    confirm_deadline_s: float = 180.0        # [H] from the stop request; doc 39 time budget
    max_sample_age_s: float = 300.0          # same as the metric freshness rule (collectors.METRIC_MAX_AGE_S)
    min_spacing_s: float = 25.0              # two consecutive samples of the 30 s cadence
    tolerance_bytes: int = 16 * MIB          # one WAL segment: checkpoint noise, not writer activity


@dataclass
class Observation:
    t: float                                 # seconds since the stop request
    client_exited: bool | None               # our writer process; None = not observed
    activity_ok: bool                        # pg_stat_activity read succeeded
    activity: list[dict] = field(default_factory=list)
    retained_bytes: int | None = None        # sum over campaign slots; None = not read
    sample_age_s: float | None = None        # age of the retained-WAL reading


def writer_matches(row: dict, app_name: str, pid: int | None = None) -> bool:
    """Any session with the campaign-unique name is writer activity (conservative)."""
    return row.get("application_name") == app_name


def _restarted(row: dict, pid: int | None, backend_start: str | None) -> bool:
    return (pid is not None and row.get("pid") != pid) or (backend_start is not None and row.get("backend_start") not in (None, backend_start))


def assess(obs: list[Observation], app_name: str, writer_pid: int | None, policy: StopPolicy = StopPolicy(), *,
           backend_start: str | None = None, time_left_s: float | None = None, cleanup_need_s: float | None = None) -> dict:
    """Evaluate observations made after the stop request (ordered by t).

    The confirmation deadline is min(policy deadline, time left - time cleanup needs): waiting to
    confirm never delays cleanup. `time_left_s` is measured at the stop request."""
    if not app_name.startswith(WRITER_APP_PREFIX) or len(app_name) <= len(WRITER_APP_PREFIX):
        return {"status": "refused", "reason": "writer application_name is not campaign-unique", "executed": False}
    obs = sorted(obs, key=lambda o: o.t)
    last_t = obs[-1].t if obs else 0.0
    deadline = policy.confirm_deadline_s
    if time_left_s is not None and cleanup_need_s is not None:
        deadline = max(0.0, min(deadline, time_left_s - cleanup_need_s))
    exited = any(o.client_exited for o in obs)
    reads = [o for o in obs if o.activity_ok]
    session_gone = bool(reads) and not any(writer_matches(r, app_name, writer_pid) for r in reads[-1].activity)
    others = sorted({r.get("application_name") or "<unnamed>" for r in (reads[-1].activity if reads else [])
                     if not writer_matches(r, app_name, writer_pid)})
    restarted = any(writer_matches(r, app_name) and _restarted(r, writer_pid, backend_start) for o in reads for r in o.activity)
    fresh = [o for o in obs if o.retained_bytes is not None and o.sample_age_s is not None and o.sample_age_s <= policy.max_sample_age_s]
    stable, delta, growing = False, None, False
    pair = None
    for a, b in zip(fresh, fresh[1:]):
        if b.t - a.t >= policy.min_spacing_s:
            pair = (a, b)
    if pair:
        delta = pair[1].retained_bytes - pair[0].retained_bytes
        stable = abs(delta) <= policy.tolerance_bytes
        growing = delta > policy.tolerance_bytes
    stale = sum(1 for o in obs if o.retained_bytes is None or o.sample_age_s is None or o.sample_age_s > policy.max_sample_age_s)
    residual = fresh[-1].retained_bytes if fresh else None
    criteria = {"client_exited": exited, "session_absent": session_gone, "retained_stable": stable}
    confirmed = all(criteria.values()) and last_t <= deadline
    out = {"executed": False, "mode": "simulate", "criteria": criteria, "observations": len(obs), "stale_or_missing_samples": stale,
           "last_pair_delta_bytes": delta, "residual_retained_bytes": residual, "other_sessions": others, "writer_restarted": restarted,
           "residual_note": "stopping the writer does not release retained WAL; it stays until the slot is consumed or dropped (gated) "
                            "or the instance is deleted", "deadline_s": deadline,
           "samples_source": "retained WAL from pg_replication_slots through the connector (seconds old), not Cloud Monitoring"}
    if confirmed:
        out.update(status="confirmed", action="continue_to_export")
    elif exited and session_gone and growing:
        out.update(status="growing_without_writer", action="escalate_early_cleanup",
                   reason="retained WAL still grows with the writer gone: another source is writing")
    elif last_t >= deadline:
        out.update(status="unconfirmed", action="escalate_early_cleanup",
                   reason=("no time left to confirm without delaying cleanup: " if deadline < policy.confirm_deadline_s else
                           "stop not confirmed before the deadline: ") + ", ".join(k for k, v in criteria.items() if not v))
    else:
        out.update(status="pending", action="keep_checking",
                   reason="waiting for: " + ", ".join(k for k, v in criteria.items() if not v))
    return out


# --- time budget for the stop path (A-21 §6), figures labelled ----------------------------------
STOP_PATH_S = {
    "metric_delay": (210.0, "[D] Cloud SQL metric visibility delay, up to about 210 s"),
    "detection_interval": (60.0, "[D] one M08 read per minute"),
    "stop_request_to_exit": (60.0, "[H] statement timeout of the write loop bounds it; measured in S-02B"),
    "confirmation": (180.0, "[H] StopPolicy.confirm_deadline_s: two fresh 30 s samples plus metric delay"),
}
AFTER_STOP_S = {
    "evidence_export": (360.0, "[P] doc 36 section 8.4"),
    "cleanup_to_instance_deleted": (138.0, "[M] S-02"),
}


def stop_budget(quota_bytes: int = 10 * GIB, stop_fraction: float = 0.65, rates_gib_h: tuple[float, ...] = (4.05, 8.1),
                burst_factor: float = 1.5) -> dict:
    """Worst-case disk use when acting at `stop_new_activity`: growth continues through detection,
    stopping and confirmation; after a confirmed stop, retained WAL stays (it does not fall). A
    burst factor models non-linear growth [H]. A failed stop keeps growing until deletion."""
    to_stop = sum(v for v, _ in STOP_PATH_S.values())
    after = sum(v for v, _ in AFTER_STOP_S.values())
    start = stop_fraction * quota_bytes
    rows = []
    for r in rates_gib_h:
        for f in (1.0, burst_factor):
            rate = r * f * GIB / 3600
            confirmed_end = start + rate * to_stop
            failed_end = start + rate * (to_stop + 138.0)            # unconfirmed: skip export, early cleanup
            rows.append({"rate_gib_h": round(r * f, 2), "basis": ("[M] S-02 C10 loop" if r == 4.05 else "[H] planning rate")
                         + ("" if f == 1.0 else f", x{burst_factor} burst [H]"),
                         "stopped_and_confirmed_ends_at_gib": round(confirmed_end / GIB, 2), "fits_if_confirmed": confirmed_end < quota_bytes,
                         "stop_failed_early_cleanup_ends_at_gib": round(failed_end / GIB, 2), "fits_if_stop_fails": failed_end < quota_bytes,
                         "headroom_if_confirmed_gib": round((quota_bytes - confirmed_end) / GIB, 2)})
    return {"status": "hypothesis", "stop_fraction": stop_fraction, "to_confirmed_stop_s": to_stop, "after_stop_s": after,
            "components": {k: {"s": v, "basis": b} for k, (v, b) in {**STOP_PATH_S, **AFTER_STOP_S}.items()}, "rows": rows,
            "break_even_rate_if_stop_fails_gib_h": round((quota_bytes - start) / GIB / ((to_stop + 138.0) / 3600), 1),
            "metrics_unavailable": "capacity unknown -> the guard reports stop_new_activity at once; the writer is stopped conservatively",
            "guarantee": "none: 65 % is a planning threshold, not a proven bound; it fits only under the rates assumed"}

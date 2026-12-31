"""C12, revocation, with a method that cannot mistake infrastructure for a denial (A-17 §3).

Two revocations are measured separately:

1. **SQL attribute.** `ALTER ROLE <cdc> NOREPLICATION` by `postgres`. Expected effect: immediate.
   Measured on a new session (slot creation must fail with 42501) and on a session opened before
   the change (its next logical-decoding call). PostgreSQL checks the attribute on each slot
   function call [D: `CheckSlotPermissions`]; on Cloud SQL this is [H] until S-02B measures it.
2. **Connector authorization.** Removing `roles/cloudsql.client` from the client identity. Probes,
   every `interval_s` up to `timeout_s`:
   - `existing_session`: a database session opened before the removal;
   - `existing_proxy_new_connection`: a new connection through the proxy started before the
     removal (it may keep a cached ephemeral certificate [H]);
   - `fresh_proxy_new_connection`: a new connection through a proxy started after the removal
     (this is what must eventually be refused);
   - `control`: a new connection through a separate proxy of an identity that keeps access (the
     admin identity). If the control fails too, the failure is infrastructure, not revocation.

Preconditions (health gate, before revoking): the probe listeners are up and `gate_successes`
consecutive successful `SELECT 1` passed through both the client and the control proxies.
Otherwise the case does not revoke, and is `not_measured` with the reason.

Result rules:

- Denial time = the first probe of `fresh_proxy_new_connection` classified as
  `connector_authorization_denied`, confirmed by `confirm` consecutive denials, while the
  control succeeds.
- `measured`: such a denial within `timeout_s`.
- `not_observed_within_timeout`: new connections kept succeeding until `timeout_s`. This is a
  result ("≥ timeout"), never a pass.
- `inconclusive_infrastructure`: an infrastructure class or a control failure at the decisive
  probes, or most probes unusable. Never counted as a denial.
- `not_measured`: the precondition failed.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from typing import Callable

from tools.s02b import errors as E

PROBES = ("existing_session", "existing_proxy_new_connection", "fresh_proxy_new_connection", "control")


@dataclass
class Params:
    interval_s: float = 5.0
    timeout_s: float = 300.0
    confirm: int = 2
    gate_successes: int = 3
    max_unusable_fraction: float = 0.5
    probe_timeout_s: float = 0.0  # longest probe; the sets are `interval_s` plus the time of the probes apart (doc 110 §4)


@dataclass
class Sample:
    t: float                     # seconds since the revocation call returned
    probe: str
    cls: str                     # an errors.CLASSES value


@dataclass
class Trace:
    gate: list[str] = field(default_factory=list)    # classes of the health-gate probes
    revoke_call_ok: bool | None = None
    revoke_call_s: float | None = None
    samples: list[Sample] = field(default_factory=list)


def gate_passed(gate: list[str], params: Params) -> bool:
    return len(gate) >= params.gate_successes and all(c == E.OK for c in gate[-params.gate_successes:])


def evaluate(trace: Trace, params: Params = Params()) -> dict:
    out = {"params": vars(params).copy(), "revoke_call_s": trace.revoke_call_s}
    if not gate_passed(trace.gate, params):
        return {**out, "result": "not_measured", "outcome": "not_measured", "status": "not_collected",
                "reason": "health gate failed before revocation: proxy, network or instance not proven healthy"}
    if not trace.revoke_call_ok:
        return {**out, "result": "not_measured", "outcome": "not_measured", "status": "not_collected",
                "reason": "the revocation call did not succeed"}
    by_t: dict[float, dict[str, str]] = {}
    for s in trace.samples:
        by_t.setdefault(s.t, {})[s.probe] = s.cls
    times = sorted(by_t)
    fresh = [(t, by_t[t].get("fresh_proxy_new_connection"), by_t[t].get("control")) for t in times]
    usable = [(t, f, c) for t, f, c in fresh if f is not None and c == E.OK and not E.is_infrastructure(f)]
    unusable = len(fresh) - len(usable)
    denied_at = None
    run = 0
    for t, f, c in fresh:
        if f == E.CONNECTOR_AUTHZ_DENIED and c == E.OK:
            run += 1
            if run == 1:
                first = t
            if run >= params.confirm:
                denied_at = first
                break
        else:
            run = 0
    summary = {"probes": {p: _first_change(by_t, times, p) for p in PROBES},
               "samples": len(trace.samples), "decisive_unusable": unusable, "decisive_total": len(fresh)}
    if denied_at is not None and denied_at <= params.timeout_s:
        return {**out, **summary, "result": "measured", "denial_after_s": denied_at, "outcome": "observed", "status": "observed"}
    if not fresh or unusable / len(fresh) > params.max_unusable_fraction:
        return {**out, **summary, "result": "inconclusive_infrastructure", "outcome": "not_measured", "status": "partial",
                "reason": "most decisive probes failed for infrastructure reasons or while the control failed"}
    last = fresh[-1]
    spacing = params.interval_s + len(PROBES) * params.probe_timeout_s
    holes = [b - a for a, b in zip([0.0, *times], times) if b - a > spacing + params.interval_s]  # a pause of the workstation is not a clean run
    if all(f == E.OK for _, f, _ in usable) and last[0] + spacing >= params.timeout_s and not (params.probe_timeout_s and holes):
        return {**out, **summary, "result": "not_observed_within_timeout", "outcome": "observed", "status": "observed",
                "denial_after_s": None, "note": f"new connections still accepted at {last[0]:.0f} s, the last probe before the limit: revocation time longer than that"}
    return {**out, **summary, "result": "inconclusive_infrastructure" if unusable else "inconclusive",
            "outcome": "not_measured", "status": "partial",
            "reason": "no confirmed authorization denial and no clean run to the timeout (for example stopped by a campaign deadline)"}


def _first_change(by_t, times, probe) -> dict:
    """First time a probe stopped being OK, and its class."""
    for t in times:
        c = by_t[t].get(probe)
        if c is not None and c != E.OK:
            return {"first_non_ok_s": t, "class": c}
    return {"first_non_ok_s": None, "class": E.OK}


def distribution(results: list[dict]) -> dict:
    """Summary of repeated connector revocations. Only `measured` results enter the statistics;
    the others are counted by result, never dropped."""
    vals = [r["denial_after_s"] for r in results if r.get("result") == "measured"]
    counts: dict[str, int] = {}
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    out = {"repetitions": len(results), "results": counts, "unit": "s"}
    if vals:
        out.update(min=min(vals), median=statistics.median(vals), max=max(vals), n=len(vals))
    return out


def run(probe: Callable[[str], str], revoke: Callable[[], bool], clock: Callable[[], float], sleep: Callable[[float], None],
        params: Params = Params(), deadline_ok: Callable[[], bool] = lambda: True) -> Trace:
    """Drive one connector revocation with injected callables (offline-testable; S-02B's battery
    supplies the real probes). `probe(name)` returns an errors class. Stops at `timeout_s`,
    at a confirmed denial, or when `deadline_ok()` turns false (campaign limits win)."""
    tr = Trace()
    for _ in range(params.gate_successes):
        tr.gate.append(probe("fresh_proxy_new_connection") if probe("control") == E.OK else E.TIMEOUT)
    if not gate_passed(tr.gate, params):
        return tr
    c0 = clock()
    tr.revoke_call_ok = bool(revoke())
    t0 = clock()
    tr.revoke_call_s = round(t0 - c0, 3)
    if not tr.revoke_call_ok:
        return tr
    run_ = 0
    while deadline_ok():
        t = round(clock() - t0, 3)
        if t > params.timeout_s:
            break
        got = {p: probe(p) for p in PROBES}
        tr.samples += [Sample(t, p, c) for p, c in got.items()]
        if got["fresh_proxy_new_connection"] == E.CONNECTOR_AUTHZ_DENIED and got["control"] == E.OK:
            run_ += 1
            if run_ >= params.confirm:
                break
        else:
            run_ = 0
        sleep(params.interval_s)
    return tr

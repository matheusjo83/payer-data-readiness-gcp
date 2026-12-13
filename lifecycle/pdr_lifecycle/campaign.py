"""Campaign controller (backlog 0.4-01): one campaign from preflight to audit (doc 10 §1, §2).

Offline core: every cloud or GitHub action is injected through `Ports`, so each failure row of
doc 10 §2 is simulated in `tests/test_campaign.py`. Uses 0.2-08..10 (lease, cleanup, watchdog)
and 0.3-07 (pipeline controller) through the ports; it does not re-implement them.

Phases: preflight -> lease -> register (TTL) -> deploy -> work (pipeline, tests) under the cost
meter -> export -> destroy -> audit -> release. Once anything may exist (after `register`), every
path goes through export, destroy and audit: failures are recorded, never a reason to skip cleanup.

Cost meter: elapsed hours x priced hourly rate of what is deployed [E], plus measured spend when
the caller has it. At the operational target new work stops; export, destroy and audit continue
inside the emergency margin; beyond the margin cleanup **still** continues and an incident is
recorded (ADR 0012). The meter is an estimate, not billing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

from . import lease as leases


class Stop(Exception):
    """Raised by a port to report an orderly stop (cancel, timeout, auth loss)."""


class Ports(Protocol):
    def preflight(self) -> list[str]: ...                 # problems; empty means go
    def register(self, entry: dict) -> None: ...
    def set_status(self, status: str) -> None: ...
    def deploy(self) -> str: ...                          # "complete" | "partial"
    def work_items(self) -> list[str]: ...                # pipeline, smoke, benchmarks, failure tests
    def run_item(self, item: str) -> str: ...             # "ok" | "failed"; may raise Stop
    def export(self) -> bool: ...                         # evidence exported and verified
    def destroy(self, evidence_verified: bool) -> dict: ...   # cleanup result: {"complete": bool, ...}
    def audit(self) -> str: ...                           # "audited-clean" | "residual" | "audit-incomplete"


@dataclass(frozen=True)
class Budget:
    rate_usd_h: float          # priced rate of the deployed set [E]
    target_usd: float          # operational target (C1: 3.00)
    emergency_usd: float       # emergency margin (C1: 2.00)


@dataclass
class Result:
    status: str
    deployment_id: str
    events: list = field(default_factory=list)
    incidents: list = field(default_factory=list)
    spend_estimate_usd: float = 0.0

    def log(self, **e):
        self.events.append(e)


def run(deployment_id: str, ports: Ports, lock: leases.Lease, budget: Budget, *, ttl_s: int,
        clock: Callable[[], float] = time.time, measured_usd: Callable[[], float | None] = lambda: None) -> Result:
    res = Result("started", deployment_id)
    problems = ports.preflight()
    if problems:
        res.status = "refused"
        res.log(phase="preflight", problems=problems)
        return res  # nothing exists: nothing to clean
    try:
        lock.acquire()
    except leases.LeaseBusy as exc:
        res.status = "busy"
        res.log(phase="lease", reason=str(exc))
        return res
    t0 = clock()

    def spend() -> float:
        est = (clock() - t0) / 3600 * budget.rate_usd_h
        m = measured_usd()
        return max(est, m) if m is not None else est

    stopped = None
    try:
        ports.register({"deployment_id": deployment_id, "status": "active", "expires_at": int(t0 + ttl_s)})
        res.log(phase="register", expires_at=int(t0 + ttl_s))
        try:
            dep = ports.deploy()
        except Stop as exc:
            dep, stopped = "partial", f"deploy: {exc}"
        res.log(phase="deploy", result=dep)
        if dep == "complete" and not stopped:
            for item in ports.work_items():
                if spend() >= budget.target_usd:
                    stopped = "operational target reached"
                    break
                if clock() - t0 >= ttl_s:
                    stopped = "ttl reached"
                    break
                lock.renew()
                try:
                    out = ports.run_item(item)
                except Stop as exc:
                    stopped = f"{item}: {exc}"
                    break
                res.log(phase="work", item=item, result=out)  # a failed item is recorded; work continues
        if stopped:
            res.log(phase="stop", reason=stopped)
    except (leases.LeaseLost, leases.LeaseUnavailable) as exc:
        # a successor (cleanup or watchdog) owns the deployment now; do not race it
        res.status = "lease_lost"
        res.log(phase="lease", reason=f"{type(exc).__name__}: {exc}")
        return res
    return _wind_down(ports, lock, budget, spend, res)


def _wind_down(ports: Ports, lock: leases.Lease, budget: Budget, spend, res: Result) -> Result:
    """Export, destroy, audit. Never skipped for cost; overrun is an incident."""
    ports.set_status("destroying")
    try:
        ok = ports.export()
    except Exception as exc:  # noqa: BLE001
        ok = False
        res.log(phase="export", error=type(exc).__name__)
    res.log(phase="export", verified=ok)
    try:
        d = ports.destroy(ok)
    except Exception as exc:  # noqa: BLE001
        d = {"complete": False, "error": type(exc).__name__}
    res.log(phase="destroy", result=d)
    if not d.get("complete"):
        res.status = "destroying"  # registry stays `destroying`; cleanup.yml or the watchdog resumes
    else:
        try:
            audit = ports.audit()
        except Exception:  # noqa: BLE001
            audit = "audit-incomplete"
        ports.set_status(audit)
        res.status = audit
        res.log(phase="audit", result=audit)
    res.spend_estimate_usd = round(spend(), 4)
    if res.spend_estimate_usd > budget.target_usd + budget.emergency_usd:
        res.incidents.append({"kind": "emergency-margin-exceeded", "estimate_usd": res.spend_estimate_usd})
    if lock.held and res.status != "destroying":
        lock.release(res.status)
    return res

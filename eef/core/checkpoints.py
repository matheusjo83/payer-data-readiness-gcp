"""Lifecycle checkpoints and the collector runner (ADR 0015 of the source repository).

Rules:
- every checkpoint record has a status, start/end times, duration, source, errors, limitations
  and the number of attempts;
- each collector has a timeout and a bounded number of attempts, with a bounded backoff;
- before every attempt the runner checks the campaign deadline minus a cleanup reserve. When the
  reserve would be eaten, collection stops and the checkpoint is `not_collected` with the reason.
  Collection never extends a campaign;
- `run_cleanup()` always runs the cleanup function, whatever happened to collection, and records
  it; a cleanup failure is recorded, never hidden;
- a collector failure is recorded as such. A checkpoint with some failed collectors is `partial`,
  never complete.

Timeouts use a worker thread. A collector that overruns is abandoned (its thread is a daemon), and
its late result is ignored. Collectors must therefore be read-only.
"""

from __future__ import annotations

import copy
import datetime as dt
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

CHECKPOINTS = ("preflight", "lease_acquisition", "provisioning", "post_provision_inventory", "effective_configuration",
               "execution_start", "execution_sampling", "functional_tests", "failure_recovery_tests",
               "evidence_export_before_cleanup", "cleanup", "post_cleanup_audit", "financial_reconciliation")


class CollectorError(RuntimeError):
    pass


@dataclass
class Collector:
    name: str
    fn: Callable[[dict], dict]
    timeout_s: float = 30.0
    max_attempts: int = 2
    backoff_s: float = 1.0
    status_on_success: str = "observed"
    isolation: str = "thread"  # "thread": abandoned on timeout; "process": terminated on timeout


@dataclass
class Clock:
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], dt.datetime] = field(default=lambda: dt.datetime.now(dt.UTC))

    def iso(self) -> str:
        return self.now().isoformat(timespec="seconds").replace("+00:00", "Z")


class Runner:
    def __init__(self, deadline_s: float, cleanup_reserve_s: float, clock: Clock | None = None, source: str = "eef runner"):
        if cleanup_reserve_s < 0 or deadline_s <= 0:
            raise ValueError("deadline and reserve must be positive")
        self.clock = clock or Clock()
        self.t0 = self.clock.monotonic()
        self.deadline_s = deadline_s
        self.reserve_s = cleanup_reserve_s
        self.source = source
        self.records: list[dict] = []
        self.collected: dict[str, dict] = {}
        self.abandoned: list[str] = []

    def remaining(self) -> float:
        return self.deadline_s - (self.clock.monotonic() - self.t0)

    def collection_allowed(self) -> bool:
        return self.remaining() > self.reserve_s

    def _attempt(self, c: Collector, ctx: dict, budget: float) -> tuple[bool, dict | None, str | None]:
        """One attempt within min(collector timeout, time left before the cleanup reserve).

        The collector gets a private deep copy of the context, so a late or misbehaving collector
        cannot change what the runner or later collectors see. Thread isolation abandons an
        overrunning collector (its result is discarded; Python cannot kill a thread, so collectors
        must be read-only). Process isolation terminates it (fork start method; the result must
        be picklable)."""
        wait = min(c.timeout_s, max(budget, 0.0))
        private = copy.deepcopy(ctx)
        if c.isolation == "process":
            return self._attempt_process(c, private, wait)
        box: dict = {}

        def work():
            try:
                box["data"] = copy.deepcopy(c.fn(private))
            except Exception as exc:  # noqa: BLE001 - recorded
                box["error"] = f"{type(exc).__name__}: {exc}"[:300]

        th = threading.Thread(target=work, daemon=True, name=f"eef-collector-{c.name}")
        th.start()
        th.join(wait)
        if th.is_alive():
            self.abandoned.append(c.name)
            return False, None, f"timeout after {wait:.1f} s (abandoned; result discarded)"
        if "error" in box:
            return False, None, box["error"]
        return True, box.get("data") or {}, None

    def _attempt_process(self, c: Collector, ctx: dict, wait: float):
        import multiprocessing as mp
        try:
            mpc = mp.get_context("fork")
        except ValueError:
            return False, None, "process isolation needs the fork start method on this platform"
        parent, child = mpc.Pipe(duplex=False)

        def work(conn):
            try:
                conn.send(("ok", c.fn(ctx)))
            except Exception as exc:  # noqa: BLE001 - recorded
                conn.send(("error", f"{type(exc).__name__}: {exc}"[:300]))
            finally:
                conn.close()

        proc = mpc.Process(target=work, args=(child,), daemon=True, name=f"eef-collector-{c.name}")
        proc.start()
        child.close()
        got = parent.poll(wait)
        if not got:
            proc.terminate()
            proc.join(2)
            if proc.is_alive():
                proc.kill()
                proc.join(2)
            parent.close()
            return False, None, f"timeout after {wait:.1f} s (process terminated)"
        try:
            kind, payload = parent.recv()
        except EOFError:
            kind, payload = "error", "collector process ended without a result"
        finally:
            parent.close()
            proc.join(2)
        if kind == "error":
            return False, None, payload
        return True, payload or {}, None

    def run(self, checkpoint: str, collectors: list[Collector], ctx: dict | None = None) -> dict:
        if checkpoint not in CHECKPOINTS:
            raise ValueError(f"unknown checkpoint {checkpoint}")
        ctx = ctx or {}
        started, m0 = self.clock.iso(), self.clock.monotonic()
        errors, limitations, outcomes, attempts = [], [], {}, 0
        abandoned_before = len(self.abandoned)
        for c in collectors:
            ok = False
            for n in range(1, c.max_attempts + 1):
                if not self.collection_allowed():
                    limitations.append(f"{c.name}: not collected, the cleanup reserve of {self.reserve_s:.0f} s was reached")
                    outcomes[c.name] = "not_collected"
                    break
                attempts += 1
                ok, data, err = self._attempt(c, ctx, self.remaining() - self.reserve_s)
                if ok:
                    outcomes[c.name] = c.status_on_success
                    self.collected[f"{checkpoint}/{c.name}"] = data
                    break
                errors.append(f"{c.name} attempt {n}: {err}")
                if n < c.max_attempts:
                    self.clock.sleep(min(c.backoff_s * n, max(self.remaining() - self.reserve_s, 0)))
            if not ok and c.name not in outcomes:
                outcomes[c.name] = "failed"
        for name in sorted(set(self.abandoned[abandoned_before:])):
            limitations.append(f"{name}: abandoned after a timeout; its result was discarded (thread isolation; collectors are read-only)")
        values = set(outcomes.values())
        if not collectors:
            status = "not_collected"
            limitations.append("no collector configured")
        elif values <= {"not_collected"}:
            status = "not_collected"
        elif values <= {"failed"}:
            status = "failed"
        elif "failed" in values or "not_collected" in values:
            status = "partial"
            limitations.append("some collectors failed or were not run; this checkpoint is incomplete")
        else:
            status = values.pop() if len(values) == 1 else "partial"
        rec = {"name": checkpoint, "status": status, "started_at": started, "ended_at": self.clock.iso(),
               "duration": {"value": round(self.clock.monotonic() - m0, 3), "status": "observed", "unit": "s"},
               "source": self.source, "errors": errors, "limitations": limitations, "attempts": attempts,
               "collectors": outcomes}
        self.records.append(rec)
        return rec

    def run_cleanup(self, cleanup: Callable[[], dict], export: list[Collector] | None = None, ctx: dict | None = None) -> dict:
        """Evidence export first, inside the time left before the reserve; then cleanup, always."""
        if export:
            self.run("evidence_export_before_cleanup", export, ctx)
        started, m0 = self.clock.iso(), self.clock.monotonic()
        errors: list[str] = []
        result: dict = {}
        try:
            result = cleanup() or {}
            status = "observed" if result.get("verified") else "partial"
            limitations = [] if result.get("verified") else ["cleanup ran but was not verified by an inventory"]
        except Exception as exc:  # noqa: BLE001 - recorded, never hidden
            status, limitations = "failed", []
            errors.append(f"cleanup: {type(exc).__name__}: {exc}"[:300])
        rec = {"name": "cleanup", "status": status, "started_at": started, "ended_at": self.clock.iso(),
               "duration": {"value": round(self.clock.monotonic() - m0, 3), "status": "observed", "unit": "s"},
               "source": self.source, "errors": errors, "limitations": limitations, "attempts": 1,
               "collectors": {"cleanup": status}}
        self.records.append(rec)
        return rec

    def contract_checkpoints(self) -> list[dict]:
        """Records in contract form (the per-collector outcomes become limitations text)."""
        out = []
        for r in self.records:
            c = {k: r[k] for k in ("name", "status", "started_at", "ended_at", "duration", "source", "errors", "limitations", "attempts")}
            out.append(c)
        return out

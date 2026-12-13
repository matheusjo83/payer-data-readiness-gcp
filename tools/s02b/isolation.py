"""A201-F2: process isolation and effective cancellation for S-02B collectors (A-21 §4). Offline.

Live collectors run in a **child process in its own process group**, so the runner
can stop exactly that collector and every subprocess it started, and nothing else (no broad kill
of processes or containers: only the process group created here, by its id).

Time limits, from the outside in:
- campaign deadline (`Budget.deadline_s`) with a cleanup reserve that collection never uses;
- per-collector window = min(collector timeout, time left before the reserve) minus a margin, so
  the child is gone before the kit runner's own wait ends (the runner never abandons a live one);
- inside the child, the API client's own deadline and cancellation (tools/s02b/api.py).

Stopping a collector (timeout, campaign cancel, concurrent cancel from another thread):
1. SIGTERM to the group. The child's handler sets its cancellation event, so the API client stops
   before the next attempt or during backoff: **no retry after cancellation** (cooperative);
2. after a grace period, SIGKILL to the group (effective);
3. the result pipe is closed unread: **a late result is discarded**, never published;
4. the group is checked for survivors (non-zombie members); any are killed and counted.

A collector that finishes still has its group swept, so subprocesses it left behind do not
outlive it. Cleanup never depends on this module: a collector failure is a recorded result.

Limit (documented, A-21 §4): stopping a local process does not cancel a request the provider has
already received. Collectors are read-only (GET and SELECT), so an orphaned remote read changes
nothing; it may still be billed or appear in audit logs.

Results cross the process boundary as JSON (no pickle). Errors carry the exception class only.
"""

from __future__ import annotations

import json
import os
import select
import signal
import threading
import time
import warnings
from pathlib import Path
from typing import Callable

GRACE_S = 1.0
MARGIN_S = 2.0


class Budget:
    """Campaign deadline with a cleanup reserve that collection never uses."""

    def __init__(self, deadline_s: float, cleanup_reserve_s: float, clock: Callable[[], float] = time.monotonic):
        if cleanup_reserve_s >= deadline_s:
            raise ValueError("the cleanup reserve must be shorter than the campaign deadline")
        self.deadline_s, self.reserve_s, self.clock = deadline_s, cleanup_reserve_s, clock
        self.t0 = clock()
        self.cancel = threading.Event()

    def remaining(self) -> float:
        return self.deadline_s - (self.clock() - self.t0)

    def collection_remaining(self) -> float:
        return self.remaining() - self.reserve_s

    def window(self, timeout_s: float, margin_s: float = MARGIN_S) -> float:
        """Seconds a collector may run now; 0 means do not start it."""
        if self.cancel.is_set():
            return 0.0
        return max(0.0, min(timeout_s, self.collection_remaining()) - margin_s)


def _group_members(pgid: int) -> list[int]:
    """Non-zombie processes in the group (Linux /proc; falls back to a signal-0 probe)."""
    proc = Path("/proc")
    if not proc.is_dir():
        try:
            os.killpg(pgid, 0)
            return [pgid]
        except (ProcessLookupError, PermissionError):
            return []
    out = []
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            stat = (d / "stat").read_text()
        except OSError:
            continue
        rest = stat[stat.rfind(")") + 2:].split()
        if len(rest) > 2 and rest[0] != "Z" and int(rest[2]) == pgid:
            out.append(int(d.name))
    return out


def _signal_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _stop_group(pgid: int, grace_s: float) -> tuple[bool, int]:
    """SIGTERM, wait up to grace, SIGKILL. Returns (sigkill_needed, survivors_after)."""
    if not _group_members(pgid):
        return False, 0
    _signal_group(pgid, signal.SIGTERM)
    end = time.monotonic() + grace_s
    while time.monotonic() < end:
        if not _group_members(pgid):
            return False, 0
        time.sleep(0.02)
    _signal_group(pgid, signal.SIGKILL)
    end = time.monotonic() + 2.0
    while time.monotonic() < end and _group_members(pgid):
        time.sleep(0.02)
    return True, len(_group_members(pgid))


def _child(fn: Callable[[dict, threading.Event], dict], arg: dict, wfd: int) -> None:
    os.setpgid(0, 0)                            # own process group: pgid == pid (the parent sets it too)
    cancel = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: cancel.set())
    try:
        out = {"kind": "ok", "data": fn(arg, cancel)}
        if cancel.is_set():
            out = {"kind": "cancelled", "data": None}
        payload = json.dumps(out)
    except Exception as exc:  # noqa: BLE001 - class only; the message may hold content
        payload = json.dumps({"kind": "error", "error": type(exc).__name__})
    try:
        with os.fdopen(wfd, "w") as fh:
            fh.write(payload)
    finally:
        os._exit(0)


def run_isolated(fn: Callable[[dict, threading.Event], dict], arg: dict, *, timeout_s: float,
                 cancel: threading.Event | None = None, grace_s: float = GRACE_S, poll_s: float = 0.02) -> dict:
    """Run fn(arg, cancel_event) in an isolated child process group.

    Returns {"status": ok|error|timeout|cancelled|not_started, "data", "error", "late_result":
    "discarded"|None, "sigkill": bool, "survivors": int, "elapsed_s"}. Never raises for collector
    failures."""
    t0 = time.monotonic()
    base = {"data": None, "error": None, "late_result": None, "sigkill": False, "survivors": 0}
    if timeout_s <= 0 or (cancel is not None and cancel.is_set()):
        return dict(base, status="not_started", elapsed_s=0.0,
                    error="no time left before the cleanup reserve" if timeout_s <= 0 else "cancelled before start")
    rfd, wfd = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)   # fork with threads: the child only runs fn and exits
        pid = os.fork()
    if pid == 0:  # pragma: no cover - child
        os.close(rfd)
        _child(fn, arg, wfd)
    os.close(wfd)
    pgid = pid
    try:
        os.setpgid(pid, pid)                    # set from both sides, so a signal can never reach the parent's group
    except (PermissionError, ProcessLookupError):
        pass
    buf = b""
    status = None
    end = t0 + timeout_s
    try:
        while True:
            if cancel is not None and cancel.is_set():
                status = "cancelled"
                break
            left = end - time.monotonic()
            if left <= 0:
                status = "timeout"
                break
            ready, _, _ = select.select([rfd], [], [], min(poll_s, left))
            if ready:
                chunk = os.read(rfd, 65536)
                if not chunk:
                    break
                buf += chunk
        if status is None:
            try:
                msg = json.loads(buf.decode()) if buf else {"kind": "error", "error": "no result"}
            except ValueError:
                msg = {"kind": "error", "error": "unreadable result"}
            status = msg["kind"]
            base["data"] = msg.get("data") if status == "ok" else None
            base["error"] = msg.get("error")
            _, survivors = _stop_group(pgid, grace_s)   # sweep subprocesses left behind
            base["survivors"] = survivors
        else:
            base["late_result"] = "discarded"
            base["error"] = f"{status} after {time.monotonic() - t0:.2f} s; process group stopped"
            base["sigkill"], base["survivors"] = _stop_group(pgid, grace_s)
    finally:
        os.close(rfd)
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
    base["status"] = status
    base["elapsed_s"] = round(time.monotonic() - t0, 3)
    return base


def collector_fn(fn: Callable[[dict, threading.Event], dict], budget: Budget, timeout_s: float, *, grace_s: float = GRACE_S,
                 margin_s: float = MARGIN_S, log: list | None = None) -> Callable[[dict], dict]:
    """A kit `Collector.fn` that runs `fn` isolated within the campaign budget. The window ends
    `margin_s` before the collector timeout, so the kit runner never abandons a live child."""
    def run(ctx: dict) -> dict:
        window = budget.window(timeout_s, margin_s + grace_s)
        res = run_isolated(fn, ctx, timeout_s=window, cancel=budget.cancel, grace_s=grace_s)
        if log is not None:
            log.append({k: res[k] for k in ("status", "late_result", "sigkill", "survivors", "elapsed_s")})
        if res["status"] != "ok":
            raise RuntimeError(f"isolated collector {res['status']}: {res['error']}")
        return res["data"] or {}
    return run

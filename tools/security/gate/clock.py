"""Time source of the security gate (R5; doc 46 §7). pdr: security-relevant

The root of temporal trust is the host clock, read in UTC. It is **not** tamper-proof: whoever controls
the host (or the same OS user, through faketime-style tricks) can move it. What the gate does:
- `sample()` reads the clock twice around a validation and refuses an unavailable clock, a naive or
  non-UTC value, a backwards step or a jump larger than `MAX_STEP` between the two reads;
- callers compare the sample with the record's own times; a record never supplies the trusted time
  (a record whose issuance lies in the future of the sample is refused);
- no external time query, no synchronization service, no change to the host clock.
"""

from __future__ import annotations

import datetime as dt
from typing import Callable

MAX_STEP = dt.timedelta(seconds=300)


class ClockError(RuntimeError):
    pass


class SystemClock:
    def now(self) -> dt.datetime:
        return dt.datetime.now(dt.UTC)


class FixedClock:
    """Deterministic clock for tests: returns the given instants in order (the last one repeats)."""

    def __init__(self, *instants: dt.datetime | None):
        self.instants = list(instants)

    def now(self):
        v = self.instants.pop(0) if len(self.instants) > 1 else self.instants[0]
        if isinstance(v, Exception):
            raise v
        return v


def _checked(v) -> dt.datetime:
    if not isinstance(v, dt.datetime) or v.tzinfo is None or v.utcoffset() != dt.timedelta(0):
        raise ClockError("clock value is not an aware UTC datetime")
    return v


def read(clock) -> dt.datetime:
    try:
        return _checked(clock.now())
    except ClockError:
        raise
    except Exception as e:  # noqa: BLE001 - unavailable clock
        raise ClockError(f"clock unavailable: {type(e).__name__}") from e


def sample(clock, during: Callable[[], object] | None = None) -> tuple[dt.datetime, object]:
    """Read, run `during`, read again; refuse a backwards step or a jump over MAX_STEP."""
    t0 = read(clock)
    out = during() if during else None
    t1 = read(clock)
    if t1 < t0:
        raise ClockError("clock moved backwards during validation")
    if t1 - t0 > MAX_STEP:
        raise ClockError("clock jumped during validation")
    return t1, out


def parse_utc(s: str) -> dt.datetime:
    """Strict RFC 3339 UTC: `YYYY-MM-DDTHH:MM:SSZ` only (no offsets, no fractions: one representation)."""
    if not isinstance(s, str) or len(s) != 20 or not s.endswith("Z"):
        raise ValueError("timestamp must be YYYY-MM-DDTHH:MM:SSZ")
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)


def fmt_utc(t: dt.datetime) -> str:
    return _checked(t).strftime("%Y-%m-%dT%H:%M:%SZ")

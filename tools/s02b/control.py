"""S-02B limits: what may start, when to stop, what is still missing, and a stop that does not need the workstation (doc 108).

Offline and pure: nothing here calls GCP, reads a credential or runs a program. **G-14 is not authorized** and the envelope of USD 0.50 is a
proposal. The functions decide; a person, or a runbook that the owner authorized, acts. Any missing input is a reason to stop.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = re.compile(r"pdr-s02b-[0-9a-f]{6}")
INSTANCE = "pdr-s02b-pg"

# minutes from T0, the start of the watcher (doc 39 §12.5; unchanged)
LIMITS = {"setup": 12, "provisioned": 25, "cases_end": 74, "cleanup": 80, "watcher": 90, "stopper": (95, 125), "window": 120, "retries_end": 150}

# --- what fits -------------------------------------------------------------------------------------------------------------------------------

C03, STOP, C13, C12_SQL = 10, 3, 5, 2           # planned bounds [E]; STOP is the confirmation limit of stop_confirm.py
WAL_MIN, WAL_MAX = 12, 20                       # a rate needs 10 min of samples (doc 36 §8), and 2 to start
C12_ROUND, C12_REGRANT = 6, 5                   # worst case: 300 s of probes plus the gate and the calls; then access given back (up to 300 s)
C12_MIN, C12_MARGIN = 2, 2                      # the owner's decision of 2026-12-30: two complete rounds; a third only with a margin


def schedule(start: float) -> dict:
    """Cases in order from the minute the instance is ready. Rounds of C12 that are certain to fit, each at its worst case."""
    if start > LIMITS["provisioned"]:
        return {"fits": False, "reason": "not provisioned in time: clean up", "c12_rounds": 0, "steps": []}
    fixed = C03 + STOP + C13 + C12_SQL
    room = LIMITS["cases_end"] - start - fixed

    def rounds(left: float) -> int:
        two = 2 * C12_ROUND + C12_REGRANT
        return 3 if left >= two + C12_REGRANT + C12_ROUND + C12_MARGIN else C12_MIN if left >= two else 0

    best = rounds(room - WAL_MIN)
    wal = max(w for w in range(WAL_MIN, WAL_MAX + 1) if rounds(room - w) == best)
    steps, t = [], start
    for name, length in (("C03", C03), ("WAL", wal), ("stop confirmed", STOP), ("C13", C13), ("C12 SQL", C12_SQL)):
        steps.append((name, t, t + length))
        t += length
    for n in range(best):
        if n:
            t += C12_REGRANT
        steps.append((f"C12 round {n + 1}", t, t + C12_ROUND))
        t += C12_ROUND
    return {"fits": best >= C12_MIN, "reason": "", "c12_rounds": best, "steps": steps, "ends": t}


def may_start(minutes_needed: float, now: float) -> bool:
    """A step starts only if its worst case ends before the last minute for cases."""
    return minutes_needed > 0 and 0 <= now and now + minutes_needed <= LIMITS["cases_end"]


def third_round(now: float) -> bool:
    """Asked when the second round is over: access given back, a whole round at its worst, and the margin."""
    return may_start(C12_REGRANT + C12_ROUND + C12_MARGIN, now)


def c12_valid(complete_rounds: int) -> bool:
    return complete_rounds >= C12_MIN


# --- when to stop ------------------------------------------------------------------------------------------------------------------------------

CONTINUE, STOP_NEW, CLEAN = "continue", "stop_new_activity", "cleanup"
HEARTBEAT_MAX_S = 300
COST_STOP_USD = 0.40


def decide(s: dict) -> tuple[str, list[str]]:
    """The strongest action that the state asks for, and why. Absent, None or badly typed values never mean "fine"."""
    clean, stop = [], []

    def number(name):
        v = s.get(name)
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else None

    now = number("now_min")
    if now is None:
        clean.append("time since T0 unknown")
    elif now >= LIMITS["cleanup"]:
        clean.append("planned cleanup time reached")
    elif now >= LIMITS["cases_end"]:
        stop.append("no case after the last minute for cases")
    for name, why in (("credential_exposed", "credential exposed"), ("resource_outside_project", "resource outside the project"),
                      ("unexpected_iam_change", "unexpected IAM change"), ("permission_refused", "a permission was refused at first use")):
        if s.get(name) is not False:
            clean.append(why if s.get(name) is True else f"unknown: {why}")
    beat = number("heartbeat_age_s")
    if beat is None or beat > HEARTBEAT_MAX_S:
        clean.append("watcher lost")
    if s.get("stopper_ready") is not True:
        clean.append("stopper in the cloud not confirmed")
    cost = number("cost_estimate_usd")
    if cost is None or cost >= COST_STOP_USD:
        clean.append("cost estimate unknown or at the stop value")
    again = number("reprovisions")
    if again is None or again > 1:
        clean.append("more than one reprovision, or unknown")
    guard = s.get("guard_level")
    if guard == "early_cleanup":
        clean.append("WAL guard: early cleanup")
    elif guard not in ("ok", "alert"):
        stop.append("WAL guard: stop, or level unknown")
    writer = s.get("writer_stop")
    if writer in ("unconfirmed", "growing_without_writer"):
        clean.append("the writer did not stop, or WAL grows without it")
    elif writer not in ("not_requested", "pending", "confirmed"):
        clean.append("state of the writer unknown")
    return (CLEAN, clean + stop) if clean else (STOP_NEW, stop) if stop else (CONTINUE, [])


# --- a stop that does not need the workstation -------------------------------------------------------------------------------------------------

STOPPER_ROLE = {"id": "pdrS02bStopper", "permissions": ["cloudsql.instances.delete"]}
RETRIES = {"retryCount": 5, "minBackoffDuration": "30s", "maxBackoffDuration": "300s", "maxDoublings": 5}
ATTEMPT_S = 60


def stopper_last_attempt_s() -> int:
    """Longest time from the start of a job to the end of its last attempt."""
    waits = [min(30 * 2 ** n, 300) for n in range(RETRIES["retryCount"])]
    return sum(waits) + ATTEMPT_S * (1 + RETRIES["retryCount"])


def _stopper(project: str) -> str:
    return f"pdr-s02b-stopper@{project}.iam.gserviceaccount.com"


def stopper_jobs(project: str, t0: dt.datetime) -> list[dict]:
    """Two Cloud Scheduler jobs that ask the Cloud SQL API to delete the campaign's instance at +95 and +125 min, with the identity `pdr-s02b-stopper`,
    which can do only that. A specification [D]: never created. To exist, and be read as ENABLED, before the instance is created."""
    if not PROJECT.fullmatch(project):
        raise ValueError("not an S-02B project id")
    if t0.tzinfo is None:
        raise ValueError("T0 needs a time zone")
    out = []
    for n, minutes in enumerate(LIMITS["stopper"], 1):
        at = t0.astimezone(dt.UTC) + dt.timedelta(minutes=minutes, seconds=59)  # cron has whole minutes: never earlier than asked
        out.append({"name": f"projects/{project}/locations/us-central1/jobs/pdr-s02b-stop-{n}", "timeZone": "Etc/UTC",
                    "schedule": f"{at.minute} {at.hour} {at.day} {at.month} *", "attemptDeadline": f"{ATTEMPT_S}s", "retryConfig": dict(RETRIES),
                    "httpTarget": {"httpMethod": "DELETE", "uri": f"https://sqladmin.googleapis.com/v1/projects/{project}/instances/{INSTANCE}",
                                   "oauthToken": {"serviceAccountEmail": _stopper(project),
                                                  "scope": "https://www.googleapis.com/auth/cloud-platform"}}})
    return out


def stopper_binding(project: str, t0: dt.datetime) -> dict:
    """The only right of the identity: delete this instance, until +150 min. After that the jobs, if forgotten, can do nothing."""
    stopper_jobs(project, t0)  # same refusals
    end = (t0.astimezone(dt.UTC) + dt.timedelta(minutes=LIMITS["retries_end"])).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"role": f"projects/{project}/roles/{STOPPER_ROLE['id']}", "members": [f"serviceAccount:{_stopper(project)}"],
            "condition": {"title": "pdr-s02b-stopper", "expression":
                          f"resource.type == 'sqladmin.googleapis.com/Instance' && resource.name == 'projects/{project}/instances/{INSTANCE}'"
                          f" && request.time < timestamp('{end}')"}}


def check_stopper(seen: dict, project: str, t0: dt.datetime, now: dt.datetime) -> list[str]:
    """Problems in what was read back from the APIs; an empty list is needed before the instance is created. `seen`: jobs, bindings (of the
    project), account_bindings (on the identity), permissions (of the role), keys (made by users). What was not read is a problem."""
    out = [f"not read: {k}" for k in ("jobs", "bindings", "account_bindings", "permissions", "keys") if not isinstance(seen.get(k), list)]
    if out:
        return out
    want = {j["name"]: j for j in stopper_jobs(project, t0)}
    if sorted(str(j.get("name")) for j in seen["jobs"]) != sorted(want):
        out.append("not exactly the two jobs")
    for j in seen["jobs"]:
        for k, v in want.get(j.get("name"), {}).items():
            if j.get(k) != v:
                out.append(f"job differs: {k}")
        if j.get("state") != "ENABLED":
            out.append("job not enabled")
    who = f"serviceAccount:{_stopper(project)}"
    mine = [b for b in seen["bindings"] if who in b.get("members", [])]
    good = stopper_binding(project, t0)
    if len(mine) != 1 or mine[0].get("role") != good["role"] or mine[0].get("members") != good["members"] or \
            {k: (mine[0].get("condition") or {}).get(k) for k in good["condition"]} != good["condition"]:
        out.append("the right of the identity is not exactly the expected one")
    if seen["account_bindings"]:
        out.append("someone was given a right over the identity")
    if seen["permissions"] != STOPPER_ROLE["permissions"]:
        out.append("the role has other permissions")
    if seen["keys"]:
        out.append("the identity has a key")
    if now >= t0 + dt.timedelta(minutes=LIMITS["provisioned"]):
        out.append("too late to create the instance")
    return out


# --- the Auth Proxy -------------------------------------------------------------------------------------------------------------------------------

def proxy_problems(path: Path, pin: dict | None = None) -> list[str]:
    """Why this file may not be used. The right bytes are not enough: the pin says whether its use was approved."""
    pin = pin if pin is not None else json.loads(Path(__file__).with_name("proxy_pin.json").read_text())
    out = []
    if not path.is_file():
        out.append("no file")
    elif hashlib.sha256(path.read_bytes()).hexdigest() != pin.get("sha256"):
        out.append("other bytes than the pin")
    if pin.get("approved_for_execution") is not True:
        out.append("use not approved")
    return out


# --- what is still missing before G-14 ----------------------------------------------------------------------------------------------------------

def missing(entry: dict | None = None, ledger: dict | None = None) -> list[str]:
    """Open items of `entry.json`, and the earlier campaigns whose cost is neither read nor waived by the owner. Empty is needed to ask for G-14."""
    entry = entry if entry is not None else json.loads((Path(__file__).with_name("entry.json")).read_text())
    ledger = ledger if ledger is not None else json.loads((ROOT / "cost/ledger.json").read_text())
    out = [f"{i['id']}: {i['what']}" for i in entry["items"] if i.get("state") != "met"]
    if not entry["items"]:
        out.append("no entry criteria")
    for e in ledger["entries"]:
        if e.get("pending_reconciliation") is not False and e["campaign"] not in entry.get("cost_waived_by_owner", []):
            out.append(f"cost not read: {e['campaign']}")
    return out

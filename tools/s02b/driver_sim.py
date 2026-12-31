"""Simulated dependencies for the driver of S-02B (doc 110): a cloud, a database, a workstation with its watcher, and the two jobs of the stopper.

Everything here is invented and in memory: no network, no process, no credential. One clock moves all of them, so that what each does alone, and
when, can be checked together. The jobs run from the specification of `control.stopper_jobs`, not from numbers repeated here.

    python3 -m tools.s02b.driver_sim            each scenario, one line
"""

from __future__ import annotations

import datetime as dt
import sys
import tempfile
from pathlib import Path

from tools.s02b import control as L
from tools.s02b import driver as D
from tools.s02b import errors as E
from tools.s02b import stop_confirm as SC

GIB = 1 << 30
START = dt.datetime(2026, 1, 1, 10, 0, 41, tzinfo=dt.UTC)
NEVER = 10 ** 9
STEP = 10


class Gone(BaseException):
    """The process of the driver ended without a chance to do anything (power, reboot, kill)."""


class World:
    """Faults are given in minutes after T0, by name. Without any, everything works."""

    simulated = True
    project = "pdr-s02b-0f0f0f"

    def __init__(self, **fault):
        self.f = fault
        self.epoch = START.timestamp()
        self.t = 0.0                              # seconds since T0
        self.log: list[tuple[float, str, str]] = []
        self.done: set[str] = set()
        self.late: dict[str, float] = {}          # writes whose effect comes later
        self.ready_at = self.gone_at = self.born_at = None
        self.births = 0
        self.project_state = None
        self.mark = False
        self.beat = 0.0
        self.last_auto = None
        self.cleanups = 0
        self.roles: set[str] = set()
        self.no_repl: set[str] = set()
        self.slots: dict[str, float] = {}
        self.writer_from = self.writer_to = None
        self.revoked_at = self.given_back_at = None
        self.jobs = None

    # -- time -------------------------------------------------------------------------------------------------------------------------------------
    def m(self) -> float:
        return self.t / 60

    def time(self) -> float:
        return self.epoch + self.t

    def sleep(self, s: float) -> None:
        at = self.f.get("suspend")                # (minute, length): the lid was closed; the cloud did not wait
        if at and self.m() < at[0] <= (self.t + s) / 60:
            self.go(at[0] * 60, awake=True)
            self.go((at[0] + at[1]) * 60, awake=False)
        self.go(self.t + s, awake=True)

    def go(self, to: float, awake: bool = True) -> None:
        dead = min(self.f.get("workstation_lost", NEVER), self.f.get("driver_killed", NEVER)) * 60
        while self.t < to:
            self.t = min(to, (self.t // STEP + 1) * STEP)
            self.cloud()
            if awake:
                self.watcher()
            if self.t >= dead and not self.f.get("_after"):
                raise Gone()

    def rest(self, minutes: float = 200) -> None:
        """What happens without the driver."""
        self.f["_after"] = True
        self.go(minutes * 60)

    def online(self) -> bool:
        return not any(a <= self.m() < b for a, b in self.f.get("offline", []))

    # -- actors -----------------------------------------------------------------------------------------------------------------------------------
    def alive(self) -> bool:
        return self.born_at is not None and self.gone_at is None

    def delete(self, who: str) -> bool:
        if not self.alive():
            return True
        if self.t < (self.ready_at or 0) and self.f.get("busy_while_creating"):
            return False                          # another operation is running
        self.gone_at = self.t
        self.log.append((self.t, who, "instance deleted"))
        return True

    def cloud(self) -> None:
        for op, at in list(self.late.items()):
            if self.t >= at:
                del self.late[op]
                self.apply(op)
        if self.jobs is None or "create_stopper" not in self.done:
            return
        for n, times in self.jobs.items():
            while times and self.t >= times[0]:
                times.pop(0)
                if self.f.get("job_fails") in (n, "both") or self.t >= L.LIMITS["retries_end"] * 60 or self.project_state != "ACTIVE":
                    self.log.append((self.t, f"job {n}", "refused"))
                elif self.delete(f"job {n}"):
                    times.clear()

    def plan_jobs(self) -> None:
        # the clock of the workstation may differ from the one of the cloud: the jobs come early or late, seen from here
        _, times = D.coordination(START, self.project)
        waits = [0]
        for n in range(L.RETRIES["retryCount"]):
            waits.append(waits[-1] + min(30 * 2 ** n, 300) + L.ATTEMPT_S)
        self.jobs = {n: [times[f"job_{n}"][0] * 60 - self.f.get("skew", 0) + w for w in waits] for n in (1, 2)}

    def watcher(self) -> None:
        """tools/s02b/deadline.sh: +90, then every 5 min until +150. It ends with the workstation."""
        if self.mark or self.m() >= min(self.f.get("workstation_lost", NEVER), self.f.get("watcher_lost", NEVER)):
            return
        self.beat = self.t
        if self.m() >= L.LIMITS["watcher"] and (self.last_auto is None or self.t - self.last_auto >= 300) and self.m() < L.LIMITS["retries_end"]:
            self.last_auto = self.t
            self.script("watcher")

    def script(self, who: str) -> int:
        """tools/s02b/cleanup.sh: 0 confirmed; 2, 3 refused; 4 not confirmed."""
        self.cleanups += 1
        answers = self.f.get("cleanup_answers", [])
        if self.cleanups <= len(answers) and answers[self.cleanups - 1]:
            return answers[self.cleanups - 1]
        if not self.online() or self.f.get("cannot_delete"):
            return 4
        if self.project_state is None:
            return 4                              # no answer about the project: never taken for a deletion
        if self.f.get("project_only_left") is None:
            self.delete(who)
        self.project_state = "DELETE_REQUESTED"
        if self.alive():
            self.gone_at = self.t                 # with the project [H]
        self.mark = True
        self.log.append((self.t, who, "project being deleted"))
        return 0

    # -- cloud ------------------------------------------------------------------------------------------------------------------------------------
    def spend(self, s: float) -> bool:
        self.sleep(s)
        return self.online()

    def apply(self, op: str) -> None:
        self.done.add(op)
        if op == "create_project":
            self.project_state = "ACTIVE"
        elif op == "create_stopper":
            self.plan_jobs()
        elif op == "create_instance" and not self.alive():
            self.births += 1
            self.born_at, self.gone_at = self.t, None
            self.ready_at = self.t + self.f.get("create_min", 8) * 60
            self.log.append((self.t, "cloud", "instance created"))
        elif op == "revoke_client":
            self.revoked_at, self.given_back_at = self.t, None
            self.done.discard("grant_client")
        elif op == "grant_client":
            self.revoked_at, self.given_back_at = None, self.t
            self.done.discard("revoke_client")

    def call(self, op: str) -> str:
        if op == self.f.get("refuse"):
            return D.REFUSED
        if op == self.f.get("crash"):
            raise ZeroDivisionError("a defect")
        self.log.append((self.t, "driver", op))
        if not self.spend(self.f.get("slow", {}).get(op, 5)):
            return D.AMBIGUOUS
        if op in self.f.get("lost_request", []):  # it never arrived
            self.f["lost_request"].remove(op)
            return D.AMBIGUOUS
        if op in self.f.get("lost_answer", []):   # done, and the answer did not come back
            self.f["lost_answer"].remove(op)
            self.apply(op)
            return D.AMBIGUOUS
        if op in self.f.get("late_effect", []):   # accepted, and visible only later
            self.f["late_effect"].remove(op)
            self.late[op] = self.t + 90
            return D.AMBIGUOUS
        if op in self.done and op.startswith("create"):
            return D.CONFLICT
        self.apply(op)
        return D.OK

    def effect(self, op: str):
        if not self.spend(1) or op in self.f.get("unreadable", []):
            return D.UNAVAILABLE, None
        return D.OK, op in self.done

    def clock_skew(self):
        return self.f.get("skew", 0) if self.online() else None

    def missing_permissions(self):
        return (D.OK, self.f.get("missing_permissions", [])) if self.spend(5) else (D.UNAVAILABLE, None)

    def security(self):
        if not self.online():
            return D.UNAVAILABLE, None
        if "create_project" in self.done and self.f.get("security_refused", NEVER) <= self.m():
            return D.REFUSED, None
        t0 = START
        seen = {"jobs": [{**j, "state": "ENABLED"} for j in L.stopper_jobs(self.project, t0)], "bindings": [L.stopper_binding(self.project, t0)],
                "account_bindings": [], "permissions": L.STOPPER_ROLE["permissions"], "keys": []} if "create_stopper" in self.done else {}
        if seen and self.f.get("job_paused", NEVER) <= self.m():
            seen["jobs"][0]["state"] = "PAUSED"
        return D.OK, {**{k: self.f.get(k, NEVER) <= self.m() for k in ("credential_exposed", "resource_outside_project", "unexpected_iam_change")},
                      "stopper": seen}

    def instance_state(self):
        if not self.online():
            return D.UNAVAILABLE, None
        if self.f.get("instance_fails"):
            return D.OK, "FAILED"
        return D.OK, "RUNNABLE" if self.alive() and self.t >= self.ready_at else "PENDING_CREATE"

    def heartbeat_age(self):
        return self.t - self.beat

    def watcher_t0(self):
        return None if self.f.get("no_watcher") else self.epoch - self.f.get("old_watcher", 0) * 60

    def cleanup(self) -> int:
        self.sleep(self.f.get("cleanup_s", 138))
        return self.script("driver")

    def cleanup_done(self) -> bool:
        return self.mark

    def audit(self):
        left = self.f.get("audit_sees")
        return {"audit_status": "audit-failed" if left else "audit-complete", "open": [left] if left else []}

    # -- database ---------------------------------------------------------------------------------------------------------------------------------
    def sql(self, s: float = 1) -> str:
        if not self.spend(self.f.get("sql_s", s)):
            return E.TIMEOUT
        return E.OK if self.alive() and self.t >= self.ready_at else E.INSTANCE_UNAVAILABLE

    def connect(self) -> str:
        return self.sql()

    def written(self) -> float:
        if self.writer_from is None:
            return 0.0
        end = self.t if self.writer_to is None or self.f.get("writer_survives") or self.f.get("growth_without_writer") else self.writer_to
        return (end - self.writer_from) / 3600 * self.f.get("rate_gib_h", 5.0) * GIB

    def rows(self) -> list[dict]:
        return [{"slot_name": n, "plugin": "wal2json", "slot_type": "logical", "active": bool(self.f.get("slot_active")), "active_pid": None,
                 "wal_status": "reserved", "retained_bytes": int(self.written())} for n in self.slots]

    def wal(self):
        if self.f.get("wal_silent", NEVER) <= self.m() or self.sql(0) != E.OK:
            return E.TIMEOUT, None
        return E.OK, {"disk_quota_bytes": 10 * GIB, "disk_used_bytes": int(1.5 * GIB + self.written()), "database_bytes": GIB, "slots": self.rows()}

    def create_role(self, v):
        c = self.sql(self.f.get("role_s", 60))
        if c == E.OK:
            self.roles.add(v)
        return c

    def role_attributes(self, v):
        admin = v == "A" or v in self.f.get("too_much", "")
        return self.sql(), {"rolname": v, "rolsuper": False, "rolinherit": True, "rolcreaterole": admin, "rolcreatedb": admin, "rolcanlogin": True,
                            "rolreplication": True, "rolbypassrls": False}

    def role_memberships(self, v):
        return self.sql(), [("cloudsqlsuperuser", 1)] if v == "A" or v in self.f.get("too_much", "") else []

    def denied(self, v, op):
        c = self.sql()
        if c != E.OK:
            return c
        if v == "negative":
            return self.f.get("negative", E.SQL_PERMISSION_DENIED)
        return E.OK if (v == "A" or v in self.f.get("too_much", "")) and op != "alter_system" else E.SQL_PERMISSION_DENIED

    def create_slot(self, v, name):
        c = self.sql()
        if c == E.OK:
            self.slots[name] = self.t
        return c

    def list_slots(self):
        c = self.sql()
        return c, self.rows() if c == E.OK else []

    def walsenders(self):
        return self.sql(), 0

    def drop_slot(self, name, who):
        c = self.sql()
        if c != E.OK:
            return c
        self.slots.pop(name, None)
        if self.f.get("drop_answer_lost"):
            return E.TIMEOUT
        return E.OK

    def start_writer(self):
        self.writer_from, self.writer_to = self.t, None
        return SC.WRITER_APP_PREFIX + "sim0001"

    def stop_writer(self):
        if self.writer_from is not None and self.writer_to is None:
            self.writer_to = self.t

    def writer_exited(self):
        return not self.f.get("writer_survives")

    def activity(self):
        app = SC.WRITER_APP_PREFIX + "sim0001"
        return self.sql(), [{"pid": 7, "application_name": app}] if self.f.get("writer_survives") else []

    def open_session(self, v):
        return self.sql()

    def no_replication(self, v):
        c = self.sql()
        if c == E.OK:
            self.log.append((self.t, "driver", "NOREPLICATION"))
            self.no_repl.add(v)
        return c

    def replication_call(self, v, session):
        c = self.sql()
        if c != E.OK or v not in self.no_repl:
            return c
        if session in self.f.get("still_replicates", []):
            self.slots["left_by_the_check"] = self.t
            return E.OK
        return E.SQL_PERMISSION_DENIED

    def probe(self, name, v):
        c = self.sql(self.f.get("probe_s", 0.5))
        if c != E.OK:
            return c
        fresh = name == "fresh_proxy_new_connection"
        if fresh and self.revoked_at is not None and self.t - self.revoked_at >= self.f.get("denied_after_s", 70):
            return E.CONNECTOR_AUTHZ_DENIED
        if fresh and self.given_back_at is not None and self.t - self.given_back_at < self.f.get("back_after_s", 0):
            return E.CONNECTOR_AUTHZ_DENIED
        return E.OK


# --- scenarios: name -> (faults, what is expected: verdict, cleanup confirmed, a word of the reason) -------------------------------------------------

SCENARIOS = {
    "nominal": ({}, "complete", True, None),
    "slowest provisioning that fits": ({"create_min": 22.5}, "complete", True, None),
    "no denial within 300 s": ({"denied_after_s": 9999}, "complete", True, None),
    # loss of communication
    "network lost while creating": ({"offline": [(3, 12)]}, "partial", True, "unknown:"),
    "network lost for 1 min in WAL": ({"offline": [(25, 26)]}, "complete", True, None),
    "network lost in WAL, for good": ({"offline": [(25, NEVER)]}, "partial", False, "WAL guard"),
    "network lost in WAL, back at +100": ({"offline": [(25, 100)]}, "partial", True, "WAL guard"),
    "network lost in round 1 of C12": ({"offline": [(32, 32.9)]}, "complete", True, None),
    # the workstation
    "workstation lost while creating": ({"workstation_lost": 5}, None, False, None),
    "workstation lost in WAL": ({"workstation_lost": 30}, None, False, None),
    "workstation lost, job 1 fails": ({"workstation_lost": 30, "job_fails": 1}, None, False, None),
    "workstation lost, both jobs fail": ({"workstation_lost": 30, "job_fails": "both"}, None, False, None),
    "workstation lost, creation still running": ({"workstation_lost": 5, "create_min": 100, "busy_while_creating": True}, None, False, None),
    "driver killed, watcher alive": ({"driver_killed": 30}, None, True, None),
    "workstation asleep from +30 to +100": ({"suspend": (30, 70)}, "partial", True, "cleanup time"),
    "watcher lost": ({"watcher_lost": 20}, "partial", True, "watcher lost"),
    "no watcher": ({"no_watcher": True}, "partial", True, "no watcher"),
    # answers that are not clear
    "answer of the creation lost": ({"lost_answer": ["create_instance"]}, "complete", True, None),
    "request of the creation lost": ({"lost_request": ["create_instance"]}, "complete", True, None),
    "creation seen only later": ({"late_effect": ["create_instance"]}, "complete", True, None),
    "effect of the creation unreadable": ({"lost_answer": ["create_instance"], "unreadable": ["create_instance"]}, "partial", True, "not known"),
    "answer of the revocation lost": ({"lost_answer": ["revoke_client"]}, "complete", True, None),
    "answer of the slot removal lost": ({"drop_answer_lost": True}, "partial", True, None),
    # permissions
    "permission missing before the instance": ({"missing_permissions": ["cloudsql.instances.create"]}, "partial", True, "permissions missing"),
    "creation refused": ({"refuse": "create_instance"}, "partial", True, "permission was refused"),
    "revocation refused": ({"refuse": "revoke_client"}, "partial", True, "permission was refused"),
    "reading refused in the middle": ({"security_refused": 30}, "partial", True, "permission was refused"),
    "cleanup without permission": ({"cannot_delete": True}, "partial", False, None),
    # deadlines
    "not provisioned in time": ({"create_min": 40}, "partial", True, "not provisioned"),
    "C03 too slow": ({"role_s": 600}, "partial", True, "no time"),
    "probes too slow": ({"probe_s": 20, "denied_after_s": 9999}, "partial", True, None),
    "setup too slow": ({"slow": {"enable_apis": 800}}, "partial", True, "setup took too long"),
    # cleanup not complete
    "cleanup confirmed at the third try": ({"cleanup_answers": [4, 4]}, "complete", True, None),
    "cleanup left to the watcher": ({"cleanup_answers": [4] * 5}, "complete", True, None),
    "cleanup refused": ({"cleanup_answers": [3] * 40}, "partial", False, None),
    "audit sees something left": ({"audit_sees": "budgets"}, "failed", True, None),
    # WAL, slots, privileges, security
    "WAL near the limit": ({"rate_gib_h": 28}, "partial", True, "WAL guard"),
    "writer does not stop": ({"writer_survives": True}, "failed", True, "writer did not stop"),
    "WAL grows without the writer": ({"growth_without_writer": True}, "failed", True, "WAL grows"),
    "no WAL sample": ({"wal_silent": 25}, "partial", True, "WAL guard"),
    "slot in use": ({"slot_active": True}, "failed", True, "slot is left"),
    "still replicates after NOREPLICATION": ({"still_replicates": ["existing"]}, "failed", True, None),
    "every variant has too much": ({"too_much": "ABC"}, "failed", True, "only the needed rights"),
    "negative control gets a slot": ({"negative": E.OK}, "failed", True, "only the needed rights"),
    "credential exposed": ({"credential_exposed": 30}, "partial", True, "credential exposed"),
    "unexpected IAM change": ({"unexpected_iam_change": 20}, "partial", True, "IAM change"),
    "job of the stopper paused": ({"job_paused": 0}, "partial", True, "stopper: job not enabled"),
    "job of the stopper paused later": ({"job_paused": 30}, "partial", True, "stopper"),
    "clock 2 min away": ({"skew": 120}, "partial", True, "clock"),
    "access does not come back": ({"back_after_s": NEVER}, "partial", True, "did not come back"),
    "defect in the driver": ({"crash": "create_instance"}, "partial", True, "unexpected"),
}


def rehearse(fault: dict, journal: Path | None = None) -> dict:
    """One run to its end, and what the others did after it. `report` is None when the driver did not survive."""
    import copy
    world = World(**copy.deepcopy(fault))
    with tempfile.TemporaryDirectory() as d:
        driver = D.Driver(world, journal or Path(d) / "journal.jsonl")
        driver.j.sync = False
        try:
            report = driver.run()
        except Gone:
            report = None
    world.rest()
    return {"report": report, "world": world, "driver": driver}


def main() -> int:
    for name, (fault, *_) in SCENARIOS.items():
        r = rehearse(fault)
        w, rep = r["world"], r["report"]
        gone = "never created" if w.born_at is None else f"deleted at +{w.gone_at / 60:.0f}" if w.gone_at is not None else "ALIVE: the owner has to act"
        print(f"{name:42} {rep['verdict'] if rep else 'driver lost':12} instance {gone:28} "
              f"{'; '.join(rep['halt']['reasons'])[:90] if rep and rep['halt'] else ''}")
    print(f"{len(SCENARIOS)} scenarios, simulated: nothing here is operational evidence")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The driver of S-02B, offline (doc 110): one order for setup, C03, WAL, C13, C12, stop and cleanup, with the limits of `control.py` applied by code.

**It cannot reach GCP.** There is no live adapter here: `Driver` accepts only dependencies that declare `simulated = True`, and every record it
writes says `simulated`. A rehearsal shows what the driver decides, never how Cloud SQL behaves. G-14 is not authorized.

Rules:
- the time is counted from the T0 of the watcher, never from the start of this process;
- a write without a clear answer is never repeated blindly: its effect is read, and an effect that cannot be read ends the campaign;
- infrastructure is never taken for a denial, and an absent answer never means "fine";
- whatever happens, cleanup is attempted. Only a confirmed deletion counts as cleanup; if it is not confirmed, the watcher (+90) and the stopper
  in the cloud (+95, +125) go on without this process;
- a driver started again after a crash does only the cleanup: it does not go on with the cases.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

from tools.s02b import control as L
from tools.s02b import errors as E
from tools.s02b import estimate, evidence, slots
from tools.s02b import privileges as P
from tools.s02b import revocation as R
from tools.s02b import stop_confirm as SC
from tools.s02b import wal_guard as W

# answers of the cloud port; SQL answers are the classes of errors.py
OK, AMBIGUOUS, REFUSED, UNAVAILABLE, CONFLICT = "ok", "ambiguous", "refused", "unavailable", "conflict"

SKEW_MAX_S = 60             # clock of the workstation against the cloud: the jobs use the clock of the cloud, the watcher that of the workstation
SILENCE_MAX_S = 300         # longest time on old readings of the security state (same as the heartbeat)
WAL_SAMPLE_MAX_S = 90       # three samples of 30 s
SAMPLE_S, READ_AGAIN_S, EFFECT_WAIT_S = 30, 10, 60
CALL_TIMEOUT_S = 10
C12_PARAMS = R.Params(probe_timeout_s=4.0)  # at 5 s, a round at its worst would not fit in the 6 min planned
CLEANUP_TRIES, CLEANUP_AGAIN_S = 3, 60
SLOT = "pdr_s02b_slot"
SETUP = ("create_project", "create_budget", "enable_apis", "create_identities", "create_stopper")  # the budget and the stopper before any instance


class LiveNotAuthorized(RuntimeError):
    pass


class Halt(Exception):
    """No new case starts. The cleanup follows."""

    def __init__(self, action: str, reasons: list[str]):
        super().__init__("; ".join(reasons))
        self.action, self.reasons = action, reasons


# --- do the times fit together ----------------------------------------------------------------------------------------------------------------------

def c12_worst_s(params: R.Params = C12_PARAMS) -> float:
    """Longest round: the gate, the call, the probes to the limit, one last set of probes and its pause. Without the way back of the access."""
    return 2 * params.gate_successes * params.probe_timeout_s + CALL_TIMEOUT_S + params.timeout_s + len(R.PROBES) * params.probe_timeout_s + params.interval_s


def coordination(t0: dt.datetime, project: str = "pdr-s02b-0f0f0f") -> tuple[list[str], dict]:
    """Problems between the deadlines, from the job specifications themselves, and the times (minutes after T0). Clock difference included."""
    skew = SKEW_MAX_S / 60
    last = L.stopper_last_attempt_s() / 60
    starts = []
    for job in L.stopper_jobs(project, t0):
        minute, hour, day, month, _ = job["schedule"].split()
        at = t0.astimezone(dt.UTC).replace(second=0, microsecond=0)
        while (at.minute, at.hour, at.day, at.month) != (int(minute), int(hour), int(day), int(month)) or at < t0:  # as cron does, minute by minute
            at += dt.timedelta(minutes=1)
        starts.append((at - t0).total_seconds() / 60)
    end = L.stopper_binding(project, t0)["condition"]["expression"].split("timestamp('")[1][:20]
    expiry = (dt.datetime.fromisoformat(end.replace("Z", "+00:00")) - t0).total_seconds() / 60
    times = {"watcher": L.LIMITS["watcher"], "job_1": [starts[0], starts[0] + last], "job_2": [starts[1], starts[1] + last], "expiry": expiry,
             "skew_allowed": skew, "c12_round_worst_s": c12_worst_s()}
    out = []
    for bad, why in ((starts[0] - skew <= L.LIMITS["watcher"], "job 1 can start before the cleanup of the watcher"),
                     (starts[0] - skew <= L.LIMITS["cases_end"], "job 1 can start while a case runs"),
                     (starts[0] + last >= starts[1], "job 1 still tries when job 2 starts"),
                     (starts[1] + last + skew >= expiry, "the right expires before the last attempt of job 2"),
                     (expiry > L.LIMITS["retries_end"], "the right lasts longer than the campaign"),
                     (c12_worst_s() > L.C12_ROUND * 60, "a round of C12 can take longer than planned")):
        if bad:
            out.append(why)
    return out, times


# --- the record --------------------------------------------------------------------------------------------------------------------------------------

class Journal:
    """One line per intention and result, on disk before the next action. Classes and names of the campaign only: no secret goes in."""

    def __init__(self, path: Path):
        self.path, self.sync = path, True         # only the many rehearsals of `driver_sim` turn it off: a disk is slow

    def lines(self) -> list[dict]:
        out = []
        try:
            text = self.path.read_text(errors="replace")
        except FileNotFoundError:
            return []
        except OSError:
            return [{"event": "unreadable journal"}]             # not a proof that nothing ran before
        for line in text.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"event": "unreadable line"})     # cut by a crash: it is still a sign of an earlier run
        return out

    def write(self, **k) -> None:
        with open(self.path, "a") as fh:
            fh.write(json.dumps(k, sort_keys=True) + "\n")
            fh.flush()
            if self.sync:
                os.fsync(fh.fileno())


# --- the driver --------------------------------------------------------------------------------------------------------------------------------------

class Driver:
    """`port` is every dependency: cloud, SQL, writer, watcher, clock (see `driver_sim.World`)."""

    def __init__(self, port, journal: Path, params: R.Params = C12_PARAMS):
        if getattr(port, "simulated", None) is not True:
            raise LiveNotAuthorized("only simulated dependencies: G-14 is not authorized and no live adapter exists. Open: " + "; ".join(L.missing()))
        self.p, self.j, self.params = port, Journal(journal), params
        self.t0 = None
        self.prices = estimate.revalidated()
        self.setup = True                         # until the stopper was read back; no instance exists before that
        self.flags = {"credential_exposed": False, "resource_outside_project": False, "unexpected_iam_change": False, "permission_refused": False}
        self.seen_at = None                       # last good reading of the security state
        self.stopper_ready = False
        self.creations, self.created_at = 0, None
        self.instance = False
        self.samples: list[W.Sample] = []
        self.sampled_at = self.assessment = None
        self.writer, self.writer_range = "not_requested", None
        self.cases: dict = {}
        self.events: list[dict] = []
        self.halt: Halt | None = None
        self.journal_ok = True
        self.asked = False                        # was anything asked of the cloud, by this run or an earlier one

    # -- time and record --------------------------------------------------------------------------------------------------------------------------
    def now(self) -> float:
        """Minutes since T0."""
        return (self.p.time() - self.t0) / 60

    def note(self, event: str, **k) -> None:
        e = {"t": round(self.p.time() - self.t0, 3) if self.t0 is not None else None, "event": event, "evidence": "simulated", **k}
        self.events.append(e)
        try:
            self.j.write(**e)
        except OSError:
            if self.journal_ok:
                self.journal_ok = False           # said once; `tick` ends the campaign, and the cleanup goes on without a record on disk

    # -- when to stop -----------------------------------------------------------------------------------------------------------------------------
    def cost(self) -> float:
        e = self.prices
        hours = max(0.0, self.now() - self.created_at) / 60 if self.created_at is not None else 0.0
        fixed = e["worst_case_usd"] - e["usd_per_hour"] * (estimate.SCENARIOS_MIN["emergency"] + estimate.REPROVISION_MIN) / 60
        return fixed + e["usd_per_hour"] * hours

    def observe(self) -> None:
        cls, seen = self.p.security()
        if cls == OK:
            self.seen_at = self.p.time()
            for k in ("credential_exposed", "resource_outside_project", "unexpected_iam_change"):
                v = seen.get(k)
                self.flags[k] = True if v is True or self.flags[k] is True else False if v is False else None
            if not self.setup:
                self.stopper_ready = not L.check_stopper(seen.get("stopper") or {}, self.p.project, self.when(0), self.when(0))
        elif cls == REFUSED:
            self.flags["permission_refused"] = True

    def when(self, minute: float) -> dt.datetime:
        return dt.datetime.fromtimestamp(self.t0, dt.UTC) + dt.timedelta(minutes=minute)

    def sample(self) -> None:
        if not self.instance or (self.sampled_at is not None and self.p.time() - self.sampled_at < SAMPLE_S):
            return
        cls, row = self.p.wal()
        if cls == E.OK:
            self.sampled_at = self.p.time()
            self.samples.append(W.Sample(t=self.sampled_at - self.t0, **row))
            recent = [s for s in self.samples if s.t >= self.samples[-1].t - 600]
            self.assessment = W.assess(recent)

    def guard(self) -> str | None:
        if not self.instance:
            return W.OK
        if self.sampled_at is None or self.p.time() - self.sampled_at > WAL_SAMPLE_MAX_S:
            return None
        return self.assessment["level"]

    def state(self) -> dict:
        old = self.seen_at is None or self.p.time() - self.seen_at > SILENCE_MAX_S
        return {"now_min": self.now(), **{k: None if old and v is False and k != "permission_refused" else v for k, v in self.flags.items()},
                "heartbeat_age_s": self.p.heartbeat_age(), "stopper_ready": True if self.setup else self.stopper_ready and not old,
                "cost_estimate_usd": self.cost(), "reprovisions": max(0, self.creations - 1), "guard_level": self.guard(), "writer_stop": self.writer}

    def tick(self) -> None:
        """Read, decide, and raise `Halt` when a rule of `control.decide` says so. Called before each step and inside each long one."""
        if self.seen_at is None or self.p.time() - self.seen_at >= SAMPLE_S:
            self.observe()
        self.sample()
        action, why = L.decide(self.state())
        if not self.journal_ok:
            action, why = L.CLEAN, [*why, "the journal cannot be written"]
        if action != L.CONTINUE:
            raise Halt(action, why)

    def start(self, name: str, minutes: float) -> None:
        self.tick()
        if not L.may_start(minutes, self.now()):
            raise Halt(L.STOP_NEW, [f"no time for {name}"])
        self.note("start", step=name, worst_min=minutes)

    # -- writes to the cloud ----------------------------------------------------------------------------------------------------------------------
    def effect(self, op: str) -> bool | None:
        """Was it done? Read, for a minute at the most. None: not known."""
        end = self.p.time() + EFFECT_WAIT_S
        while True:
            cls, done = self.p.effect(op)
            if cls == OK and isinstance(done, bool):
                return done
            if cls == REFUSED or self.p.time() >= end:
                return None
            self.p.sleep(READ_AGAIN_S)

    def write(self, op: str, again: int = 1) -> None:
        self.tick()
        for n in range(again + 1):
            if op == "create_instance":
                self.creations += 1
            self.asked = True
            self.note("intent", op=op, attempt=n + 1)
            got = self.p.call(op)
            self.note("answer", op=op, answer=got)
            if got == OK:
                return
            if got == REFUSED:
                self.flags["permission_refused"] = True
                self.tick()
            done = self.effect(op)
            self.note("effect", op=op, done=done)
            if done:
                return
            if done is None:
                raise Halt(L.CLEAN, [f"{op}: not known whether it was done"])
            self.tick()
        raise Halt(L.CLEAN, [f"{op}: not done"])

    # -- the phases -------------------------------------------------------------------------------------------------------------------------------
    def prepare(self) -> None:
        self.observe()
        skew = self.p.clock_skew()
        if skew is None or abs(skew) > SKEW_MAX_S:
            raise Halt(L.CLEAN, ["clock of the workstation unknown or too far from the cloud"])
        bad, times = coordination(self.when(0), self.p.project)
        self.note("coordination", problems=bad, times=times)
        if bad:
            raise Halt(L.CLEAN, bad)
        for op in SETUP:
            self.write(op)
        cls, absent = self.p.missing_permissions()
        if cls != OK or absent:
            self.flags["permission_refused"] = True
            raise Halt(L.CLEAN, ["permissions missing or not read before the instance: " + ", ".join(absent or ["no answer"])])
        cls, seen = self.p.security()
        problems = L.check_stopper(seen.get("stopper") or {}, self.p.project, self.when(0), self.when(self.now())) if cls == OK else ["not read"]
        self.note("stopper", problems=problems)
        if problems:
            raise Halt(L.CLEAN, ["stopper: " + "; ".join(problems)])
        self.stopper_ready, self.setup = True, False
        if self.now() > L.LIMITS["setup"]:
            raise Halt(L.CLEAN, ["setup took too long"])

    def provision(self) -> None:
        self.created_at = self.now()              # counted from the request: an instance without an answer also costs
        self.write("create_instance")
        while True:
            cls, status = self.p.instance_state()
            if cls == OK and status == "RUNNABLE":
                break
            if self.now() >= L.LIMITS["provisioned"]:
                raise Halt(L.CLEAN, ["not provisioned in time"])
            if cls == OK and status == "FAILED":
                raise Halt(L.CLEAN, ["the instance failed"])
            self.p.sleep(READ_AGAIN_S)
            self.tick()
        self.instance = True
        plan = L.schedule(self.now())
        self.note("plan", plan=plan)
        if not plan["fits"]:
            raise Halt(L.CLEAN, [plan["reason"] or "the cases do not fit"])
        end = self.p.time() + WAL_SAMPLE_MAX_S
        while self.sampled_at is None and self.p.time() < end:  # the guard needs one sample before any case
            self.sample()
            if self.sampled_at is None:
                self.p.sleep(READ_AGAIN_S)

    def c03(self) -> str:
        """Three ways to create the CDC user. A role that could not be read, or a denial without its reason, is not measured: neither good nor bad."""
        self.start("C03", L.C03)
        results, variants, unread = {}, {}, {}
        for v in ("A", "B", "C"):
            self.tick()
            cls = self.p.create_role(v)
            attributes = memberships = None
            if cls == E.OK:
                cls, attributes = self.p.role_attributes(v)
            if cls == E.OK:
                cls, memberships = self.p.role_memberships(v)
            denied = {op: self.p.denied(v, op) for op in P.DENIED_OPERATIONS} if cls == E.OK else {}
            lost = [op for op, c in denied.items() if c not in (E.OK, E.SQL_PERMISSION_DENIED)]
            if cls != E.OK or lost:
                unread[v] = cls if cls != E.OK else "no clear answer: " + ", ".join(lost)
                continue
            results[v] = P.evaluate_role(attributes, memberships, {op: {"ok": c == E.OK, "sqlstate": "42501" if c != E.OK else None}
                                                                   for op, c in denied.items()})
            variants[v] = {**results[v], "attributes": attributes}
        neg = self.p.denied("negative", "create_slot")
        comparison = P.compare_variants(results)
        if comparison["c03"] != "passed" and unread:
            comparison["c03"] = "not_measured"
        if neg == E.OK:
            comparison["c03"] = "failed"          # a user without REPLICATION made a slot: the check itself proves nothing
            self.p.drop_slot("pdr_s02b_neg", "postgres")
        elif neg != E.SQL_PERMISSION_DENIED and comparison["c03"] == "passed":
            comparison["c03"] = "not_measured"
        self.cases["C03"] = {"outcome": comparison["c03"], "comparison": comparison, "variants": variants, "not_measured": unread, "negative": neg}
        self.note("result", step="C03", outcome=comparison["c03"], recommended=comparison["recommended"])
        if comparison["c03"] != "passed":
            raise Halt(L.STOP_NEW, ["no user with only the needed rights: the other cases have nobody to run as"])
        return comparison["recommended"]

    def wal(self, variant: str) -> None:
        """The writer runs with one slot that nobody reads, and always gets a confirmed stop."""
        plan = L.schedule(max(0.0, self.now() - L.C03))  # planned again from the real time: C03 may have been shorter, or longer
        if not plan["fits"]:
            raise Halt(L.STOP_NEW, ["no time for the WAL rate and for two rounds of C12"])
        length = next(b - a for name, a, b in plan["steps"] if name == "WAL")
        self.start("WAL", length)
        if self.p.create_slot(variant, SLOT) != E.OK:
            raise Halt(L.STOP_NEW, ["the slot could not be created"])
        begin, halt = self.p.time(), None
        app = self.p.start_writer()
        end = begin + (length - 1) * 60           # one minute for the last sample and the calls
        try:
            while self.p.time() < end:
                self.tick()
                self.p.sleep(SAMPLE_S)
        except Halt as h:
            halt = h
        self.writer_range = (begin - self.t0, self.p.time() - self.t0)
        rate = W.growth_rate([s for s in self.samples if s.t >= self.writer_range[0]], W.Thresholds())
        window = rate.get("window_s", [0, 0])
        good = rate["status"] == "observed" and window[1] - window[0] >= 600
        self.cases["C10b"] = {"outcome": "observed" if good else "not_measured", "rate": rate}
        self.note("result", step="C10b", outcome=self.cases["C10b"]["outcome"])
        self.stop_writer(app)
        if halt:
            raise halt
        self.tick()

    def stop_writer(self, app: str) -> None:
        """Asks, then confirms with three independent signs. Never longer than the cleanup can wait."""
        t, seen, self.writer = self.p.time(), [], "pending"
        self.note("intent", op="stop_writer")
        self.p.stop_writer()
        left = (L.LIMITS["cleanup"] - self.now()) * 60
        while True:
            exited = self.p.writer_exited()
            cls, rows = self.p.activity()
            wcls, row = self.p.wal()
            seen.append(SC.Observation(t=self.p.time() - t, client_exited=exited, activity_ok=cls == E.OK, activity=rows or [],
                                       retained_bytes=sum(x["retained_bytes"] for x in row["slots"]) if wcls == E.OK else None,
                                       sample_age_s=0.0 if wcls == E.OK else None))
            got = SC.assess(seen, app, None, time_left_s=left, cleanup_need_s=0.0)
            if got["status"] != "pending":
                break
            self.p.sleep(SAMPLE_S)
        self.writer = got["status"] if got["status"] in ("confirmed", "growing_without_writer") else "unconfirmed"
        reads = [o for o in seen if o.activity_ok]
        bad = not seen[-1].client_exited or (reads and any(SC.writer_matches(r, app) for r in reads[-1].activity)) or self.writer == "growing_without_writer"
        # "failed" needs a sign that it goes on; without readings it is not known. The campaign ends in both cases
        self.cases["stop"] = {"outcome": "passed" if self.writer == "confirmed" else "failed" if bad else "not_measured", "status": self.writer, "after_s": seen[-1].t,
                              "residual_retained_bytes": got.get("residual_retained_bytes")}
        self.note("result", step="stop", outcome=self.writer)

    def c13(self, variant: str) -> None:
        self.start("C13", L.C13)
        got = slots.run(self.p.connect, self.p.list_slots, lambda name, who: self.p.drop_slot(name, "postgres" if who == "postgres" else variant),
                        self.p.walsenders, [SLOT], owner=f"variant {variant}")
        self.cases["C13"] = got
        self.note("result", step="C13", outcome=got["outcome"])
        if got.get("left") != []:
            raise Halt(L.STOP_NEW, ["a slot is left, or was not read: access is not taken away while its owner may still have to remove it"])

    def c12_sql(self, variant: str) -> None:
        self.start("C12 SQL", L.C12_SQL)
        session = self.p.open_session(variant)
        got = self.p.no_replication(variant)
        new, old = (self.p.replication_call(variant, "new"), self.p.replication_call(variant, "existing")) if got == session == E.OK else (got, session)
        if got != E.OK or session != E.OK:
            outcome = "not_measured"
        elif new == old == E.SQL_PERMISSION_DENIED:
            outcome = "passed"
        else:
            outcome = "failed" if E.OK in (new, old) else "not_measured"
        cls, rows = self.p.list_slots()           # a call that was wrongly accepted leaves a slot, and a slot keeps WAL
        for r in rows if cls == E.OK else []:
            self.p.drop_slot(r["slot_name"], "postgres")
        self.cases["C12-sql"] = {"outcome": outcome, "finding": f"after NOREPLICATION: new session {new}, existing session {old}"}
        self.note("result", step="C12 SQL", outcome=outcome)

    def c12(self, variant: str) -> None:
        """Two complete rounds at least; a third only with a margin. A round cut by a limit, or by a failure of the network, does not count."""
        rounds: list[dict] = []
        self.cases["C12-connector"] = {"rounds": rounds, "complete": 0, "outcome": "not_measured"}
        n = 0
        while True:
            n += 1
            if n > 3 or (n == 3 and not L.third_round(self.now() - L.C12_REGRANT)):  # the access is already back here
                break
            self.start(f"C12 round {n}", L.C12_ROUND)
            begin, stop = self.p.time(), []

            def go_on() -> bool:
                try:
                    self.tick()
                except Halt as h:
                    stop.append(h)
                return not stop

            def revoke() -> bool:
                self.note("intent", op="revoke_client", round=n)
                got = self.p.call("revoke_client")
                self.note("answer", op="revoke_client", answer=got)
                if got == REFUSED:
                    self.flags["permission_refused"] = True
                return got == OK                  # without a clear answer the moment is not known: nothing to measure from

            trace = R.run(lambda name: self.p.probe(name, variant), revoke, self.p.time, self.p.sleep, self.params, go_on)
            got = R.evaluate(trace, self.params)
            took = self.p.time() - begin
            fresh = [s for s in trace.samples if s.probe == "fresh_proxy_new_connection"]
            if got["result"] == "measured":       # the denial came after the last accepted connection: the true moment is between the two
                got["denied_between_s"] = [max((s.t for s in fresh if s.cls == E.OK and s.t < got["denial_after_s"]), default=0.0),
                                           got["denial_after_s"]]
            got.update(round=n, start_min=round(begin / 60 - self.t0 / 60, 2), took_s=round(took, 1))
            complete = got["result"] in ("measured", "not_observed_within_timeout") and self.now() <= L.LIMITS["cases_end"]
            got["complete"] = complete
            rounds.append(got)
            c = self.cases["C12-connector"]
            c["complete"] = sum(r["complete"] for r in rounds)
            c["outcome"] = "observed" if L.c12_valid(c["complete"]) else "partial" if c["complete"] else "not_measured"
            self.note("result", step=f"C12 round {n}", outcome=got["result"], complete=complete, took_s=got["took_s"])
            if stop:
                raise stop[0]
            if n == 3 or (n == 2 and not L.third_round(self.now())):
                break
            self.start("access back", L.C12_REGRANT)
            self.write("grant_client")
            end = self.p.time() + L.C12_REGRANT * 60
            back = 0
            while back < self.params.gate_successes and self.p.time() < end:
                self.tick()
                back = back + 1 if self.p.probe("fresh_proxy_new_connection", variant) == E.OK else 0
                self.p.sleep(self.params.interval_s)
            if back < self.params.gate_successes:
                if L.c12_valid(c["complete"]):
                    break                         # the third round is optional
                raise Halt(L.STOP_NEW, ["the access did not come back: another round would measure nothing"])

    # -- whatever happened ------------------------------------------------------------------------------------------------------------------------
    def cleanup(self) -> dict:
        """Asks up to three times, then waits for the watcher, which goes on alone. Done only with its mark: the project read as being deleted."""
        out = {"started_min": round(self.now(), 2), "answers": [], "confirmed": False, "by": None}
        if not self.asked:
            return {**out, "confirmed": True, "by": "nothing was asked of the cloud", "finished_min": out["started_min"]}
        self.p.stop_writer()
        for n in range(CLEANUP_TRIES):
            self.note("intent", op="cleanup", attempt=n + 1)
            rc = self.p.cleanup()
            out["answers"].append(rc)
            self.note("answer", op="cleanup", answer=rc)
            if rc == 0 and self.p.cleanup_done():
                out.update(confirmed=True, by="driver")
                break
            if rc in (2, 3):
                break                             # refused: something is not as expected, and a person has to look
            self.p.sleep(CLEANUP_AGAIN_S)
        while not out["confirmed"] and self.now() < L.LIMITS["retries_end"]:
            if self.p.cleanup_done():
                out.update(confirmed=True, by="driver or watcher")
                break
            self.p.sleep(CLEANUP_AGAIN_S)
        out["finished_min"] = round(self.now(), 2)
        self.note("cleanup", **{k: out[k] for k in ("confirmed", "by")})
        return out

    def run(self) -> dict:
        earlier = self.j.lines()
        self.t0 = self.p.watcher_t0()
        fresh = self.t0 is not None and 0 <= self.p.time() - self.t0 <= 60
        if self.t0 is None:
            self.t0 = self.p.time()
        try:
            if earlier:
                self.asked = True
                self.note("started again")
                raise Halt(L.CLEAN, ["an earlier run left a journal: cleanup only"])
            self.note("T0")
            if not fresh:
                raise Halt(L.CLEAN, ["no watcher, or one that started long before"])
            self.prepare()
            self.provision()
            variant = self.c03()
            self.wal(variant)
            self.c13(variant)
            self.c12_sql(variant)
            self.c12(variant)
        except Halt as h:
            self.halt = h
        except (Exception, KeyboardInterrupt) as e:  # a defect of the driver must not keep an instance alive
            self.halt = Halt(L.CLEAN, [f"unexpected: {type(e).__name__}"])
        if self.halt:
            self.note("halt", action=self.halt.action, reasons=self.halt.reasons)
        try:
            clean = self.cleanup()
        except (Exception, KeyboardInterrupt) as e:
            clean = {"confirmed": False, "by": None, "answers": [type(e).__name__], "started_min": None, "finished_min": round(self.now(), 2)}
        try:
            audit = {"audit_status": "nothing-created", "open": []} if not self.asked else self.p.audit() if clean["confirmed"] else {"audit_status": "audit-incomplete", "open": ["cleanup not confirmed"]}
        except Exception as e:
            audit = {"audit_status": "audit-incomplete", "open": [type(e).__name__]}
        return self.report(clean, audit)

    # -- the result -------------------------------------------------------------------------------------------------------------------------------
    def report(self, clean: dict, audit: dict) -> dict:
        want = {"C03": "passed", "C10b": "observed", "stop": "passed", "C13": "passed", "C12-sql": "passed", "C12-connector": "observed"}
        got = {k: self.cases.get(k, {}).get("outcome", "not_measured") for k in want}
        if audit["audit_status"] == "audit-failed" or "failed" in got.values():
            verdict = "failed"
        elif got == want and not self.halt and clean["confirmed"] and clean["finished_min"] <= L.LIMITS["window"] and audit["audit_status"] == "audit-complete":
            verdict = "complete"
        else:
            verdict = "partial"
        return {"schema": "pdr.s02b.driver/1", "evidence": "simulated", "operational_evidence": False, "verdict": verdict, "cases": got,
                "halt": {"action": self.halt.action, "reasons": self.halt.reasons} if self.halt else None, "cleanup": clean, "audit": audit,
                "owner_must_act": not clean["confirmed"] or audit["audit_status"] == "audit-failed", "creations": self.creations,
                "journal_written": self.journal_ok, "cost_estimate_usd": round(self.cost(), 4), "details": self.cases, "events": self.events}

    def document(self, report: dict, commit: str) -> dict:
        """The Common Evidence Contract document, by the module prepared before. Its mode is written here, never received."""
        def at(minute):
            return self.when(minute).strftime("%Y-%m-%dT%H:%M:%SZ")
        c, clean = self.cases, report["cleanup"]
        rounds = c.get("C12-connector", {}).get("rounds", [])
        first = self.samples[0].t if self.samples else 0
        run = {"mode": "simulated", "commit": commit, "checkpoints": {},
               "experiment": {"id": "S-02B-SIM-DRIVER", "authorization": "not authorized (offline rehearsal; G-14 pending)",
                              "summary": f"rehearsal of the driver with simulated dependencies: {report['verdict']}",
                              "window": {"start": at(0), "end": at(self.now())}},
               "events": [{"at": at(e["t"] / 60), "name": " ".join(str(e[k]) for k in ("event", "step", "op") if k in e)} for e in self.events
                          if e["event"] in ("T0", "start", "result", "halt", "cleanup")],
               "wal": {"interval_s": SAMPLE_S, "samples": [{"t": s.t - first, "retained_bytes": W.retained_total(s)} for s in self.samples],
                       "rate": c.get("C10b", {}).get("rate"), "last_assessment": self.assessment} if self.samples and "C10b" in c else None,
               "c13": c.get("C13"),
               # rounds that do not count are not shown as a result of the case
               "c12": {"sql_attribute": c.get("C12-sql"), "connector": rounds if c.get("C12-connector", {}).get("outcome") == "observed" else [],
                       "distribution": R.distribution([r for r in rounds if r["complete"]])},
               "failures": [{"id": "S02B-SIM-HALT", "description": "simulated: " + "; ".join(report["halt"]["reasons"]), "status": "simulated",
                             "recovery": "no new case; cleanup", "evidence": "simulated"}] if report["halt"] else [],
               "cleanup": {"verified_by": "simulated: " + report["audit"]["audit_status"], "started_at": at(clean["started_min"]),
                           "finished_at": at(clean["finished_min"])} if clean["confirmed"] else None,
               "costs": {"estimate_usd": report["cost_estimate_usd"]},
               "sources": [{"path": "tools/s02b/driver.py", "sha256": "0" * 64, "note": "rehearsal; digest not meaningful"}],
               "limitations": ["the dependencies are invented: this shows what the driver decides, not how Cloud SQL, IAM or Cloud Scheduler behave"]}
        if "C03" in c and c["C03"]["variants"]:
            run["privileges"] = {"variants": c["C03"]["variants"], "comparison": c["C03"]["comparison"]}
        return evidence.build(run)

"""Independent watchdog decision logic (ADR 0003, 0008; doc 11 §2; backlog 0.2-10). Dry-run only.

Cloud Scheduler in the control project starts the `pdr-watchdog` job hourly; this module decides.
It selects **billable** resources of the **campaign project** only, by two rules:

Rule 1 (registry): a registry entry `active` whose `expires_at` plus the grace has passed; the
resource's labels name that deployment; the resource is in the entry's project and region; the
lease is free, released, or expired with a holder proven inactive; and no activity was observed in
the last `quiet_s` seconds.

Rule 2 (hard age cap): a billable resource older than `hard_max_age_h` is selected **whatever its
labels or registry entry say**: both are writable by the deploy identity (no organization, ADR
0010), so a forged registry or label cannot keep a resource alive past the cap. An active,
unexpired lease holder only delays the action.

Never selected: anything in the control project; non-billable kinds; resources already being
deleted; a resource whose age is unknown or in the future (reported, not acted on).

Modes: `dry-run` (default; every value but "act") and `act`, which also needs an authorization
record (gate G-11, not granted). In v0.2.0 the actor is never called: `decide` returns decisions.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field

from . import lease as leases
from .inventory import BILLABLE, COST_PRIORITY, Resource

DEFAULT_HARD_MAX_AGE_H = 6  # same default as the guardrails root; cost scenario c1_age_cap_path
DEFAULT_GRACE_S = 2 * 3600  # doc 10 §2: TTL plus a 2-hour grace before acting on evidence holders
DEFAULT_QUIET_S = 30 * 60
MAX_ACTIONS = 10  # per batch: bounds the blast radius of a wrong decision (doc 11 §2)
MAX_BATCHES = 3  # batches per execution, each re-listing the inventory and deciding again
RUN_BUDGET_S = 480  # stop starting batches after 8 of the job's 10 minutes
LEASE_DEFERRAL_H = 1  # how long past the cap a held *cleanup* lease may defer rule 2
DEFERRING_KINDS = ("cleanup",)  # fifth brief §4.1: a campaign's own lease never defers its cap


@dataclass(frozen=True)
class Config:
    control_project: str
    campaign_project: str
    region: str = "us-central1"
    hard_max_age_h: float = DEFAULT_HARD_MAX_AGE_H
    # Per-campaign caps (A-06: C1 ≤ 5 h), keyed by the `pdr_campaign` label. Labels can be forged
    # or missing, so the choice fails toward the shorter cap: a resource whose label is not a key
    # gets the strictest configured cap; a key never extends beyond the global cap.
    campaign_max_age_h: tuple[tuple[str, float], ...] = ()
    grace_s: int = DEFAULT_GRACE_S
    quiet_s: int = DEFAULT_QUIET_S
    mode: str = "dry-run"
    act_authorization: str | None = None  # record of gate G-11; required for mode "act"

    def __post_init__(self):
        if self.control_project == self.campaign_project:
            raise ValueError("control and campaign projects must differ")
        if not 1 <= self.hard_max_age_h <= 24:
            raise ValueError("hard_max_age_h must be between 1 and 24 (same bound as Terraform)")
        for name, cap in self.campaign_max_age_h:
            if not 1 <= cap <= self.hard_max_age_h:
                raise ValueError(f"campaign cap {name}: between 1 h and the global cap")

    @classmethod
    def from_env(cls, env: dict[str, str], control_project: str) -> "Config":
        """The contract of the watchdog Terraform module (env names in modules/watchdog)."""
        import json as _json
        caps = _json.loads(env.get("PDR_CAMPAIGN_MAX_AGE_H") or "{}")
        if not isinstance(caps, dict):
            raise ValueError("PDR_CAMPAIGN_MAX_AGE_H must be a JSON object")
        return cls(control_project, env["PDR_CAMPAIGN_PROJECT"], region=env.get("PDR_REGION", "us-central1"),
                   hard_max_age_h=float(env.get("PDR_HARD_MAX_AGE_H", DEFAULT_HARD_MAX_AGE_H)),
                   campaign_max_age_h=tuple(sorted((str(k), float(v)) for k, v in caps.items())),
                   mode=env.get("PDR_WATCHDOG_MODE", "dry-run"),
                   act_authorization=env.get("PDR_WATCHDOG_AUTHORIZATION") or None)

    def cap_for(self, labels: dict[str, str]) -> float:
        caps = dict(self.campaign_max_age_h)
        if not caps:
            return self.hard_max_age_h
        return min(self.hard_max_age_h, caps.get(labels.get("pdr_campaign", ""), min(caps.values())))

    @property
    def acting(self) -> bool:
        return self.mode == "act" and bool(self.act_authorization)


@dataclass
class Decision:
    key: str
    rule: str  # "registry", "age-cap"
    action: str  # "select", "delay"
    reason: str


@dataclass
class Report:
    mode: str
    now: str
    decisions: list[Decision] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    more_pending: bool = False  # selections deferred by the per-batch bound
    batches: int = 0
    acted: list[str] = field(default_factory=list)  # delete requests accepted (async: not yet gone)
    failed: dict[str, str] = field(default_factory=dict)  # key -> last error; retried next batch/run

    def selected(self) -> list[str]:
        return [d.key for d in self.decisions if d.action == "select"]


def _lease_state(record: dict | None, now: dt.datetime, holder_inactive: Callable[[dict], bool | None]) -> str:
    """'free' (no lease, released, or expired with an inactive holder), 'held' or 'unknown'."""

    if record is None or record.get("status") == "released":
        return "free"
    if not leases.expired(record, now):
        return "held"
    if leases.proven_inactive_by_runtime(record, now) or holder_inactive(record) is True:
        return "free"
    return "unknown"


def decide(resources: list[Resource], registry: dict[str, dict], lease_records: dict[str, dict | None],
           activity: Callable[[Resource], float | None], cfg: Config, now: dt.datetime,
           holder_inactive: Callable[[dict], bool | None] = lambda r: None) -> Report:
    """`registry`: deployment id -> registry document; `lease_records`: deployment id -> lease
    record from `lease.effective_record` (None: never had a lease; a deleted lease is judged from
    its last version); `activity(r)`: epoch of the last observed activity, or None."""

    rep = Report(cfg.mode if cfg.acting else "dry-run", now.astimezone(dt.UTC).isoformat(timespec="seconds"))
    if cfg.mode == "act" and not cfg.acting:
        rep.warnings.append("mode act without an authorization record: running as dry-run")
    t = now.timestamp()
    for r in sorted(resources, key=lambda x: x.key):
        if r.project == cfg.control_project:
            rep.skipped[r.key] = "control project"
            continue
        if r.project != cfg.campaign_project:
            rep.skipped[r.key] = "not the campaign project"
            continue
        if r.kind not in BILLABLE:
            rep.skipped[r.key] = "not billable"
            continue
        if r.gone:
            rep.skipped[r.key] = "already being deleted"
            continue
        dep = r.deployment()
        lease_rec = lease_records.get(dep) if dep else None
        lease_state = _lease_state(lease_rec, now, holder_inactive)
        lease_kind = ((lease_rec or {}).get("holder") or {}).get("kind")

        # Rule 2: hard age cap, independent of labels and registry.
        if r.created_at is None or r.created_at > t + leases.SKEW_S:
            rep.warnings.append(f"{r.key}: creation time unknown or in the future; age cap not applicable")
        elif t - r.created_at > (cap := cfg.cap_for(r.label)) * 3600:
            age_h = (t - r.created_at) / 3600
            if lease_state == "held" and lease_kind in DEFERRING_KINDS and age_h <= cap + LEASE_DEFERRAL_H:
                # only a cleanup in progress may finish (bounded); priced in the cap study
                rep.decisions.append(Decision(r.key, "age-cap", "delay", f"age {age_h:.1f} h; {lease_kind} lease held"))
            elif lease_state == "held" and lease_kind not in DEFERRING_KINDS:
                # The cap is the campaign's own deadline: its lease (renewed by a live or hung
                # campaign) never extends it (fifth brief §4.1). New activities stopped at T1.
                rep.decisions.append(Decision(r.key, "age-cap", "select",
                                              f"age {age_h:.1f} h > {cap:g} h; {lease_kind} lease held: never defers the cap"))
            elif lease_state == "held":
                # A held lease defers the cap once (a cleanup may be finishing); a lease still held
                # past cap + LEASE_DEFERRAL_H cannot block shutdown for ever (fourth brief §7).
                rep.decisions.append(Decision(r.key, "age-cap", "select",
                                              f"age {age_h:.1f} h > {cap:g} h + {LEASE_DEFERRAL_H:g} h; lease still held: not deferred again"))
            else:
                rep.decisions.append(Decision(r.key, "age-cap", "select", f"age {age_h:.1f} h > {cap:g} h"))
            continue

        # Rule 1: registry, labels, location, lease and inactivity must all agree.
        entry = registry.get(dep) if dep else None
        if not dep or not entry:
            rep.skipped[r.key] = "no registry entry for its labels (age cap only)"
            continue
        why = []
        if entry.get("deployment_id") != dep:
            why.append("registry entry names another deployment")
        if entry.get("status") != "active":
            why.append(f"registry status {entry.get('status')!r}")
        if entry.get("campaign_project") != r.project or entry.get("region") != cfg.region or \
                r.region not in (cfg.region, "global"):
            why.append("project or region disagree with the registry")
        expires = entry.get("expires_at")
        if not isinstance(expires, int) or isinstance(expires, bool):
            why.append("registry expires_at invalid")
        elif t < expires + cfg.grace_s:
            why.append("not expired (TTL plus grace)")
        label_exp = r.label.get("pdr_expires_at")
        if label_exp != str(expires):
            why.append("label expiry disagrees with the registry")
        if why:
            rep.skipped[r.key] = "; ".join(why)
            continue
        last = activity(r)
        if lease_state != "free":
            rep.decisions.append(Decision(r.key, "registry", "delay", f"lease {lease_state}"))
        elif last is not None and t - last < cfg.quiet_s:
            rep.decisions.append(Decision(r.key, "registry", "delay", "recent activity"))
        else:
            rep.decisions.append(Decision(r.key, "registry", "select", "expired, labelled, lease free, quiet"))

    # Most expensive first, so the bound defers the cheapest resources, never a database.
    def priority(d: Decision) -> tuple[int, str]:
        kind = d.key.split("/", 1)[0]
        return (COST_PRIORITY.index(kind) if kind in COST_PRIORITY else len(COST_PRIORITY), d.key)

    chosen = sorted((d for d in rep.decisions if d.action == "select"), key=priority)
    for d in chosen[MAX_ACTIONS:]:
        d.action, d.reason = "delay", d.reason + f"; over the per-batch bound of {MAX_ACTIONS}"
        rep.more_pending = True
    rep.decisions.sort(key=lambda d: (d.action != "select", priority(d)))
    return rep


def run(resources, registry, lease_records, activity, cfg: Config, now: dt.datetime,
        actor: Callable[[Resource], None] | None = None, holder_inactive=lambda r: None,
        refresh: Callable[[], list[Resource]] | None = None,
        elapsed: Callable[[], float] = lambda: 0.0, exclusive=None) -> Report:
    """Decide, and act only in authorized act mode (gate G-11; reachable in simulation only).

    `exclusive`: the watchdog's own lease (kind "watchdog", runtime bound = the job timeout).
    Acting needs it: Cloud Scheduler retries a trigger whose response was lost, so two executions
    can overlap; the second finds the lease busy and only reports. Each delete is preceded by an
    intent write, a fencing write that stops the execution if the lease was lost. Without the
    lease nothing is deleted (fail closed).

    When a batch leaves selections pending, the next batch re-lists the inventory (`refresh`) and
    decides again from scratch, up to MAX_BATCHES and RUN_BUDGET_S; what remains goes to the next
    scheduled execution. A failed delete is recorded and does not stop the batch; the resource is
    decided again after the re-listing (bounded retries). Acting never widens the selection rules."""

    rep = decide(resources, registry, lease_records, activity, cfg, now, holder_inactive)
    rep.batches = 1
    if not (cfg.acting and actor is not None):
        return rep
    if exclusive is None:
        rep.warnings.append("act mode without the watchdog lease: nothing deleted")
        return rep
    try:
        exclusive.acquire()
    except leases.LeaseError as exc:
        rep.warnings.append(f"watchdog lease not acquired ({type(exc).__name__}): another execution may be running; nothing deleted")
        return rep
    acted: list[str] = []
    failed: dict[str, str] = {}
    try:
        while True:
            by_key = {r.key: r for r in resources}
            for key in rep.selected():
                exclusive.intent(f"delete {key}", min_remaining_s=60)  # LeaseLost/Unavailable stop the run
                try:
                    actor(by_key[key])
                    acted.append(key)
                    failed.pop(key, None)
                except Exception as exc:  # noqa: BLE001 - an API failure must not stop the batch
                    failed[key] = f"{type(exc).__name__}: {exc}"[:200]
            if not rep.more_pending and not (failed and refresh is not None) or refresh is None \
                    or rep.batches >= MAX_BATCHES or elapsed() >= RUN_BUDGET_S:
                break
            resources = refresh()
            batches = rep.batches
            rep = decide(resources, registry, lease_records, activity, cfg, now, holder_inactive)
            rep.batches = batches + 1
    except leases.LeaseError as exc:
        rep.warnings.append(f"watchdog lease lost during the batch ({type(exc).__name__}): stopped")
    else:
        exclusive.release("watchdog run done")
    rep.acted, rep.failed = acted, failed
    return rep

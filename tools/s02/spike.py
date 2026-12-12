#!/usr/bin/env python3
"""S-02 authenticated (A-11 §3; plan: doc 29 §1, doc 32 §5, doc 33 §3): Cloud SQL for PostgreSQL 16
logical decoding with wal2json, reached from this machine through the Cloud SQL Auth Proxy with an
impersonated identity. Run with the Python that has psycopg (PDR_S02_PYTHON, `-I` not required).

    spike.py init --account A --billing-account B   local state only (project id pdr-s02-xxxxxx)
    spike.py plan                                   every gcloud command and API request, nothing run
    spike.py preflight                              read-only checks
    spike.py provision                              project, APIs, identities, budget, instance, users
    spike.py cases                                  the battery (tools/s02/cases.py)
    spike.py inventory --label L                    what exists (instances, backups, operations, IAM)
    (cleanup: tools/s02/cleanup.sh; deadlines: tools/s02/deadline.sh)

Resources (all in one temporary project, nothing else): APIs; two keyless service accounts
(`pdr-s02-admin`: roles/cloudsql.admin; `pdr-s02-client`: roles/cloudsql.client), impersonation
grants for the owner; a BRL budget on the project; one instance `pdr-s02-pg` (POSTGRES_16,
ENTERPRISE, db-custom-1-3840, zonal, 10 GiB SSD, auto-increase off, backups off, PITR off,
`cloudsql.logical_decoding=on`, public IP with **no** authorized networks and connector
enforcement REQUIRED: only IAM-authorized connectors reach it, ssl ENCRYPTED_ONLY, deletion
protection off); one database and three users. No Compute Engine, Cloud Run, Artifact Registry,
VPC, NAT or private service access.

Deadlines (seconds from T0, the watcher's start; the 2 h window includes cleanup, A-11 §3.5):
  provisioning done by       1500 (25 min)   instance creation takes minutes [H]
  no new case after          4500 (75 min)
  planned cleanup start      4800 (80 min)
  watcher automatic cleanup  5400 (90 min)   if no cleanup marker
  planned end                6000 (100 min)
  window                     7200 (120 min)
  emergency end              9000 (150 min)  cleanup retries only; past the window is an incident

Secrets: access tokens in memory; database passwords generated here, sent to the Cloud SQL Admin
API in request bodies (never argv), kept in memory and in one pgpass file (mode 600) in the
isolated configuration directory, removed by cleanup. Every printed or persisted text goes
through `credential_guard`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from tools.security.credential_guard import Guard  # noqa: E402

HOME = Path.home()
GCLOUD = Path(os.environ.get("PDR_S02_GCLOUD", HOME / ".local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud"))
PROXY = Path(os.environ.get("PDR_S02_PROXY", HOME / ".local/opt/pdr-s02/cloud-sql-proxy"))
PROXY_SHA256 = "e7270ee200aa080fe75f435bc2ccea45b018b5a68c9540f4e8c4b312e767cf48"  # v2.28.2 linux.amd64 (release notes)
CONFIG = Path(os.environ.get("PDR_S02_CONFIG", HOME / ".config/pdr-s02-gcloud"))
STATE, JOURNAL, T0_FILE = CONFIG / "s02-state.json", CONFIG / "gcloud-journal.jsonl", CONFIG / "t0"
PGPASS = CONFIG / "pgpass"
EVIDENCE = REPO / "docs/evidence/v0.4.0/s02"
REGION = "us-central1"
INSTANCE = "pdr-s02-pg"
DATABASE = "payer_legacy"
PORT = 55433
PROJECT_RX = re.compile(r"^pdr-s02-[0-9a-f]{6}$")
FORBIDDEN = [re.compile(p) for p in (
    r"keys\s+create", r"hmac", r"--key-file", r"roles/owner", r"roles/editor", r"run\s+deploy", r"\bcompute\s",
    r"artifacts\s", r"--authorized-networks", r"--network=", r"--enable-point-in-time-recovery", r"(?<!no-)--backup\b",
    r"--backup-start-time", r"--root-password", r"--deletion-protection\b", r"--storage-auto-increase\b",
    r"--availability-type=REGIONAL", r"sql\s+instances\s+(clone|import|export)")]
SAS = {"admin": "pdr-s02-admin", "client": "pdr-s02-client"}
PROJECT_ROLES = {"admin": "roles/cloudsql.admin", "client": "roles/cloudsql.client"}
APIS = ["cloudbilling.googleapis.com", "billingbudgets.googleapis.com", "sqladmin.googleapis.com",
        "iam.googleapis.com", "iamcredentials.googleapis.com"]
DEADLINES = {"provision_by": 1500, "stop_new_tests": 4500, "cleanup_start": 4800, "watcher_cleanup": 5400,
             "planned_end": 6000, "window": 7200, "emergency_end": 9000}
BUDGET = "--budget-amount=2.50BRL"  # USD 0.50 at a low 5.0 BRL/USD [H]
USERS = ("postgres", "legacy", "pdr_norepl")  # postgres: cloudsqlsuperuser; legacy: upstream's owner + REPLICATION; norepl: negative control
LABELS = "pdr-spike=s02,purpose=cloudsql-cdc-spike,temporary=true"


def iso(t: dt.datetime | None = None) -> str:
    return (t or dt.datetime.now(dt.UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")


class Refused(RuntimeError):
    pass


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(st: dict) -> None:
    CONFIG.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=1, sort_keys=True))
    STATE.chmod(0o600)


def elapsed() -> float | None:
    return time.time() - float(T0_FILE.read_text()) if T0_FILE.exists() else None


def deadline_ok(what: str) -> None:
    e = elapsed()
    if e is None:
        raise Refused("no T0: start tools/s02/deadline.sh first")
    if e > DEADLINES[what]:
        raise Refused(f"past the {what} deadline (+{DEADLINES[what] // 60} min): cleanup instead")


def redactor(st: dict, guard: Guard | None = None):
    """Public evidence: no project id, number, account, billing account, SA e-mail, endpoint, secret."""
    reps = []
    for k, ph in (("project", "<s02-project>"), ("project_number", "<project-number>"), ("account", "<owner-account>"),
                  ("billing_account", "<billing-account>")):
        if st.get(k):
            reps.append((str(st[k]), ph))
    for ip in st.get("instance_ips", []):
        reps.append((ip, "<instance-ip>"))

    def red(text: str) -> str:
        for a, b in reps:
            text = text.replace(a, b)
        text = re.sub(r"[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com", "<service-account>", text)
        text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", text)
        return (guard or Guard()).redact(text)
    return red


class Gcloud:
    def __init__(self, st: dict, runner=subprocess.run, dry_run: bool = False):
        self.st, self.runner, self.dry_run, self.planned = st, runner, dry_run, []

    def env(self) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLOUDSDK_", "GOOGLE_", "GCLOUD_", "PG"))}
        env.update(CLOUDSDK_CONFIG=str(CONFIG), CLOUDSDK_CORE_DISABLE_PROMPTS="1",
                   CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1", CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="1")
        return env

    def check(self, args: list[str], project_scoped: bool) -> list[str]:
        p = self.st.get("project")
        if not p or not PROJECT_RX.match(p):
            raise Refused("no S-02 project in the local state (spike.py init)")
        line = " ".join(args)
        for rx in FORBIDDEN:
            if rx.search(line):
                raise Refused(f"forbidden pattern {rx.pattern!r}")
        if "--project" in args:
            raise Refused("use --project=<id>, never a separate argument")
        for a in args:
            m = re.match(r"--(?:billing-)?project=(.*)$", a)
            if m and m.group(1) != p:
                raise Refused("command names another project")
            for other in re.findall(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?=/|$|\")", a):
                if other != p:
                    raise Refused("command names another project")
            if a in self.st.get("existing_projects", []):
                raise Refused("command names an existing project")
            if not PROJECT_RX.match(a) and re.match(r"^pdr-[a-z0-9]+-[0-9a-f]{6}$", a):
                raise Refused("command names another spike project")
        if args[:2] == ["sql", "instances"] and len(args) > 3 and args[2] in ("create", "delete", "patch", "restart") \
                and args[3] != INSTANCE:
            raise Refused("only the S-02 instance may be created, changed or deleted")
        if args[:1] == ["projects"] and len(args) > 2 and not args[2].startswith("-") and args[2] != p:
            raise Refused("projects command on another project")
        return args + ([f"--project={p}"] if project_scoped and not any(a.startswith("--project=") for a in args) else [])

    def run(self, args: list[str], project_scoped: bool = True, check: bool = True, quiet_stdout: bool = False):
        full = self.check(list(args), project_scoped)
        red = redactor(self.st)
        shown = red(shlex.join(["gcloud", *full]))
        self.planned.append(shown)
        if self.dry_run:
            return subprocess.CompletedProcess(full, 0, "", "")
        t0 = time.monotonic()
        r = self.runner([str(GCLOUD), *full], env=self.env(), capture_output=True, text=True)
        entry = {"at": iso(), "cmd": shown, "rc": r.returncode, "s": round(time.monotonic() - t0, 2),
                 "stderr": red(r.stderr or "")[-600:]}
        if not quiet_stdout:
            entry["stdout"] = red(r.stdout or "")[-1500:]
        CONFIG.mkdir(parents=True, exist_ok=True)
        with open(JOURNAL, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
        print(f"[{entry['at']}] rc={r.returncode} {entry['s']:7.2f}s {shown}", flush=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"gcloud failed ({r.returncode}): {shown}\n{entry['stderr']}")
        return r

    def json(self, args: list[str], project_scoped: bool = True):
        return json.loads(self.run([*args, "--format=json"], project_scoped).stdout or "null")


def names(st: dict) -> dict:
    p = st["project"]
    return {"project": p, "instance": INSTANCE, "connection": f"{p}:{REGION}:{INSTANCE}",
            **{f"sa_{k}": f"{v}@{p}.iam.gserviceaccount.com" for k, v in SAS.items()}}


def instance_args(st: dict) -> list[str]:
    n = names(st)
    return ["sql", "instances", "create", INSTANCE, "--database-version=POSTGRES_16", "--edition=ENTERPRISE",
            "--tier=db-custom-1-3840", f"--region={REGION}", "--availability-type=ZONAL", "--storage-type=SSD",
            "--storage-size=10", "--no-storage-auto-increase", "--no-backup", "--no-deletion-protection",
            "--no-enable-data-cache", "--database-flags=cloudsql.logical_decoding=on",
            "--connector-enforcement=REQUIRED", "--ssl-mode=ENCRYPTED_ONLY", "--assign-ip",
            f"--impersonate-service-account={n['sa_admin']}", "--async"]
    # gcloud 595 `sql instances create` has no --labels (found in the run, 2026-12-12): the labels
    # are set through the Admin API (settings.userLabels) once the instance is RUNNABLE, and
    # checked before anything else runs; cleanup.sh requires them.


def provision_steps(st: dict) -> list[tuple[str, list[str], bool]]:
    n = names(st)
    steps = [
        ("project", ["projects", "create", n["project"], "--name=pdr s02 cloudsql cdc", "--no-enable-cloud-apis",
                     f"--labels={LABELS}"], False),
        ("billing-link", ["billing", "projects", "link", n["project"], f"--billing-account={st['billing_account']}"], False),
        ("apis", ["services", "enable", *APIS], True),
    ]
    for role, sa in SAS.items():
        steps.append((f"sa-{role}", ["iam", "service-accounts", "create", sa, f"--display-name=pdr s02 {role} (temporary, no key)"], True))
    for role in SAS:
        steps.append((f"bind-{role}", ["projects", "add-iam-policy-binding", n["project"],
                                       f"--member=serviceAccount:{n['sa_' + role]}", f"--role={PROJECT_ROLES[role]}",
                                       "--condition=None"], False))
        steps.append((f"impersonate-{role}", ["iam", "service-accounts", "add-iam-policy-binding", n[f"sa_{role}"],
                                              f"--member=user:{st['account']}", "--role=roles/iam.serviceAccountTokenCreator"], True))
    # the budget comes before the only resource that costs money, and its failure stops
    # provisioning there (fail closed; a budget alerts, it does not cap spend)
    steps.append(("budget", budget_args(st), False))
    steps.append(("instance", instance_args(st), True))
    return steps


def budget_args(st: dict) -> list[str]:
    return ["billing", "budgets", "create", f"--billing-account={st['billing_account']}", "--display-name=pdr-s02-spike",
            BUDGET, f"--filter-projects=projects/{st['project']}", "--threshold-rule=percent=0.5",
            "--threshold-rule=percent=0.9", "--threshold-rule=percent=1.0", f"--billing-project={st['project']}"]


def evidence_write(name: str, data, st: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True, default=str) + "\n"
    (EVIDENCE / name).write_text(redactor(st)(text))


# --- tokens, Admin API -----------------------------------------------------------------------------
class Tokens:
    def __init__(self, gc: Gcloud, st: dict, guard: Guard):
        self.gc, self.st, self.guard, self.cache = gc, st, guard, {}

    def get(self, identity: str) -> str:
        tok, at = self.cache.get(identity, (None, 0))
        if tok and time.time() - at < 1500:  # gcloud tokens live 3600 s; renewed well before
            return tok
        args = ["auth", "print-access-token"]
        if identity != "owner":
            args.append(f"--impersonate-service-account={names(self.st)['sa_' + identity]}")
        tok = self.gc.run(args, project_scoped=False, quiet_stdout=True).stdout.strip()
        self.guard.add(tok)
        self.cache[identity] = (tok, time.time())
        return tok


SQLADMIN = "https://sqladmin.googleapis.com/v1"


def api(tokens: Tokens, identity: str, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": f"Bearer {tokens.get(identity)}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def wait_op(tokens: Tokens, st: dict, op: dict, timeout_s: float = 1200) -> tuple[bool, float]:
    t0 = time.monotonic()
    name = op.get("name")
    while time.monotonic() - t0 < timeout_s:
        s, o = api(tokens, "admin", "GET", f"{SQLADMIN}/projects/{st['project']}/operations/{name}")
        if s == 200 and o.get("status") == "DONE":
            return not o.get("error"), round(time.monotonic() - t0, 1)
        time.sleep(5)
    return False, round(time.monotonic() - t0, 1)


def set_passwords(tokens: Tokens, st: dict, guard: Guard) -> dict:
    """Users and passwords through the Admin API (request bodies, never argv). Returns the
    passwords (memory) and writes the pgpass file (mode 600)."""
    base = f"{SQLADMIN}/projects/{st['project']}/instances/{INSTANCE}"
    pw = {u: secrets.token_urlsafe(24) for u in USERS}
    for p in pw.values():
        guard.add(p)
    out = {}
    s, _ = api(tokens, "admin", "POST", f"{base}/databases", {"name": DATABASE})
    out["database"] = s
    for u in USERS:
        if u == "postgres":
            s, op = api(tokens, "admin", "PUT", f"{base}/users?name=postgres", {"name": "postgres", "password": pw[u]})
        else:
            s, op = api(tokens, "admin", "POST", f"{base}/users", {"name": u, "password": pw[u]})
        ok = s == 200 and wait_op(tokens, st, op, 300)[0]
        out[u] = ok
    lines = [f"127.0.0.1:{PORT}:*:{u}:{pw[u]}" for u in USERS]
    PGPASS.write_text("\n".join(lines) + "\n")
    PGPASS.chmod(0o600)
    return out


# --- proxy -----------------------------------------------------------------------------------------
def proxy_env(st: dict) -> dict:
    """--gcloud-auth runs `gcloud` from PATH (found in the run): the pinned isolated SDK comes
    first, with the isolated configuration."""
    env = Gcloud(st).env()
    env["PATH"] = f"{GCLOUD.parent}:{env.get('PATH', '')}"
    return env


def start_proxy(st: dict) -> subprocess.Popen:
    import hashlib
    if hashlib.sha256(PROXY.read_bytes()).hexdigest() != PROXY_SHA256:
        raise Refused("Cloud SQL Auth Proxy binary does not match the pinned SHA-256")
    n = names(st)
    log = open(CONFIG / "proxy.log", "a")
    p = subprocess.Popen([str(PROXY), "--gcloud-auth", f"--impersonate-service-account={n['sa_client']}",
                          "--address=127.0.0.1", f"--port={PORT}", n["connection"]],
                         env=proxy_env(st), stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    (CONFIG / "proxy.pid").write_text(str(p.pid))
    return p


# --- commands --------------------------------------------------------------------------------------
def cmd_init(a) -> int:
    st = load_state()
    if st.get("project") and not a.force:
        print("state exists; --force replaces it before provisioning only")
        return 1
    st = {"project": f"pdr-s02-{secrets.token_hex(3)}", "billing_account": a.billing_account, "account": a.account,
          "initialized_at": iso(), "created_by": "tools/s02/spike.py (this campaign)", "phase": "initialized"}
    save_state(st)
    print(json.dumps({"initialized_at": st["initialized_at"], "phase": st["phase"]}))
    return 0


def cmd_plan(a) -> int:
    st = load_state()
    gc = Gcloud(st, dry_run=True)
    for _l, args, ps in provision_steps(st):
        gc.run(args, project_scoped=ps)
    print("\n".join(gc.planned))
    print(f"then: Admin API databases.insert {DATABASE}; users {', '.join(USERS)} (passwords in request bodies)")
    print(f"then: cloud-sql-proxy --gcloud-auth --impersonate-service-account=<client SA> 127.0.0.1:{PORT}")
    return 0


def cmd_preflight(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    out = {"at": iso(), "checks": [], "deadlines_s_from_t0": DEADLINES}

    def chk(name, ok, detail=""):
        out["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"{'OK ' if ok else 'NO '} {name} {detail}")

    import hashlib
    chk("isolated gcloud configuration", str(CONFIG) != str(HOME / ".config/gcloud"))
    acct = gc.run(["config", "get", "account"], project_scoped=False, check=False).stdout.strip()
    chk("authenticated account is the confirmed one", acct == st.get("account"), "<owner-account>" if acct else "none")
    chk("no default project", gc.run(["config", "get", "core/project"], project_scoped=False, check=False).stdout.strip() == "")
    bill = gc.run(["billing", "accounts", "describe", st["billing_account"], "--format=json"], project_scoped=False, check=False)
    info = json.loads(bill.stdout or "{}") if bill.returncode == 0 else {}
    chk("billing account open", info.get("open") is True)
    chk("billing currency BRL", info.get("currencyCode") == "BRL", info.get("currencyCode", "?"))
    plist = json.loads(gc.run(["projects", "list", "--format=json(projectId,lifecycleState,labels)"], project_scoped=False,
                              check=False).stdout or "[]")
    st["existing_projects"] = [p["projectId"] for p in plist]
    chk("existing projects recorded, never touched", True, f"{len(plist)} visible")
    chk("S-02 id unused", st["project"] not in st["existing_projects"])
    chk("earlier spike projects not restored",
        not any(re.match(r"^pdr-(g08|s01)-", p["projectId"]) and p.get("lifecycleState") == "ACTIVE" for p in plist))
    chk("no other S-02 project active", not any(p["projectId"].startswith("pdr-s02-") and p.get("lifecycleState") == "ACTIVE"
                                                 for p in plist))
    chk("proxy binary pinned", PROXY.exists() and hashlib.sha256(PROXY.read_bytes()).hexdigest() == PROXY_SHA256)
    try:
        import psycopg  # noqa: F401
        chk("psycopg available", True)
    except ImportError:
        chk("psycopg available", False)
    chk("local port free", subprocess.run(["ss", "-ltn", f"sport = :{PORT}"], capture_output=True, text=True).stdout.count("\n") <= 1)
    chk("deadline watcher running (T0 file)", T0_FILE.is_file())
    save_state(st)
    evidence_write("preflight.json", out, st)
    return 0 if all(c["ok"] for c in out["checks"]) else 1


def cmd_provision(a) -> int:
    st = load_state()
    deadline_ok("provision_by")
    if st.get("phase") not in ("initialized", "provisioning"):
        print(f"phase {st.get('phase')}: provision runs once")
        return 1
    if st["project"] in st.get("existing_projects", []):
        raise Refused("S-02 project id collides with an existing project")
    gc = Gcloud(st)
    st.setdefault("timeline", {})
    st["phase"] = "provisioning"
    save_state(st)
    done = set(st.get("done", []))
    for label, args, ps in provision_steps(st):
        if label in done:
            continue
        deadline_ok("provision_by")
        if label == "billing-link":
            info = gc.json(["projects", "describe", st["project"]], project_scoped=False)
            if (info.get("labels") or {}).get("pdr-spike") != "s02" or info.get("parent"):
                raise Refused("the project is not the one this campaign created (labels/parent)")
            st["project_number"] = info["projectNumber"]
        if label == "instance":
            wait_iam(gc, st)
            st["timeline"]["instance_requested_at"] = iso()
        gc.run(args, project_scoped=ps)
        if label == "project":
            st["timeline"]["project_created_at"] = iso()
        if label == "budget":
            st["budget"] = "created"
        done.add(label)
        st["done"] = sorted(done)
        save_state(st)
    # wait for RUNNABLE, then users (Admin API) and the proxy
    guard = Guard()
    tokens = Tokens(gc, st, guard)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 1500:
        deadline_ok("provision_by")
        s, inst = api(tokens, "admin", "GET", f"{SQLADMIN}/projects/{st['project']}/instances/{INSTANCE}")
        if s == 200 and inst.get("state") == "RUNNABLE":
            break
        time.sleep(15)
    else:
        raise RuntimeError("instance not RUNNABLE in time")
    st["timeline"]["instance_runnable_at"] = iso()
    labels = dict(kv.split("=", 1) for kv in LABELS.split(","))
    s, op = api(tokens, "admin", "PATCH", f"{SQLADMIN}/projects/{st['project']}/instances/{INSTANCE}",
                {"settings": {"userLabels": labels}})
    if s != 200 or not wait_op(tokens, st, op, 600)[0]:
        raise RuntimeError(f"instance labels not applied (HTTP {s}): cleanup must run")
    s, inst = api(tokens, "admin", "GET", f"{SQLADMIN}/projects/{st['project']}/instances/{INSTANCE}")
    if (inst.get("settings", {}).get("userLabels") or {}).get("pdr-spike") != "s02":
        raise RuntimeError("instance label pdr-spike=s02 missing after patch: cleanup must run")
    st["timeline"]["instance_labeled_at"] = iso()
    st["instance_ips"] = [ip.get("ipAddress") for ip in inst.get("ipAddresses", []) if ip.get("ipAddress")]
    st["instance_settings"] = {k: inst.get("settings", {}).get(k) for k in (
        "tier", "edition", "availabilityType", "dataDiskSizeGb", "dataDiskType", "storageAutoResize",
        "backupConfiguration", "databaseFlags", "connectorEnforcement", "deletionProtectionEnabled", "userLabels")} | {
        "ipConfiguration": {k: inst.get("settings", {}).get("ipConfiguration", {}).get(k)
                            for k in ("ipv4Enabled", "authorizedNetworks", "sslMode", "privateNetwork")},
        "databaseVersion": inst.get("databaseVersion")}
    st["users"] = set_passwords(tokens, st, guard)
    st["phase"] = "provisioned"
    st["timeline"]["provisioned_at"] = iso()
    save_state(st)
    evidence_write("instance-settings.json", st["instance_settings"], st)
    return 0


def wait_iam(gc: Gcloud, st: dict, limit_s: int = 300) -> None:
    """S-01 saw > 1 min IAM propagation: wait until both SAs can be impersonated."""
    t0 = time.monotonic()
    for role in SAS:
        while True:
            r = gc.run(["auth", "print-access-token", f"--impersonate-service-account={names(st)['sa_' + role]}"],
                       project_scoped=False, check=False, quiet_stdout=True)
            if r.returncode == 0:
                break
            if time.monotonic() - t0 > limit_s:
                raise RuntimeError("IAM propagation exceeded the limit")
            time.sleep(15)
    st.setdefault("timeline", {})["iam_propagated_s"] = round(time.monotonic() - t0, 1)


def cmd_inventory(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    inv = {"at": iso(), "label": a.label}
    d = gc.run(["projects", "describe", st["project"], "--format=json(lifecycleState,labels,parent)"], project_scoped=False, check=False)
    inv["project"] = json.loads(d.stdout) if d.returncode == 0 and d.stdout.strip() else {"visible": False}
    if inv["project"].get("lifecycleState") == "ACTIVE":
        r = gc.run(["sql", "instances", "list", "--format=json(name,state,databaseVersion,settings.userLabels)"], check=False)
        inv["sql_instances"] = json.loads(r.stdout or "[]") if r.returncode == 0 else {"listed": False, "rc": r.returncode}
        r = gc.run(["sql", "operations", "list", f"--instance={INSTANCE}", "--limit=20",
                    "--format=json(operationType,status,insertTime,endTime)"], check=False)
        inv["sql_operations"] = json.loads(r.stdout or "[]") if r.returncode == 0 else {"listed": False, "rc": r.returncode}
        r = gc.run(["sql", "backups", "list", f"--instance={INSTANCE}", "--format=json(id,status,type)"], check=False)
        inv["sql_backups"] = json.loads(r.stdout or "[]") if r.returncode == 0 else {"listed": False, "rc": r.returncode}
        inv["service_accounts"] = sorted(s["email"] for s in gc.json(["iam", "service-accounts", "list"]) or [])
        r = gc.run(["billing", "budgets", "list", f"--billing-account={st['billing_account']}",
                    "--filter=displayName=pdr-s02-spike", f"--billing-project={st['project']}",
                    "--format=json(name,displayName)"], project_scoped=False, check=False)
        inv["budgets"] = len(json.loads(r.stdout or "[]")) if r.returncode == 0 else {"listed": False, "rc": r.returncode}
        inv["keys_user_managed"] = {k: gc.json(["iam", "service-accounts", "keys", "list", f"--iam-account={names(st)['sa_' + k]}",
                                                "--managed-by=user"]) for k in SAS
                                    if names(st)["sa_" + k] in inv["service_accounts"]}
    else:
        # the budget's quota project is gone: the budget (if cleanup missed it) is checked by the
        # owner in the console, Billing > Budgets & alerts (doc 33 §8.6)
        inv["budgets"] = "not listable after project deletion: owner check"
    b = gc.run(["billing", "projects", "describe", st["project"], "--format=json(billingEnabled)"], project_scoped=False, check=False)
    inv["billing"] = json.loads(b.stdout) if b.returncode == 0 and b.stdout.strip() else {"visible": False}
    evidence_write(f"inventory-{a.label}.json", inv, st)
    print(redactor(st)(json.dumps(inv, indent=1))[:3000])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--account", required=True)
    i.add_argument("--billing-account", required=True)
    i.add_argument("--force", action="store_true")
    for c in ("plan", "preflight", "provision", "cases"):
        sub.add_parser(c)
    inv = sub.add_parser("inventory")
    inv.add_argument("--label", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "cases":
        from tools.s02 import cases
        return cases.cmd_cases(a)
    return {"init": cmd_init, "plan": cmd_plan, "preflight": cmd_preflight, "provision": cmd_provision,
            "inventory": cmd_inventory}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

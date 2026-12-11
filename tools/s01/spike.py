#!/usr/bin/env python3
"""S-01 authenticated (A-09 §5; plan: doc 19 S-01, doc 28): DuckDB 1.5.6 + DuckLake against real
Cloud Storage with short-lived impersonated tokens. DuckDB runs **locally**; the only GCP
resources are one temporary project, one bucket, three keyless service accounts, two custom roles,
impersonation grants and a spike budget.

    spike.py init --account A --billing-account B     local state only (project id pdr-s01-xxxxxx)
    spike.py plan                                     print every gcloud command, run nothing
    spike.py preflight                                read-only checks (account, billing, currency)
    spike.py provision                                create (refused past the provisioning deadline)
    spike.py cases                                    run the battery (refused past the stop-new-tests deadline)
    spike.py inventory --label L                      what exists
    (cleanup: tools/s01/cleanup.sh; deadlines: tools/s01/deadline.sh)

Deadlines (seconds from T0, the watcher's start; A-09 §5.4; the 2 h window includes provisioning,
tests and the planned cleanup):
  provisioning done by      1200 (20 min)   provision refuses later; cleanup instead
  tests run until           4800 (80 min)   no case starts later (stop new tests)
  planned cleanup start     5100 (85 min)
  planned cleanup done      6300 (105 min)  15 min margin to the 2 h window
  watcher automatic cleanup 5700 (95 min)   if the cleanup marker is absent
  emergency end             9000 (150 min)  watcher retries cleanup only (no tests: refused above)

Safety: isolated gcloud configuration, explicit --project on every command, refusal of any other
project, of key/HMAC/owner/editor patterns; tokens only in memory and on the client's stdin.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
HOME = Path.home()
GCLOUD = Path(os.environ.get("PDR_S01_GCLOUD", HOME / ".local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud"))
CONFIG = Path(os.environ.get("PDR_S01_CONFIG", HOME / ".config/pdr-s01-gcloud"))
STATE, JOURNAL, T0_FILE = CONFIG / "spike-state.json", CONFIG / "journal.jsonl", CONFIG / "t0"
EVIDENCE = REPO / "docs/evidence/v0.3.0/s01"
WORK = Path(os.environ.get("PDR_S01_WORK", HOME / ".cache/pdr-s01"))
REGION = "us-central1"
PROJECT_RX = re.compile(r"^pdr-s01-[0-9a-f]{6}$")
FORBIDDEN = [re.compile(p) for p in (r"keys\s+create", r"hmac", r"--key-file", r"roles/owner", r"roles/editor",
                                     r"run\s+deploy", r"sql\s+instances", r"compute\s", r"artifacts\s")]
SAS = {"writer": "pdr-s01-writer", "reader": "pdr-s01-reader", "denied": "pdr-s01-denied"}
ROLES = {
    "pdrS01Writer": ["storage.objects.create", "storage.objects.get", "storage.objects.list", "storage.objects.delete",
                     "storage.multipartUploads.create", "storage.multipartUploads.abort",
                     "storage.multipartUploads.list", "storage.multipartUploads.listParts"],
    "pdrS01Reader": ["storage.objects.get", "storage.objects.list"],
}
APIS = ["cloudbilling.googleapis.com", "billingbudgets.googleapis.com", "storage.googleapis.com",
        "iam.googleapis.com", "iamcredentials.googleapis.com"]
DEADLINES = {"provision_by": 1200, "stop_new_tests": 4800, "cleanup_start": 5100, "cleanup_done_planned": 6300,
             "watcher_cleanup": 5700, "emergency_end": 9000, "window": 7200}
BUDGET = "--budget-amount=2.50BRL"  # USD 0.50 at a low 5.0 BRL/USD [H]: alerts no later than the USD figure
SHORT_LIFETIME_S = 300
PY = os.environ.get("PDR_S01_PYTHON", "")


def iso(t: dt.datetime | None = None) -> str:
    return (t or dt.datetime.now(dt.UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")


def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.is_file() else {}


def save_state(st: dict) -> None:
    CONFIG.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG, 0o700)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(STATE)


def elapsed(t0_file: Path = T0_FILE) -> float | None:
    return time.time() - int(t0_file.read_text().strip()) if t0_file.is_file() else None


def deadline_ok(what: str, t0_file: Path = T0_FILE) -> None:
    e = elapsed(t0_file)
    if e is None:
        raise Refused("no T0: start tools/s01/deadline.sh first (it writes the T0 file)")
    if e > DEADLINES[what]:
        raise Refused(f"past the {what} deadline (T0+{DEADLINES[what] // 60} min): nothing new starts; cleanup")


class Refused(RuntimeError):
    pass


class Redactor:
    def __init__(self, st: dict):
        self.pairs = [(o, f"<existing-project-{i}>") for i, o in enumerate(st.get("existing_projects", []), 1)]
        for value, ph in ((st.get("account"), "<owner-account>"), (st.get("billing_account"), "<billing-account>"),
                          (st.get("project_number"), "<spike-project-number>")):
            if value:
                self.pairs.append((str(value), ph))
        p = st.get("project")
        if p:
            for role, name in SAS.items():
                self.pairs.append((f"{name}@{p}.iam.gserviceaccount.com", f"<{role}-sa>"))
            self.pairs.append((bucket_name(p), "<spike-bucket>"))
            self.pairs.append((p, "<spike-project>"))

    def __call__(self, text: str) -> str:
        for value, ph in self.pairs:
            text = text.replace(value, ph)
        from tools.security.sanitize import Sanitizer
        return Sanitizer().text(text)


def bucket_name(project: str) -> str:
    return f"pdr-s01-data-{project[-6:]}"


class Gcloud:
    def __init__(self, st: dict, runner=subprocess.run, dry_run: bool = False):
        self.st, self.runner, self.dry_run, self.planned = st, runner, dry_run, []

    def env(self) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLOUDSDK_", "GOOGLE_", "GCLOUD_"))}
        env.update(CLOUDSDK_CONFIG=str(CONFIG), CLOUDSDK_CORE_DISABLE_PROMPTS="1",
                   CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1", CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="1")
        return env

    def check(self, args: list[str], project_scoped: bool) -> list[str]:
        p = self.st.get("project")
        if not p or not PROJECT_RX.match(p):
            raise Refused("no S-01 project in the local state (spike.py init)")
        line = " ".join(args)
        for rx in FORBIDDEN:
            if rx.search(line):
                raise Refused(f"forbidden pattern {rx.pattern!r}")
        if "--project" in args:
            raise Refused("use --project=<id>, never a separate argument")
        for a in args:
            m = re.match(r"--(?:billing-)?project=(.*)$", a)
            if m and m.group(1) != p:
                raise Refused(f"command names another project: {m.group(1)!r}")
            for other in re.findall(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?=/|$|\")", a):
                if other != p:
                    raise Refused(f"command names another project: {other!r}")
            if a in self.st.get("existing_projects", []):
                raise Refused(f"command names an existing project: {a!r}")
            if PROJECT_RX.match(a) is None and re.match(r"^pdr-[a-z0-9]+-[0-9a-f]{6}$", a):
                raise Refused(f"command names another spike project: {a!r}")
        if args[:1] == ["projects"] and len(args) > 2 and not args[2].startswith("-") and args[2] != p:
            raise Refused(f"projects command on another project: {args[2]!r}")
        return args + ([f"--project={p}"] if project_scoped and not any(a.startswith("--project=") for a in args) else [])

    def run(self, args: list[str], project_scoped: bool = True, check: bool = True, quiet_stdout: bool = False):
        full = self.check(list(args), project_scoped)
        shown = Redactor(self.st)(shlex.join(["gcloud", *full]))
        self.planned.append(shown)
        if self.dry_run:
            return subprocess.CompletedProcess(full, 0, "", "")
        t0 = time.monotonic()
        r = self.runner([str(GCLOUD), *full], env=self.env(), capture_output=True, text=True)
        red = Redactor(self.st)
        entry = {"at": iso(), "cmd": shown, "rc": r.returncode, "s": round(time.monotonic() - t0, 2),
                 "stderr": red(r.stderr or "")[-600:]}
        if not quiet_stdout:
            entry["stdout"] = red(r.stdout or "")[-1500:]
        CONFIG.mkdir(parents=True, exist_ok=True)
        with open(JOURNAL, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
        print(f"[{entry['at']}] rc={r.returncode} {entry['s']:6.2f}s {shown}", flush=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"gcloud failed ({r.returncode}): {shown}\n{red(r.stderr or '')[-800:]}")
        return r

    def json(self, args: list[str], project_scoped: bool = True):
        return json.loads(self.run([*args, "--format=json"], project_scoped).stdout or "null")


def names(st: dict) -> dict:
    p = st["project"]
    return {"project": p, "bucket": bucket_name(p), **{f"sa_{k}": f"{v}@{p}.iam.gserviceaccount.com" for k, v in SAS.items()}}


LIFECYCLE = {"rule": [{"action": {"type": "AbortIncompleteMultipartUpload"}, "condition": {"age": 1}}]}


def provision_steps(st: dict) -> list[tuple[str, list[str], bool]]:
    n = names(st)
    b = n["bucket"]
    steps = [
        ("project", ["projects", "create", n["project"], "--name=pdr s01 duckdb gcs", "--no-enable-cloud-apis",
                     "--labels=pdr-spike=s01,purpose=duckdb-gcs-spike,temporary=true"], False),
        ("billing-link", ["billing", "projects", "link", n["project"], f"--billing-account={st['billing_account']}"], False),
        ("apis", ["services", "enable", *APIS], True),
        # soft delete off: a temporary lab bucket; deleted objects must not keep billing 7 days
        ("bucket", ["storage", "buckets", "create", f"gs://{b}", f"--location={REGION}", "--uniform-bucket-level-access",
                    "--public-access-prevention", "--soft-delete-duration=0", "--default-storage-class=STANDARD"], True),
        ("bucket-lifecycle", ["storage", "buckets", "update", f"gs://{b}", f"--lifecycle-file={CONFIG / 'lifecycle.json'}"], True),
    ]
    for role, sa in SAS.items():
        steps.append((f"sa-{role}", ["iam", "service-accounts", "create", sa, f"--display-name=pdr s01 {role} (temporary, no key)"], True))
    for role, perms in ROLES.items():
        steps.append((f"role-{role}", ["iam", "roles", "create", role, f"--title={role} (s01 spike)", "--stage=GA",
                                       f"--permissions={','.join(perms)}"], True))
    ref = lambda r: f"--role=projects/{n['project']}/roles/{r}"  # noqa: E731
    steps += [
        ("bind-writer", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_writer']}",
                         ref("pdrS01Writer"), "--condition=None"], True),
        ("bind-reader", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_reader']}",
                         ref("pdrS01Reader"), "--condition=None"], True),
    ]  # the denied SA gets no data role at all (negative case 22)
    for role in SAS:
        steps.append((f"impersonate-{role}", ["iam", "service-accounts", "add-iam-policy-binding", n[f"sa_{role}"],
                                              f"--member=user:{st['account']}", "--role=roles/iam.serviceAccountTokenCreator"], True))
    return steps


def budget_args(st: dict) -> list[str]:
    return ["billing", "budgets", "create", f"--billing-account={st['billing_account']}", "--display-name=pdr-s01-spike",
            BUDGET, f"--filter-projects=projects/{st['project']}", "--threshold-rule=percent=0.5",
            "--threshold-rule=percent=0.9", "--threshold-rule=percent=1.0", f"--billing-project={st['project']}"]


def evidence_write(name: str, data, st: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True) + "\n"
    (EVIDENCE / name).write_text(Redactor(st)(text))


# --- tokens and direct API calls ------------------------------------------------------------------
class Tokens:
    """Access tokens in memory only. `issue(identity, lifetime)` returns (name, value, issued_epoch)."""

    def __init__(self, gc: Gcloud, st: dict):
        self.gc, self.st, self.values, self.lock = gc, st, {}, threading.Lock()

    def issue(self, identity: str, lifetime: int | None = None) -> str:
        args = ["auth", "print-access-token"]
        if identity != "owner":
            args.append(f"--impersonate-service-account={names(self.st)['sa_' + identity]}")
            if lifetime:
                args.append(f"--lifetime={lifetime}")
        tok = self.gc.run(args, project_scoped=False, quiet_stdout=True).stdout.strip()
        with self.lock:
            name = f"{identity}-{len(self.values)}"
            self.values[name] = (tok, time.time(), lifetime or 3600)
        return name

    def value(self, name: str) -> str:
        return self.values[name][0]

    def expires(self, name: str) -> float:
        return self.values[name][1] + self.values[name][2]


def api(tokens: Tokens, tok: str, method: str, url: str, body: bytes | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers={"Authorization": f"Bearer {tokens.value(tok)}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def run_client(program: dict, tokens: Tokens) -> dict:
    """Runs tools/s01/client.py with the program on stdin (token values added here, never logged)."""
    prog = dict(program)
    prog["tokens"] = {n: tokens.value(n) for n in program.get("uses", [])}
    r = subprocess.run([PY, "-I", str(REPO / "tools/s01/client.py")], input=json.dumps(prog),
                       capture_output=True, text=True, timeout=1500)
    text = r.stdout + r.stderr
    leak = any(v[0] in text for v in tokens.values.values())
    try:
        res = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        res = {"error": "client output unusable", "stderr": "<withheld: token found>" if leak else r.stderr[-800:]}
    res["token_in_client_output"] = leak
    return res


# --- commands -------------------------------------------------------------------------------------
def cmd_init(a) -> int:
    st = load_state()
    if st.get("project") and not a.force:
        print(f"state exists (project {st['project']}); --force replaces it before provisioning only")
        return 1
    st = {"project": f"pdr-s01-{secrets.token_hex(3)}", "billing_account": a.billing_account, "account": a.account,
          "initialized_at": iso(), "created_by": "tools/s01/spike.py (this campaign)", "phase": "initialized"}
    save_state(st)
    (CONFIG / "lifecycle.json").write_text(json.dumps(LIFECYCLE))
    print(json.dumps({k: st[k] for k in ("project", "initialized_at", "phase")}))
    return 0


def cmd_plan(a) -> int:
    st = load_state()
    gc = Gcloud(st, dry_run=True)
    for _l, args, ps in provision_steps(st):
        gc.run(args, project_scoped=ps)
    gc.run(budget_args(st), project_scoped=False)
    print("\n".join(gc.planned))
    return 0


def cmd_preflight(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    out = {"at": iso(), "checks": [], "deadlines_s_from_t0": DEADLINES}

    def chk(name, ok, detail=""):
        out["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"{'OK ' if ok else 'NO '} {name} {detail}")

    chk("isolated gcloud configuration", str(CONFIG) != str(HOME / ".config/gcloud"))
    acct = gc.run(["config", "get", "account"], project_scoped=False, check=False).stdout.strip()
    chk("authenticated account is the confirmed one", acct == st.get("account"), "<owner-account>" if acct else "none")
    chk("no default project", gc.run(["config", "get", "core/project"], project_scoped=False, check=False).stdout.strip() == "")
    bill = gc.run(["billing", "accounts", "describe", st["billing_account"], "--format=json"], project_scoped=False, check=False)
    info = json.loads(bill.stdout or "{}") if bill.returncode == 0 else {}
    chk("billing account open", info.get("open") is True)
    chk("billing currency BRL (budget in BRL)", info.get("currencyCode") == "BRL", info.get("currencyCode", "?"))
    plist = json.loads(gc.run(["projects", "list", "--format=json(projectId,lifecycleState,labels)"], project_scoped=False,
                              check=False).stdout or "[]")
    st["existing_projects"] = [p["projectId"] for p in plist]
    chk("existing projects recorded, never touched", True, f"{len(plist)} visible")
    chk("S-01 id unused", st["project"] not in st["existing_projects"])
    chk("the G-08 project is not restored (stays DELETE_REQUESTED or gone)",
        not any(p["projectId"].startswith("pdr-g08-") and p.get("lifecycleState") == "ACTIVE" for p in plist))
    chk("DuckDB client Python configured", bool(PY) and Path(PY).exists(), "PDR_S01_PYTHON")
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
        raise Refused("S-01 project id collides with an existing project")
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
            if (info.get("labels") or {}).get("pdr-spike") != "s01" or info.get("parent"):
                raise Refused("the project is not the one this campaign created (labels/parent)")
            st["project_number"] = info["projectNumber"]
        gc.run(args, project_scoped=ps)
        if label == "project":
            st["timeline"]["project_created_at"] = iso()
        done.add(label)
        st["done"] = sorted(done)
        save_state(st)
    if "budget" not in done:
        r = gc.run(budget_args(st), project_scoped=False, check=False)
        st["budget"] = "created" if r.returncode == 0 else f"failed rc={r.returncode}"
        done.add("budget")
        st["done"] = sorted(done)
    st["phase"] = "provisioned"
    st["timeline"]["provisioned_at"] = iso()
    save_state(st)
    return 0


def cmd_inventory(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    n = names(st)
    inv = {"at": iso(), "label": a.label}
    d = gc.run(["projects", "describe", st["project"], "--format=json(lifecycleState,labels,parent)"], project_scoped=False, check=False)
    inv["project"] = json.loads(d.stdout) if d.returncode == 0 and d.stdout.strip() else {"visible": False}
    if inv["project"].get("lifecycleState") == "ACTIVE":
        inv["buckets"] = [b.get("name") for b in gc.json(["storage", "buckets", "list"]) or []]
        inv["service_accounts"] = sorted(s["email"] for s in gc.json(["iam", "service-accounts", "list"]) or [])
        inv["custom_roles"] = sorted(r["name"].rsplit("/", 1)[1] for r in gc.json(["iam", "roles", "list"]) or [])
        inv["keys_user_managed"] = {k: gc.json(["iam", "service-accounts", "keys", "list", f"--iam-account={n['sa_' + k]}",
                                                "--managed-by=user"]) for k in SAS}
    b = gc.run(["billing", "projects", "describe", st["project"], "--format=json(billingEnabled)"], project_scoped=False, check=False)
    inv["billing"] = json.loads(b.stdout) if b.returncode == 0 and b.stdout.strip() else {"visible": False}
    evidence_write(f"inventory-{a.label}.json", inv, st)
    print(json.dumps(Redactor(st)(json.dumps(inv)), indent=1)[:2000])
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--account", required=True)
    i.add_argument("--billing-account", required=True)
    i.add_argument("--force", action="store_true")
    sub.add_parser("plan")
    sub.add_parser("preflight")
    sub.add_parser("provision")
    c = sub.add_parser("cases")
    c.add_argument("--supplement", metavar="TAG", help="targeted supplement on the main run's data (exact expiry, killed multipart, orphans, negatives)")
    inv = sub.add_parser("inventory")
    inv.add_argument("--label", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "cases":
        from tools.s01 import cases
        return cases.cmd_cases(a)
    return {"init": cmd_init, "plan": cmd_plan, "preflight": cmd_preflight, "provision": cmd_provision,
            "inventory": cmd_inventory}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

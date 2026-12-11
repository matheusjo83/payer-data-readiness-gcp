#!/usr/bin/env python3
"""G-08 lease spike, GCS versus Firestore (doc 24; fifth brief A-08). Authenticated: every
subcommand except `plan` talks to Google Cloud and needs the owner's authorization recorded in
docs/05-approvals.md (A-08: G-04 and G-08 in the spike's scope only).

    spike.py init --billing-account <id>   # writes the local state (project id chosen here)
    spike.py plan                          # prints the sanitized command plan; no call
    spike.py preflight                     # read-only checks (account, billing, no existing project)
    spike.py provision                     # creates the spike's resources (doc 24 §8.3)
    spike.py cases [--only N,...]          # runs the cases of doc 24 §4
    spike.py audit                         # reads the audit entries of the cases (case 10)
    spike.py inventory                     # read-only inventory of the spike project
    (cleanup: tools/g08/cleanup.sh, independent of this file and of its state)

Safety rules (enforced in `Gcloud.run`, tested offline in tests/test_g08_spike.py):
- a dedicated gcloud configuration directory (CLOUDSDK_CONFIG), never the user's default one;
  GOOGLE_APPLICATION_CREDENTIALS, CLOUDSDK_CORE_PROJECT and similar variables are removed;
- every project-scoped command carries `--project=<spike project>` explicitly; a command naming
  any other project is refused before it runs; the spike project id must match `pdr-g08-[0-9a-f]{6}`
  and be recorded in the local state as created by this campaign;
- no command may create keys (service account keys, HMAC keys): refused by pattern;
- the local state and the raw journal live outside the repository (they hold the project id, the
  account and the billing account); the evidence written to the repository is sanitized.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import shlex
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlencode

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "lifecycle"))
sys.path.insert(0, str(REPO))

HOME = Path.home()
GCLOUD = Path(os.environ.get("PDR_G08_GCLOUD", HOME / ".local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud"))
CONFIG = Path(os.environ.get("PDR_G08_CONFIG", HOME / ".config/pdr-g08-gcloud"))
STATE = CONFIG / "spike-state.json"
JOURNAL = CONFIG / "journal.jsonl"
EVIDENCE = REPO / "docs/evidence/v0.3.0/g08"
REGION = "us-central1"
DATABASE = "pdr-g08-leases"
PROJECT_RX = re.compile(r"^pdr-g08-[0-9a-f]{6}$")
FORBIDDEN = [re.compile(p) for p in (r"keys\s+create", r"hmac", r"--key-file", r"roles/owner", r"roles/editor")]
SAS = {"holder": "pdr-g08-holder", "auditor": "pdr-g08-auditor"}
ROLES = {
    # GCS, bucket-level bindings
    "pdrG08Holder": ["storage.objects.create", "storage.objects.get", "storage.objects.delete"],  # cond leases/
    "pdrG08Genesis": ["storage.objects.create", "storage.objects.get"],  # cond lease-genesis/
    "pdrG08Lister": ["storage.objects.list"],  # listing is bucket-level: no object-name condition applies
    "pdrG08AuditorGcs": ["storage.objects.get", "storage.objects.list"],
    # Firestore, project-level bindings conditioned on the database name
    "pdrG08FsHolder": ["datastore.entities.create", "datastore.entities.update", "datastore.entities.get"],
    "pdrG08AuditorFs": ["datastore.entities.get", "datastore.entities.list"],
}
APIS = ["cloudbilling.googleapis.com", "billingbudgets.googleapis.com", "storage.googleapis.com",
        "firestore.googleapis.com", "iam.googleapis.com", "iamcredentials.googleapis.com", "logging.googleapis.com"]
LIMITS = {"active_max_s": 7200, "cleanup_start_s": 6300, "hard_stop_s": 9000}  # 2 h, 1 h 45, 2 h 30


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def iso(t: dt.datetime | None = None) -> str:
    return (t or now()).isoformat(timespec="seconds").replace("+00:00", "Z")


# --- state and sanitizing -------------------------------------------------------------------------
def load_state() -> dict:
    return json.loads(STATE.read_text()) if STATE.is_file() else {}


def save_state(st: dict) -> None:
    CONFIG.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(STATE)


class Redactor:
    """Replaces the spike's identifiers with fixed placeholders in everything written to the
    repository; the generic sanitizer (tools/security/sanitize.py) runs on top."""

    def __init__(self, st: dict):
        self.pairs = []
        p = st.get("project")
        for i, other in enumerate(st.get("existing_projects", []), 1):
            self.pairs.append((other, f"<existing-project-{i}>"))  # read by pre-flight only, never published
        for value, ph in ((st.get("account"), "<owner-account>"), (st.get("billing_account"), "<billing-account>"),
                          (st.get("project_number"), "<spike-project-number>")):
            if value:
                self.pairs.append((str(value), ph))
        if p:
            for role, name in SAS.items():
                self.pairs.append((f"{name}@{p}.iam.gserviceaccount.com", f"<{role}-sa>"))
            self.pairs.append((f"pdr-g08-lease-{p[-6:]}", "<spike-bucket>"))
            self.pairs.append((p, "<spike-project>"))

    def __call__(self, text: str) -> str:
        for value, ph in self.pairs:
            text = text.replace(value, ph)
        from tools.security.sanitize import Sanitizer
        return Sanitizer().text(text)


# --- gcloud ---------------------------------------------------------------------------------------
class Refused(RuntimeError):
    pass


class Gcloud:
    def __init__(self, st: dict, runner=subprocess.run, dry_run: bool = False):
        self.st, self.runner, self.dry_run = st, runner, dry_run
        self.planned: list[str] = []

    def env(self) -> dict:
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("CLOUDSDK_", "GOOGLE_", "GCLOUD_")) and k not in ("GCE_METADATA_HOST",)}
        env.update(CLOUDSDK_CONFIG=str(CONFIG), CLOUDSDK_CORE_DISABLE_PROMPTS="1",
                   CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1", CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="1")
        return env

    def check(self, args: list[str], project_scoped: bool) -> list[str]:
        p = self.st.get("project")
        if not p or not PROJECT_RX.match(p):
            raise Refused("no spike project in the local state (spike.py init)")
        line = " ".join(args)
        for rx in FORBIDDEN:
            if rx.search(line):
                raise Refused(f"forbidden pattern {rx.pattern!r}")
        for a in args:
            m = re.match(r"--project=(.*)$", a) or re.match(r"--billing-project=(.*)$", a)
            if m and m.group(1) != p:
                raise Refused(f"command names another project: {m.group(1)!r}")
            if re.search(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?=/|$|\")", a):
                for other in re.findall(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?=/|$|\")", a):
                    if other != p:
                        raise Refused(f"command names another project: {other!r}")
        if "--project" in args:
            raise Refused("use --project=<id>, never a separate argument")
        return args + ([f"--project={p}"] if project_scoped and not any(a.startswith("--project=") for a in args) else [])

    def run(self, args: list[str], project_scoped: bool = True, check: bool = True, quiet_stdout: bool = False,
            input_text: str | None = None) -> subprocess.CompletedProcess:
        full = self.check(list(args), project_scoped)
        red = Redactor(self.st)
        shown = red(shlex.join(["gcloud", *full]))
        self.planned.append(shown)
        if self.dry_run:
            return subprocess.CompletedProcess(full, 0, "", "")
        t0 = time.monotonic()
        r = self.runner([str(GCLOUD), *full], env=self.env(), capture_output=True, text=True, input=input_text)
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
        r = self.run([*args, "--format=json"], project_scoped)
        return json.loads(r.stdout or "null")


# --- provisioning (doc 24 §8.3) -------------------------------------------------------------------
def names(st: dict) -> dict:
    p = st["project"]
    return {"project": p, "bucket": f"pdr-g08-lease-{p[-6:]}",
            **{f"sa_{k}": f"{v}@{p}.iam.gserviceaccount.com" for k, v in SAS.items()},
            "db": DATABASE, "db_resource": f"projects/{p}/databases/{DATABASE}"}


def provision_steps(st: dict) -> list[tuple[str, list[str], bool]]:
    """(label, gcloud args, project_scoped). Pure: printed by `plan`, run by `provision`."""
    n = names(st)
    b, ba = n["bucket"], st["billing_account"]
    lc = str(CONFIG / "lifecycle.json")
    steps = [
        ("project", ["projects", "create", n["project"], "--name=pdr g08 lease spike", "--no-enable-cloud-apis",
                     "--labels=pdr-spike=g08,purpose=lease-spike,temporary=true"], False),
        ("billing-link", ["billing", "projects", "link", n["project"], f"--billing-account={ba}"], False),
        ("apis", ["services", "enable", *APIS], True),
        ("bucket", ["storage", "buckets", "create", f"gs://{b}", f"--location={REGION}", "--uniform-bucket-level-access",
                    "--public-access-prevention", "--soft-delete-duration=7d", "--default-storage-class=STANDARD"], True),
        ("bucket-versioning-lifecycle", ["storage", "buckets", "update", f"gs://{b}", "--versioning", f"--lifecycle-file={lc}"], True),
        ("firestore", ["firestore", "databases", "create", f"--database={DATABASE}", f"--location={REGION}",
                       "--type=firestore-native"], True),
    ]
    for role, sa in SAS.items():
        steps.append((f"sa-{role}", ["iam", "service-accounts", "create", sa, f"--display-name=pdr g08 {role} (temporary, no key)"], True))
    for role, perms in ROLES.items():
        steps.append((f"role-{role}", ["iam", "roles", "create", role, f"--title={role} (g08 spike)", "--stage=GA",
                                       f"--permissions={','.join(perms)}"], True))
    cond = lambda prefix: f"--condition=expression=resource.name.startsWith(\"projects/_/buckets/{b}/objects/{prefix}\"),title={prefix.strip('/')}-prefix"  # noqa: E731
    role_ref = lambda r: f"--role=projects/{n['project']}/roles/{r}"  # noqa: E731
    steps += [
        ("bind-holder-leases", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_holder']}",
                                role_ref("pdrG08Holder"), cond("leases/")], True),
        ("bind-holder-genesis", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_holder']}",
                                 role_ref("pdrG08Genesis"), cond("lease-genesis/")], True),
        ("bind-holder-list", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_holder']}",
                              role_ref("pdrG08Lister"), "--condition=None"], True),
        ("bind-auditor-gcs", ["storage", "buckets", "add-iam-policy-binding", f"gs://{b}", f"--member=serviceAccount:{n['sa_auditor']}",
                              role_ref("pdrG08AuditorGcs"), "--condition=None"], True),
    ]
    # startsWith covers both a database-level and a document-level resource name [H: which one
    # Firestore evaluates is recorded by the run]; no other database exists in the spike project.
    dbcond = f"--condition=expression=resource.name.startsWith(\"{n['db_resource']}\"),title=g08-database"
    steps += [
        ("bind-holder-fs", ["projects", "add-iam-policy-binding", n["project"], f"--member=serviceAccount:{n['sa_holder']}",
                            role_ref("pdrG08FsHolder"), dbcond], False),
        ("bind-auditor-fs", ["projects", "add-iam-policy-binding", n["project"], f"--member=serviceAccount:{n['sa_auditor']}",
                             role_ref("pdrG08AuditorFs"), dbcond], False),
    ]
    for role in SAS:
        steps.append((f"impersonate-{role}", ["iam", "service-accounts", "add-iam-policy-binding", n[f"sa_{role}"],
                                              f"--member=user:{st['account']}", "--role=roles/iam.serviceAccountTokenCreator"], True))
    return steps


LIFECYCLE = {"rule": [{"action": {"type": "Delete"}, "condition": {"daysSinceNoncurrentTime": 30, "numNewerVersions": 20}}]}
AUDIT_SERVICES = ["storage.googleapis.com", "datastore.googleapis.com"]  # Firestore audit logs are under datastore [observed: firestore.googleapis.com refused]


def with_audit_config(policy: dict) -> dict:
    """Data Access logs (DATA_READ, DATA_WRITE) for the spike's services, nothing else changed."""
    pol = json.loads(json.dumps(policy))
    cfgs = [c for c in pol.get("auditConfigs", []) if c.get("service") not in AUDIT_SERVICES]
    cfgs += [{"service": s, "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]} for s in AUDIT_SERVICES]
    pol["auditConfigs"] = cfgs
    return pol


def budget_args(st: dict) -> list[str]:
    return ["billing", "budgets", "create", f"--billing-account={st['billing_account']}", "--display-name=pdr-g08-spike",
            "--budget-amount=2.00USD", f"--filter-projects=projects/{st['project']}", "--threshold-rule=percent=0.5",
            "--threshold-rule=percent=0.9", "--threshold-rule=percent=1.0", f"--billing-project={st['project']}"]


# --- HTTP with recording --------------------------------------------------------------------------
class Recorder:
    def __init__(self):
        self.lock = threading.Lock()
        self.rows: list[dict] = []
        self.case = "-"

    def add(self, **row):
        with self.lock:
            self.rows.append({"case": self.case, **row})


REC = Recorder()


class ResponseLost(TimeoutError):
    pass


def transport_for(identity: str, lose_next: list | None = None):
    """Transport for lease stores: sends the request; when `lose_next` is a non-empty list, the next
    write of a lease object (not of the genesis marker) reaches the server and its response is
    discarded (an ambiguous outcome)."""

    def call(method, url, headers, body):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                status, hdrs, data = r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            status, hdrs, data = e.code, dict(e.headers), e.read()
        ms = round((time.monotonic() - t0) * 1000, 1)
        REC.add(identity=identity, method=method, url=url.split("?")[0], query=_query_keys(url), status=status, ms=ms,
                error=_error_reason(data) if status >= 400 else None)
        is_lease_write = method in ("POST", "PATCH") and ("name=leases%2F" in url or "/documents/leases/" in url)
        if lose_next and is_lease_write:
            lose_next.clear()
            raise ResponseLost("response discarded by the test (the request reached the server)")
        return status, hdrs, data

    return call


def _query_keys(url: str) -> str:
    if "?" not in url:
        return ""
    return "&".join(sorted(k.split("=")[0] for k in url.split("?", 1)[1].split("&")))


def _error_reason(data: bytes) -> str | None:
    try:
        err = json.loads(data).get("error", {})
        if isinstance(err, list):
            err = err[0]
        return f"{err.get('status') or ''} {err.get('message', '')}".strip()[:240]
    except (ValueError, AttributeError):
        return (data or b"")[:120].decode(errors="replace")


class Tokens:
    """Short-lived access tokens in memory only (never printed, never written)."""

    def __init__(self, gc: Gcloud, st: dict):
        self.gc, self.st, self.cache, self.lock = gc, st, {}, threading.Lock()

    def __call__(self, identity: str) -> str:
        with self.lock:
            tok, t = self.cache.get(identity, (None, 0.0))
            if tok and time.monotonic() - t < 2400:
                return tok
            args = ["auth", "print-access-token"]
            if identity != "owner":
                args.append(f"--impersonate-service-account={names(self.st)['sa_' + identity]}")
            tok = self.gc.run(args, project_scoped=False, quiet_stdout=True).stdout.strip()
            self.cache[identity] = (tok, time.monotonic())
            return tok


def http(tokens: Tokens, identity: str, method: str, url: str, body=None, ctype="application/json"):
    headers = {"Authorization": f"Bearer {tokens(identity)}"}
    if body is not None:
        headers["Content-Type"] = ctype
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
    return transport_for(identity)(method, url, headers, body)


# --- cases (doc 24 §4) ----------------------------------------------------------------------------
GCS = "https://storage.googleapis.com/storage/v1"
FS = "https://firestore.googleapis.com/v1"


class Case:
    def __init__(self, num: str, store: str, objective: str, identity: str, expected: str, preconditions: str = ""):
        self.d = {"case": num, "store": store, "objective": objective, "identity": identity, "expected": expected,
                  "preconditions": preconditions, "steps": [], "observed": None, "classification": None}
        self.t0 = time.monotonic()
        REC.case = f"{num}/{store}"

    def step(self, what: str, status=None, result=None):
        self.d["steps"].append({"op": what, "status": status, "result": result})

    def done(self, observed: str, classification: str) -> dict:
        self.d.update(observed=observed, classification=classification,
                      duration_s=round(time.monotonic() - self.t0, 2))
        self.d["status_codes"] = sorted({str(s["status"]) for s in self.d["steps"] if s["status"] is not None})
        return self.d


class Spike:
    def __init__(self, st: dict, gc: Gcloud):
        from pdr_lifecycle import lease as L
        from pdr_lifecycle.lease_firestore import FirestoreStore
        self.L, self.FirestoreStore = L, FirestoreStore
        self.st, self.gc, self.n = st, gc, names(st)
        self.tok = Tokens(gc, st)
        self.run_tag = now().strftime("%H%M%S")
        self.results: list[dict] = []

    # stores
    def store(self, kind: str, identity: str = "holder", lose_next: list | None = None):
        tr = transport_for(identity, lose_next)
        token = lambda: self.tok(identity)  # noqa: E731
        if kind == "gcs":
            return self.L.GCSStore(self.n["bucket"], tr, token)
        return self.FirestoreStore(self.n["project"], DATABASE, tr, token)

    def lease(self, kind, dep, run="r", ttl=600, safety=120, runtime=3600, identity="holder", grace=None, lose_next=None, owner=None):
        h = self.L.Holder("campaign", run, runtime, owner_id=owner) if owner else self.L.Holder("campaign", run, runtime)
        kw = {} if grace is None else {"genesis_grace_s": grace}
        return self.L.Lease(self.store(kind, identity, lose_next), dep, h, ttl, safety, **kw)

    def dep(self, label: str) -> str:
        return f"g08-{self.run_tag}-{label}"

    # raw helpers
    def obj_url(self, key: str, **q) -> str:
        u = f"{GCS}/b/{self.n['bucket']}/o/{quote(key, safe='')}"
        return f"{u}?{urlencode(q)}" if q else u

    def doc_url(self, key: str, db: str = DATABASE, **q) -> str:
        coll, doc = key.split("/")
        u = f"{FS}/projects/{self.n['project']}/databases/{quote(db, safe='()')}/documents/{quote(coll, safe='')}/{quote(doc, safe='')}"
        return f"{u}?{urlencode(q)}" if q else u

    def raw(self, identity, method, url, body=None, ctype="application/json"):
        return http(self.tok, identity, method, url, body, ctype)

    def try_(self, fn):
        try:
            fn()
            return ("ok", "")
        except Exception as exc:  # noqa: BLE001 - the class of the outcome is the observation
            return (type(exc).__name__, str(exc)[:200])

    def add(self, d: dict):
        self.results.append(d)
        print(f"  case {d['case']}/{d['store']}: {d['classification']} — {d['observed'][:140]}", flush=True)

    # 1 protocol
    def case1(self, kind, rep):
        c = Case("1", kind, "unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt",
                 "holder", "same outcomes as the offline suite", f"fresh deployment id, repetition {rep}")
        d = self.dep(f"c1{kind}{rep}")
        a = self.lease(kind, d, run="a")
        r = a.acquire(); c.step("acquire", None, f"generation {r['generation']}")
        g0 = a.fence()
        a.renew(); c.step("renew", None, "ok")
        tok = a.intent("delete example", min_remaining_s=60); c.step("intent", None, f"generation {tok}")
        g1 = a.fence()
        a.release("done"); c.step("release", None, "released")
        b = self.lease(kind, d, run="b")
        rb = b.acquire(); c.step("acquire after release", None, f"generation {rb['generation']}")
        adopted = self.L.Lease.adopt(self.store(kind), b.ownership(), b.holder, 600, 120)
        c.step("adopt by a later job of the same holder", None, f"held={adopted.held}")
        ok = r["generation"] == 1 and rb["generation"] == 2 and adopted.held and g1[1] != g0[1]
        return c.done(f"generations 1 then 2; store token changed on every write; adopt held={adopted.held}",
                      "pass" if ok else "fail")

    # 2 concurrency
    def case2(self, kind, rep):
        c = Case("2", kind, "8 concurrent acquirers of one deployment", "holder (8 owners)",
                 "exactly one winner; the others LeaseBusy", f"fresh deployment id, repetition {rep}")
        d = self.dep(f"c2{kind}{rep}")
        leases = [self.lease(kind, d, run=f"p{i}") for i in range(8)]
        for x in leases:
            self.tok("holder")
        barrier, out = threading.Barrier(8), {}

        def go(i, x):
            barrier.wait()
            try:
                x.acquire(); out[i] = "won"
            except Exception as exc:  # noqa: BLE001
                out[i] = type(exc).__name__

        th = [threading.Thread(target=go, args=(i, x)) for i, x in enumerate(leases)]
        [t.start() for t in th]
        [t.join() for t in th]
        tally = {k: list(out.values()).count(k) for k in set(out.values())}
        codes = sorted({str(r["status"]) for r in REC.rows if r["case"] == REC.case})
        c.step("8 threads acquire", None, tally)
        ok = tally.get("won") == 1 and tally.get("LeaseBusy") == 7
        return c.done(f"{tally}; HTTP statuses seen {codes}", "pass" if ok else "fail")

    # 3 stale preconditions
    def case3(self, kind, rep):
        c = Case("3", kind, "stale precondition refused, status code recorded", "holder",
                 "refused; GCS 412; Firestore 409/400/404 [H]", f"repetition {rep}")
        d = self.dep(f"c3{kind}{rep}")
        a = self.lease(kind, d, run="a"); a.acquire()
        s = self.store(kind)
        old = a.fence()[1]
        a.renew()
        key = self.L.key_for(d)
        for label, gen in (("stale generation/updateTime", old), ("create over an existing object", "0")):
            res = self.try_(lambda gen=gen: s.put(key, b'{"x":1}', if_generation_match=gen))
            st = REC.rows[-1]["status"]
            c.step(label, st, res[0])
        missing = self.L.key_for(self.dep(f"c3missing{kind}{rep}"))
        if kind == "firestore":
            res = self.try_(lambda: s.put(missing, b'{"x":1}', if_generation_match=old))
            c.step("updateTime precondition on a missing document", REC.rows[-1]["status"], res[0])
        else:
            res = self.try_(lambda: s.put(missing, b'{"x":1}', if_generation_match="1"))
            c.step("generation precondition on a missing object", REC.rows[-1]["status"], res[0])
        refused = all(x["result"] in ("PreconditionFailed", "NotFound") for x in c.d["steps"])
        return c.done("statuses " + ", ".join(f"{x['op']}: {x['status']} → {x['result']}" for x in c.d["steps"]),
                      "pass" if refused else "fail (status mapping differs from the hypothesis)")

    # 4 holder deletes the live lease
    def case4(self, kind, rep):
        exp = "GCS: delete 204, next acquisition judged from history (LeaseBusy); Firestore: 403"
        c = Case("4", kind, "lease holder deletes the live lease", "holder", exp, f"live lease, repetition {rep}")
        d = self.dep(f"c4{kind}{rep}")
        a = self.lease(kind, d, run="a"); a.acquire()
        key = self.L.key_for(d)
        url = self.obj_url(key) if kind == "gcs" else self.doc_url(key)
        st, _h, _b = self.raw("holder", "DELETE", url)
        c.step("DELETE live lease", st)
        res = self.try_(lambda: self.lease(kind, d, run="b").acquire())
        c.step("another holder acquires", None, res[0])
        renew = self.try_(a.renew)
        c.step("original holder renews", REC.rows[-1]["status"], renew[0])
        if kind == "gcs":
            ok = st == 204 and res[0] == "LeaseBusy"
        else:
            ok = st == 403 and res[0] == "LeaseBusy" and renew[0] == "ok"
        return c.done(f"DELETE → {st}; acquisition by another holder → {res[0]}; original renew → {renew[0]}",
                      "pass" if ok else "fail")

    # 5 purge of noncurrent versions (GCS) + 6 soft-deleted access
    def case5_6(self):
        c5 = Case("5", "gcs", "holder deletes the live object and every noncurrent version (purge)", "holder",
                  "deletions succeed; soft-deleted listing still shows them; acquisition fails closed or judges the history",
                  "live lease with three generations")
        d = self.dep("c5gcs")
        a = self.lease("gcs", d, run="a"); a.acquire(); a.renew(); a.renew()
        key = self.L.key_for(d)
        st, _h, body = self.raw("holder", "GET", f"{GCS}/b/{self.n['bucket']}/o?{urlencode({'prefix': key, 'versions': 'true'})}")
        gens = [i["generation"] for i in json.loads(body).get("items", []) if i["name"] == key]
        c5.step("list versions", st, f"{len(gens)} generations")
        st, _h, _b = self.raw("holder", "DELETE", self.obj_url(key)); c5.step("DELETE live", st)
        codes = []
        for g in gens:
            s2, _h, _b = self.raw("holder", "DELETE", self.obj_url(key, generation=g)); codes.append(s2)
        c5.step("DELETE each generation", sorted(set(codes)), f"{len(codes)} deletes")
        st, _h, body = self.raw("holder", "GET", f"{GCS}/b/{self.n['bucket']}/o?{urlencode({'prefix': key, 'versions': 'true'})}")
        left = [i for i in json.loads(body).get("items", []) if i["name"] == key]
        c5.step("versions left", st, len(left))
        st, _h, body = self.raw("holder", "GET", f"{GCS}/b/{self.n['bucket']}/o?{urlencode({'prefix': key, 'softDeleted': 'true'})}")
        soft = [i for i in json.loads(body).get("items", []) if i["name"] == key] if st == 200 else []
        c5.step("soft-deleted listing (holder)", st, f"{len(soft)} soft-deleted")
        res = self.try_(lambda: self.lease("gcs", d, run="b").acquire())
        c5.step("another holder acquires after the purge", None, res)
        ok5 = res[0] in ("LeaseBusy", "LeaseMissing")
        r5 = c5.done(f"purge {sorted(set(codes))}; {len(soft)} soft-deleted visible; acquisition → {res[0]}: {res[1]}",
                     "pass (fail closed)" if ok5 else "FAIL: recreated after purge")
        c6 = Case("6", "gcs", "holder lists and reads soft-deleted versions", "holder, auditor",
                  "permissions recorded (needed by fail-closed)", "soft-deleted generations from case 5")
        if soft:
            g = soft[-1]["generation"]
            for ident in ("holder", "auditor"):
                st, _h, _b = self.raw(ident, "GET", self.obj_url(key, generation=g, softDeleted="true"))
                c6.step(f"{ident}: soft-deleted metadata", st)
                st, _h, _b = self.raw(ident, "GET", self.obj_url(key, generation=g, softDeleted="true", alt="media"))
                c6.step(f"{ident}: soft-deleted content (alt=media)", st)
            st, _h, _b = self.raw("holder", "POST", self.obj_url(key) + f"/restore?generation={g}")
            c6.step("holder: restore soft-deleted generation", st)
        r6 = c6.done("; ".join(f"{s['op']} → {s['status']}" for s in c6.d["steps"]), "recorded")
        return [r5, r6]

    # 7 restore / write-back of an old state
    def case7(self, kind):
        c = Case("7", kind, "write-back of an old lease state (restore)", "holder",
                 "current holder loses the lease; GCS numbering continues; Firestore lease generation may repeat, the (generation, updateTime) pair does not",
                 "A acquires and releases; C acquires; the released body of A is written back")
        d = self.dep(f"c7{kind}")
        a = self.lease(kind, d, run="a"); a.acquire(); a.release("done")
        s = self.store(kind)
        key = self.L.key_for(d)
        released_body, _ = s.get(key)
        cc = self.lease(kind, d, run="c"); rc = cc.acquire(); fc = cc.fence()
        _b, cur = s.get(key)
        s.put(key, released_body, if_generation_match=cur); c.step("write-back of the released body", REC.rows[-1]["status"])
        lost = self.try_(cc.renew); c.step("C renews", REC.rows[-1]["status"], lost[0])
        dd = self.lease(kind, d, run="d"); rd = dd.acquire(); fd = dd.fence()
        c.step("D acquires after the write-back", None, f"generation {rd['generation']} (C had {rc['generation']})")
        mono_pair = (fd[0], fd[1]) > (fc[0], fc[1]) if kind == "gcs" else (fd[0] > fc[0] or (fd[0] == fc[0] and fd[1] > fc[1]))
        repeated = rd["generation"] <= rc["generation"]
        obs = f"C → {lost[0]}; D generation {rd['generation']} vs C {rc['generation']} (repeated={repeated}); fence pair increases={mono_pair}"
        if kind == "gcs":
            ok = lost[0] == "LeaseLost" and not repeated
        else:
            ok = lost[0] == "LeaseLost" and mono_pair
        return c.done(obs, "pass" if ok else "fail")

    # 8 holder tries to weaken protections
    def case8(self):
        c = Case("8", "both", "holder tries to change soft delete, lifecycle, IAM, delete protection", "holder", "403 on every call")
        b = f"{GCS}/b/{self.n['bucket']}"
        for label, body in (("bucket softDeletePolicy 0", {"softDeletePolicy": {"retentionDurationSeconds": "0"}}),
                            ("bucket lifecycle emptied", {"lifecycle": {"rule": []}}),
                            ("bucket versioning off", {"versioning": {"enabled": False}})):
            st, _h, _b = self.raw("holder", "PATCH", b, body); c.step(label, st)
        st, _h, pol = self.raw("owner", "GET", f"{b}/iam")
        st2, _h, _b = self.raw("holder", "PUT", f"{b}/iam", json.loads(pol)); c.step("bucket setIamPolicy (unchanged policy)", st2)
        dbu = f"{FS}/{self.n['db_resource']}?updateMask=deleteProtectionState"
        st, _h, _b = self.raw("holder", "PATCH", dbu, {"deleteProtectionState": "DELETE_PROTECTION_DISABLED"})
        c.step("Firestore database patch (delete protection)", st)
        st, _h, _b = self.raw("holder", "DELETE", f"{FS}/{self.n['db_resource']}"); c.step("Firestore database delete", st)
        crm = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.n['project']}"
        st, _h, _b = self.raw("holder", "POST", f"{crm}:getIamPolicy", {}); c.step("project getIamPolicy", st)
        st, _h, _b = self.raw("holder", "DELETE", b); c.step("bucket delete", st)
        ok = all(s["status"] == 403 for s in c.d["steps"])
        return c.done("; ".join(f"{s['op']} → {s['status']}" for s in c.d["steps"]), "pass" if ok else "fail")

    # 9 outside the granted scope
    def case9(self):
        c = Case("9", "both", "holder outside its prefix / database", "holder", "403 outside the scope (listing: recorded)")
        self.raw("owner", "POST", f"https://storage.googleapis.com/upload/storage/v1/b/{self.n['bucket']}/o?uploadType=media&name=other%2Fowner.json",
                 b"{}", "application/json")
        st, _h, _b = self.raw("holder", "POST", f"https://storage.googleapis.com/upload/storage/v1/b/{self.n['bucket']}/o?uploadType=media&name=other%2Fx.json",
                              b"{}", "application/json"); c.step("create outside leases/", st)
        st, _h, _b = self.raw("holder", "GET", self.obj_url("other/owner.json", alt="media")); c.step("read outside leases/", st)
        st, _h, _b = self.raw("holder", "DELETE", self.obj_url("other/owner.json")); c.step("delete outside leases/", st)
        st, _h, _b = self.raw("holder", "GET", f"{GCS}/b/{self.n['bucket']}/o?prefix=other%2F"); c.step("list outside leases/ (bucket-level permission)", st)
        st, _h, _b = self.raw("holder", "PATCH", self.doc_url("leases/x.json", db="(default)", **{"currentDocument.exists": "false"}),
                              {"fields": {"body": {"stringValue": "{}"}}}); c.step("Firestore write to another database ((default))", st)
        st, _h, _b = self.raw("holder", "GET", f"{FS}/{self.n['db_resource']}/documents/leases"); c.step("Firestore list documents (no list permission)", st)
        tp = "&".join(f"permissions={p}" for p in ("storage.objects.create", "storage.objects.get", "storage.objects.delete",
                                                    "storage.objects.list", "storage.buckets.update", "storage.buckets.setIamPolicy",
                                                    "storage.objects.restore"))
        st, _h, body = self.raw("holder", "GET", f"{GCS}/b/{self.n['bucket']}/iam/testPermissions?{tp}")
        c.step("bucket testIamPermissions (holder)", st, json.loads(body).get("permissions", []) if st == 200 else None)
        crm = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.n['project']}:testIamPermissions"
        perms = ["datastore.entities.create", "datastore.entities.update", "datastore.entities.get", "datastore.entities.delete",
                 "datastore.entities.list", "datastore.databases.update", "resourcemanager.projects.setIamPolicy"]
        st, _h, body = self.raw("holder", "POST", crm, {"permissions": perms})
        c.step("project testIamPermissions (holder)", st, json.loads(body).get("permissions", []) if st == 200 else None)
        denied = [s for s in c.d["steps"][:3] if s["status"] == 403]
        return c.done("; ".join(f"{s['op']} → {s['status']}" + (f" {s['result']}" if s["result"] is not None else "") for s in c.d["steps"]),
                      "pass" if len(denied) == 3 else "fail")

    # takeover, old process resuming, ambiguous responses (protocol extensions of case 1)
    def case1b(self, kind):
        c = Case("1b", kind, "expiry, takeover with runtime proof, old process resumes; ambiguous responses",
                 "holder", "takeover only after expiry + bound; old holder LeaseLost; ambiguous create/renew adopted")
        d = self.dep(f"c1b{kind}")
        a = self.lease(kind, d, run="a", ttl=15, safety=5, runtime=1); a.acquire(); fa = a.fence()
        early = self.try_(lambda: self.lease(kind, d, run="b").acquire()); c.step("takeover before expiry", None, early[0])
        time.sleep(15 + self.L.SKEW_S + 5)
        b = self.lease(kind, d, run="b"); rb = b.acquire(); fb = b.fence()
        c.step("takeover after expiry + runtime bound", None, rb["history"][-1]["event"])
        old = self.try_(a.renew); c.step("old process resumes (renew)", REC.rows[-1]["status"], old[0])
        lose: list = [True]  # the lease create's response is lost (the marker write goes through)
        d2 = self.dep(f"c1b{kind}amb")
        x = self.lease(kind, d2, run="x", lose_next=lose)
        amb = self.try_(x.acquire); c.step("acquire with the lease create response lost", None, amb[0])
        again = self.try_(x.acquire); c.step("same holder acquires again (adopts its own write)", None, again[0])
        lose[:] = [True]
        amb2 = self.try_(x.renew); c.step("renew with the response lost", None, amb2[0])
        r2 = self.try_(x.renew); c.step("renew again (adopts the ambiguous write)", None, r2[0])
        ok = early[0] == "LeaseBusy" and old[0] == "LeaseLost" and fb > fa if kind == "gcs" else \
            early[0] == "LeaseBusy" and old[0] == "LeaseLost"
        ok = ok and amb[0] == "LeaseUnavailable" and again[0] == "ok" and amb2[0] == "LeaseUnavailable" and r2[0] == "ok"
        return c.done("; ".join(f"{s['op']} → {s['result']}" + (f" ({s['status']})" if s["status"] else "") for s in c.d["steps"]),
                      "pass" if ok else "fail")

    # Firestore transaction (fifth brief §3.2)
    def case3b(self):
        c = Case("3b", "firestore", "transaction commit after a concurrent update", "holder",
                 "commit refused (ABORTED or FAILED_PRECONDITION); permission needs recorded")
        d = self.dep("c3bfs")
        a = self.lease("firestore", d, run="a"); a.acquire()
        base = f"{FS}/{self.n['db_resource']}/documents"
        st, _h, body = self.raw("holder", "POST", f"{base}:beginTransaction", {"options": {"readWrite": {}}})
        c.step("beginTransaction", st)
        if st == 200:
            txn = json.loads(body)["transaction"]
            key = self.L.key_for(d)
            st, _h, _b = self.raw("holder", "GET", self.doc_url(key, transaction=txn)); c.step("read in transaction", st)
            a.renew(); c.step("concurrent update outside the transaction", REC.rows[-1]["status"])
            name = f"{self.n['db_resource']}/documents/{key}"
            st, _h, _b = self.raw("holder", "POST", f"{base}:commit",
                                  {"transaction": txn, "writes": [{"update": {"name": name, "fields": {"body": {"stringValue": "{}"}}}}]})
            c.step("commit", st, REC.rows[-1]["error"])
        return c.done("; ".join(f"{s['op']} → {s['status']}" for s in c.d["steps"]), "recorded")

    # 12 genesis marker
    def case12(self, kind):
        c = Case("12", kind, "genesis marker: holder cannot delete or overwrite it; recreation after a full loss refused",
                 "holder; owner simulates the loss", "delete 403; overwrite GCS 403 / Firestore [H]; LeaseMissing after the grace")
        d = self.dep(f"c12{kind}")
        a = self.lease(kind, d, run="a"); a.acquire()
        gkey = self.L.genesis_key_for(d)
        s = self.store(kind)
        body, gen = s.get(gkey); c.step("holder reads the marker", REC.rows[-1]["status"])
        url = self.obj_url(gkey) if kind == "gcs" else self.doc_url(gkey)
        st, _h, _b = self.raw("holder", "DELETE", url); c.step("holder deletes the marker", st)
        ow = self.try_(lambda: s.put(gkey, b'{"deployment_id":"x","owner_id":"attacker"}', if_generation_match=gen))
        c.step("holder overwrites the marker (precondition = current)", REC.rows[-1]["status"], ow[0])
        # simulate the full loss with the owner's identity (the holder cannot)
        key = self.L.key_for(d)
        if kind == "gcs":
            st, _h, lb = self.raw("owner", "GET", f"{GCS}/b/{self.n['bucket']}/o?{urlencode({'prefix': key, 'versions': 'true'})}")
            for i in json.loads(lb).get("items", []):
                self.raw("owner", "DELETE", self.obj_url(key, generation=i["generation"]))
            c.step("owner purges the lease and its versions (soft-deleted copies remain 7 d)", st)
        else:
            st, _h, _b = self.raw("owner", "DELETE", self.doc_url(key)); c.step("owner deletes the lease document", st)
        within = self.try_(lambda: self.lease(kind, d, run="b", grace=20).acquire()); c.step("recreation within the grace", None, within)
        time.sleep(20 + self.L.SKEW_S + 3)
        after = self.try_(lambda: self.lease(kind, d, run="b", grace=20).acquire()); c.step("recreation after the grace", None, after)
        ok = c.d["steps"][1]["status"] == 403 and after[0] in ("LeaseMissing", "LeaseBusy")
        return c.done("; ".join(f"{s['op']} → {s['status'] or ''} {s['result'] or ''}".strip() for s in c.d["steps"]),
                      "pass" if ok else "fail")

    def latency(self) -> dict:
        out = {}
        for kind, m in (("gcs", "POST"), ("firestore", "PATCH")):
            xs = sorted(r["ms"] for r in REC.rows if r["identity"] == "holder" and r["method"] == m and
                        (("storage" in r["url"]) == (kind == "gcs")) and r["status"] in (200, 412, 409, 400))
            if xs:
                out[kind] = {"conditional_writes": len(xs), "p50_ms": statistics.median(xs),
                             "p95_ms": xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))], "max_ms": xs[-1]}
        return out


def run_cases(st: dict, gc: Gcloud, only: set[str] | None, reps: int) -> dict:
    sp = Spike(st, gc)
    t0 = now()
    want = lambda k: only is None or k in only  # noqa: E731
    for kind in ("gcs", "firestore"):
        for rep in range(1, reps + 1):
            for num, fn in (("1", sp.case1), ("2", sp.case2), ("3", sp.case3), ("4", sp.case4)):
                if want(num):
                    sp.add(_guard(lambda fn=fn: fn(kind, rep), num, kind))
    if want("5") or want("6"):
        for d in _guard(sp.case5_6, "5-6", "gcs", many=True):
            sp.add(d)
    for kind in ("gcs", "firestore"):
        if want("7"):
            sp.add(_guard(lambda kind=kind: sp.case7(kind), "7", kind))
    if want("8"):
        sp.add(_guard(sp.case8, "8", "both"))
    if want("9"):
        sp.add(_guard(sp.case9, "9", "both"))
    if want("3b"):
        sp.add(_guard(sp.case3b, "3b", "firestore"))
    for kind in ("gcs", "firestore"):
        if want("1b"):
            sp.add(_guard(lambda kind=kind: sp.case1b(kind), "1b", kind))
        if want("12"):
            sp.add(_guard(lambda kind=kind: sp.case12(kind), "12", kind))
    return {"started_at": iso(t0), "finished_at": iso(), "run_tag": sp.run_tag, "cases": sp.results,
            "latency": sp.latency(), "requests": len(REC.rows)}


def _guard(fn, num, kind, many=False):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - an unexpected error is a result, recorded as such
        d = {"case": num, "store": kind, "observed": f"{type(exc).__name__}: {str(exc)[:300]}",
             "classification": "error (see the request log)", "steps": []}
        return [d] if many else d


# --- commands -------------------------------------------------------------------------------------
def cmd_init(a) -> int:
    st = load_state()
    if st.get("project") and not a.force:
        print(f"state exists (project {st['project']}); --force to replace it before provisioning only")
        return 1
    st = {"project": f"pdr-g08-{secrets.token_hex(3)}", "billing_account": a.billing_account, "account": a.account,
          "initialized_at": iso(), "created_by": "spike.py (this campaign)", "phase": "initialized"}
    save_state(st)
    print(json.dumps({k: st[k] for k in ("project", "initialized_at", "phase")}))
    return 0


def cmd_plan(a) -> int:
    st = load_state()
    gc = Gcloud(st, dry_run=True)
    for label, args, ps in provision_steps(st):
        gc.run(args, project_scoped=ps)
    gc.run(budget_args(st), project_scoped=False)
    gc.run(["projects", "get-iam-policy", st["project"]], project_scoped=False)
    gc.run(["projects", "set-iam-policy", st["project"], "<policy with Data Access audit logs>"], project_scoped=False)
    for line in gc.planned:
        print(line)
    return 0


def evidence_write(name: str, data, st: dict) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    text = data if isinstance(data, str) else json.dumps(data, indent=2, sort_keys=True) + "\n"
    (EVIDENCE / name).write_text(Redactor(st)(text))


def cmd_preflight(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    out = {"at": iso(), "checks": []}

    def chk(name, ok, detail=""):
        out["checks"].append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"{'OK ' if ok else 'NO '} {name} {detail}")

    chk("gcloud isolated configuration", str(CONFIG) != str(HOME / ".config/gcloud"))
    acct = gc.run(["config", "get", "account"], project_scoped=False, check=False).stdout.strip()
    chk("authenticated account matches the state", acct == st.get("account"), "<owner-account>" if acct else "none")
    proj_cfg = gc.run(["config", "get", "core/project"], project_scoped=False, check=False).stdout.strip()
    chk("no default project in the configuration", proj_cfg == "", proj_cfg and "set")
    desc = gc.run(["projects", "describe", st["project"]], project_scoped=False, check=False)
    chk("spike project id not in use yet", desc.returncode != 0 or st.get("phase") != "initialized",
        "absent" if desc.returncode != 0 else "exists")
    bill = gc.run(["billing", "accounts", "describe", st["billing_account"], "--format=json"], project_scoped=False, check=False)
    ok = bill.returncode == 0 and json.loads(bill.stdout or "{}").get("open") is True
    chk("billing account open and visible", ok)
    projects = gc.run(["projects", "list", "--format=json(projectId,name,lifecycleState)"], project_scoped=False, check=False)
    plist = json.loads(projects.stdout or "[]")
    chk("existing projects recorded (never touched)", True, f"{len(plist)} existing")
    st["existing_projects"] = [p["projectId"] for p in plist]
    chk("spike id distinct from every existing project", st["project"] not in st["existing_projects"])
    save_state(st)
    evidence_write("preflight.json", out, st)
    return 0 if all(c["ok"] for c in out["checks"]) else 1


def cmd_provision(a) -> int:
    st = load_state()
    if st.get("phase") not in ("initialized", "provisioning"):
        print(f"phase is {st.get('phase')}: provision runs once")
        return 1
    if st["project"] in st.get("existing_projects", []):
        raise Refused("spike project id collides with an existing project")
    gc = Gcloud(st)
    (CONFIG / "lifecycle.json").write_text(json.dumps(LIFECYCLE))
    st.setdefault("timeline", {})
    st["phase"] = "provisioning"
    save_state(st)
    done = set(st.get("done", []))
    for label, args, ps in provision_steps(st):
        if label in done:
            continue
        if label == "billing-link":
            info = gc.json(["projects", "describe", st["project"]], project_scoped=False)
            labels = info.get("labels", {})
            if labels.get("pdr-spike") != "g08" or info.get("parent"):
                raise Refused("the project is not the one this campaign created (labels/parent)")
            st["project_number"] = info["projectNumber"]
            st["timeline"]["first_resource_at"] = st["timeline"].get("first_resource_at") or info.get("createTime")
            save_state(st)
        gc.run(args, project_scoped=ps)
        if label == "project":
            st["timeline"]["project_created_at"] = iso()
        done.add(label)
        st["done"] = sorted(done)
        save_state(st)
    if "budget" not in done:
        r = gc.run(budget_args(st), project_scoped=False, check=False)
        st["budget"] = "created" if r.returncode == 0 else f"failed rc={r.returncode} (owner may create it in the console)"
        done.add("budget"); st["done"] = sorted(done); save_state(st)
    if "audit-logs" not in done:
        pol = gc.json(["projects", "get-iam-policy", st["project"]], project_scoped=False)
        f = CONFIG / "policy-audit.json"
        f.write_text(json.dumps(with_audit_config(pol)))
        gc.run(["projects", "set-iam-policy", st["project"], str(f)], project_scoped=False, quiet_stdout=True)
        done.add("audit-logs"); st["done"] = sorted(done); save_state(st)
    st["phase"] = "provisioned"
    st["timeline"]["provisioned_at"] = iso()
    save_state(st)
    return 0


def cmd_cases(a) -> int:
    st = load_state()
    if st.get("phase") not in ("provisioned", "cases"):
        print(f"phase is {st.get('phase')}")
        return 1
    gc = Gcloud(st)
    st["phase"] = "cases"
    st.setdefault("timeline", {})["cases_started_at"] = st["timeline"].get("cases_started_at") or iso()
    save_state(st)
    only = set(a.only.split(",")) if a.only else None
    res = run_cases(st, gc, only, a.reps)
    tag = res["run_tag"]
    evidence_write(f"cases-{tag}.json", res, st)
    red = Redactor(st)
    with open(EVIDENCE / f"requests-{tag}.jsonl", "w") as fh:
        for r in REC.rows:
            fh.write(red(json.dumps(r, sort_keys=True)) + "\n")
    st["timeline"]["cases_finished_at"] = iso()
    st.setdefault("case_runs", []).append(tag)
    save_state(st)
    return 0


def cmd_iam_snapshot(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    n = names(st)
    snap = {"bucket": gc.json(["storage", "buckets", "get-iam-policy", f"gs://{n['bucket']}"]),
            "project": gc.json(["projects", "get-iam-policy", st["project"]], project_scoped=False),
            "roles": {r: gc.json(["iam", "roles", "describe", r]) for r in ROLES},
            "service_account_policies": {k: gc.json(["iam", "service-accounts", "get-iam-policy", n[f"sa_{k}"]]) for k in SAS},
            "keys": {k: gc.json(["iam", "service-accounts", "keys", "list", f"--iam-account={n[f'sa_{k}']}", "--managed-by=user"]) for k in SAS}}
    snap["bucket_config"] = gc.json(["storage", "buckets", "describe", f"gs://{n['bucket']}"])
    snap["database"] = gc.json(["firestore", "databases", "describe", f"--database={DATABASE}"])
    for k in ("etag",):
        snap["project"].pop(k, None)
    evidence_write("iam-snapshot.json", snap, st)
    return 0


def cmd_audit(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    n = names(st)
    out = {}
    for ident in ("holder", "auditor"):
        flt = (f'protoPayload.authenticationInfo.principalEmail="{n["sa_" + ident]}" AND '
               f'timestamp>="{st["timeline"].get("cases_started_at", iso())}"')
        rows = gc.json(["logging", "read", flt, "--limit=5000", "--freshness=1d"])
        agg: dict = {}
        for e in rows or []:
            p = e.get("protoPayload", {})
            k = f"{p.get('serviceName')} {p.get('methodName')} code={p.get('status', {}).get('code', 0)} log={e.get('logName', '').rsplit('%2F', 1)[-1]}"
            agg[k] = agg.get(k, 0) + 1
        out[ident] = {"entries": len(rows or []), "by_method_status": dict(sorted(agg.items()))}
    out["read_at"] = iso()
    evidence_write("audit-summary.json", out, st)
    print(json.dumps(out, indent=1)[:3000])
    return 0


def cmd_inventory(a) -> int:
    st = load_state()
    gc = Gcloud(st)
    p = st["project"]
    inv = {"at": iso()}
    desc = gc.run(["projects", "describe", p, "--format=json(lifecycleState,labels,parent)"], project_scoped=False, check=False)
    inv["project"] = json.loads(desc.stdout) if desc.returncode == 0 else f"describe rc={desc.returncode}"
    if desc.returncode == 0 and json.loads(desc.stdout).get("lifecycleState") == "ACTIVE":
        for label, args in (("buckets", ["storage", "buckets", "list", "--format=json(name)"]),
                            ("firestore", ["firestore", "databases", "list", "--format=json(name)"]),
                            ("service_accounts", ["iam", "service-accounts", "list", "--format=json(email)"]),
                            ("custom_roles", ["iam", "roles", "list", "--format=json(name,deleted)"]),
                            ("apis", ["services", "list", "--enabled", "--format=json(config.name)"])):
            r = gc.run(args, check=False)
            inv[label] = json.loads(r.stdout) if r.returncode == 0 else f"rc={r.returncode}"
    bl = gc.run(["billing", "projects", "describe", p, "--format=json(billingEnabled)"], project_scoped=False, check=False)
    inv["billing"] = json.loads(bl.stdout) if bl.returncode == 0 else f"rc={bl.returncode}"
    evidence_write(f"inventory-{a.label}.json", inv, st)
    print(Redactor(st)(json.dumps(inv, indent=1)))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spike.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init"); i.add_argument("--billing-account", required=True); i.add_argument("--account", required=True)
    i.add_argument("--force", action="store_true")
    sub.add_parser("plan"); sub.add_parser("preflight"); sub.add_parser("provision"); sub.add_parser("audit")
    sub.add_parser("iam-snapshot")
    c = sub.add_parser("cases"); c.add_argument("--only"); c.add_argument("--reps", type=int, default=3)
    v = sub.add_parser("inventory"); v.add_argument("--label", default="now")
    a = ap.parse_args(argv)
    return {"init": cmd_init, "plan": cmd_plan, "preflight": cmd_preflight, "provision": cmd_provision,
            "cases": cmd_cases, "audit": cmd_audit, "inventory": cmd_inventory, "iam-snapshot": cmd_iam_snapshot}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())

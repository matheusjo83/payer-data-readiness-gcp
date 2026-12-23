#!/usr/bin/env python3
"""GitHub Actions workflow policy (backlog 0.2-12; brief §3, §11; doc 12).

    python3 tools/checks/check_workflows.py

Parses every workflow with PyYAML and applies two rule sets.

Active workflows (`.github/workflows/`), which run on GitHub today:
  W1  no `id-token` permission anywhere, no Google authentication, no terraform plan/apply/
      destroy/import, no gcloud: CI is offline;
  W2  top-level `permissions` is exactly `contents: read`;
  W3  no `pull_request_target`, no `workflow_run`, no secrets referenced;
  W4  no `schedule` trigger: no pipeline runs on a timer (owner decision 2026-12-21).

Infrastructure templates (`infra/github/workflow-templates/`), inactive until a gate copies them:
  T1  triggered only by `workflow_dispatch` (infrastructure never runs automatically);
  T2  top-level `permissions` is `{}` or `contents: read`; `id-token: write` only at job level,
      only on a job with an `environment`, and the (environment, workflow file) pair must be one the
      WIF condition admits (infra/iam/policy.json `github.environments`);
  T3  every job that can obtain a token runs only on `refs/heads/main` (an `if:` that tests it);
  T4  Google authentication only through Workload Identity Federation from repository variables:
      no `credentials_json`, no literal provider or service account;
  T5  a top-level `concurrency` group without cancel-in-progress (a cancelled run would skip its
      cleanup steps).

Both:
  P1  every `uses:` is pinned to a 40-hex commit SHA (local `./` actions excepted);
  P2  every job has `timeout-minutes`.

Exit 1 on any finding.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTIVE = ROOT / ".github" / "workflows"
TEMPLATES = ROOT / "infra" / "github" / "workflow-templates"
POLICY = ROOT / "infra" / "iam" / "policy.json"

SHA_PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
OFFLINE_FORBIDDEN = re.compile(r"google-github-actions/(auth|setup-gcloud)|\bgcloud\b|"
                               r"\bterraform\s+(plan|apply|destroy|import)\b")
MAIN_ONLY = re.compile(r"github\.ref\s*==\s*'refs/heads/main'")
CANDIDATE = "candidate.yml"
CANDIDATE_ENV = "gcp-candidate"
CANDIDATE_PERMS = {"contents": "read", "issues": "read"}
CANDIDATE_V2 = "candidate-v2.yml"
V2_JOBS = {"build": ("gcp-candidate-build", {"contents": "read"}),
           "execute": ("gcp-candidate", {"contents": "read", "actions": "read"})}
V2_DRIVER = re.compile(r"^/usr/bin/python3 -I tools/security/gate/candidate_run\.py (build|run|cleanup) ")
V2_PIN = r"""/usr/bin/python3 -I -S -B -c '
import hashlib, json, pathlib
read = lambda p: pathlib.Path(p).read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
names = sorted(read("tools/security/gate/bundle.txt").decode("ascii").split())
bundle = sha("".join(f"{n}\0{sha(read(n))}\n" for n in names).encode())
if bundle != json.loads(read("security/trust/gcp.json"))["verifier_pin"]["sha256"]:
    raise SystemExit("refused: verifier_divergent")
'
/usr/bin/python3 -I -S -B tools/security/gate/producers.py
"""
# nothing else, so no `env`, `defaults`, `container` or `services` can act before that step
V2_KEYS = {"name", "on", True, "permissions", "concurrency", "jobs"}
V2_JOB_KEYS = {"needs", "if", "environment", "runs-on", "timeout-minutes", "permissions", "outputs", "steps"}
V2_CLEANUP_IF = "always() && steps.pin.outcome == 'success'"
V2_EXPECTED_ENV = {"EXPECTED_IMAGE_ID": "${{ needs.build.outputs.image_id }}",
                   "EXPECTED_ARTIFACT_SHA256": "${{ needs.build.outputs.artifact_sha256 }}"}
CANDIDATE_DRIVER = re.compile(r"^/usr/bin/python3 -I tools/security/gate/candidate_run\.py (prepare|execute|cleanup) ")
CANDIDATE_ACTIONS = ("actions/checkout@", "actions/upload-artifact@")
CANDIDATE_MAX_TIMEOUT = 240


def triggers(doc: dict) -> dict:
    # PyYAML (YAML 1.1) reads the key `on` as boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {k: None for k in on}
    return on or {}


def allowed_pairs() -> set[tuple[str, str]]:
    policy = json.loads(POLICY.read_text())
    envs = policy["github"]["environments"]
    pairs = set()
    for name, env in envs.items():
        for wf in env["workflows"]:
            pairs.add((name, wf))
    return pairs


def _steps(job: dict) -> list[dict]:
    return [s for s in job.get("steps") or [] if isinstance(s, dict)]


def common(path: str, doc: dict) -> list[str]:
    out = []
    for jid, job in (doc.get("jobs") or {}).items():
        if "timeout-minutes" not in job and "uses" not in job:
            out.append(f"{path}: job {jid}: P2 no timeout-minutes")
        uses = [job["uses"]] if "uses" in job else []
        uses += [s["uses"] for s in _steps(job) if "uses" in s]
        for u in uses:
            if not u.startswith("./") and not SHA_PIN.match(u):
                out.append(f"{path}: job {jid}: P1 action not pinned by SHA: {u}")
    return out


def check_active(path: str, text: str, doc: dict) -> list[str]:
    out = common(path, doc)
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    perms = [doc.get("permissions")] + [j.get("permissions") for j in (doc.get("jobs") or {}).values()]
    if any(isinstance(x, dict) and "id-token" in x for x in perms) or doc.get("permissions") == "write-all":
        out.append(f"{path}: W1 id-token permission in an active workflow")
    if OFFLINE_FORBIDDEN.search(code):
        out.append(f"{path}: W1 cloud authentication or terraform plan/apply in an active workflow")
    if doc.get("permissions") != {"contents": "read"}:
        out.append(f"{path}: W2 top-level permissions must be exactly contents: read")
    widen_ok = (({"contents": "read"}, {}, CANDIDATE_PERMS, V2_JOBS["execute"][1]) if Path(path).name == CANDIDATE
                else ({"contents": "read"}, {}))
    for jid, job in (doc.get("jobs") or {}).items():
        if "permissions" in job and job["permissions"] not in widen_ok:
            out.append(f"{path}: job {jid}: W2 job widens permissions")
    t = triggers(doc)
    for bad in ("pull_request_target", "workflow_run"):
        if bad in t:
            out.append(f"{path}: W3 trigger {bad}")
    if "secrets." in code:
        out.append(f"{path}: W3 secrets referenced")
    if "schedule" in t:
        out.append(f"{path}: W4 trigger schedule (no pipeline runs on a timer)")
    return out


def check_template(path: str, name: str, text: str, doc: dict, pairs: set) -> list[str]:
    out = common(path, doc)
    t = triggers(doc)
    if set(t) != {"workflow_dispatch"}:
        out.append(f"{path}: T1 triggers {sorted(map(str, t))} (only workflow_dispatch)")
    top = doc.get("permissions")
    if top not in ({}, {"contents": "read"}):
        out.append(f"{path}: T2 top-level permissions must be {{}} or contents: read")
    for jid, job in (doc.get("jobs") or {}).items():
        perms = job.get("permissions") or {}
        env = job.get("environment")
        env_name = env.get("name") if isinstance(env, dict) else env
        if perms.get("id-token") == "write":
            if not env_name:
                out.append(f"{path}: job {jid}: T2 id-token without an environment")
            elif (env_name, name) not in pairs:
                out.append(f"{path}: job {jid}: T2 environment {env_name!r} is not admitted for {name} by the WIF condition")
            if not MAIN_ONLY.search(str(job.get("if", ""))):
                out.append(f"{path}: job {jid}: T3 token job not restricted to refs/heads/main")
        elif "id-token" in perms:
            out.append(f"{path}: job {jid}: T2 id-token must be write or absent")
        for s in _steps(job):
            if "google-github-actions/auth" in s.get("uses", ""):
                w = s.get("with") or {}
                if "credentials_json" in w:
                    out.append(f"{path}: job {jid}: T4 credentials_json (a key) is forbidden")
                for k in ("workload_identity_provider", "service_account"):
                    v = str(w.get(k, ""))
                    if not v.startswith("${{ vars."):
                        out.append(f"{path}: job {jid}: T4 {k} must come from a repository variable")
                if perms.get("id-token") != "write":
                    out.append(f"{path}: job {jid}: T4 Google authentication in a job without id-token")
    conc = doc.get("concurrency")
    if not isinstance(conc, dict) or not conc.get("group") or conc.get("cancel-in-progress") is not False:
        out.append(f"{path}: T5 top-level concurrency group with cancel-in-progress: false is required")
    return out


def check_candidate(path: str, doc: dict) -> list[str]:
    """SIGN.3-GH (doc 56): the candidate workflow. C1 dispatch only; C2 every job in the `gcp-candidate` environment and
    guarded to main; C3 job permissions exactly contents/issues read; C4 non-cancelling concurrency and a bounded
    timeout; C5 only checkout (no persisted credentials, full history) and upload-artifact (the system interpreter
    measured by the trust loader runs the driver), never a
    cache or a downloaded artifact; C6 every `run` is the driver with a fixed subcommand and no `${{` interpolation
    (inputs reach the driver through `env` only); C7 a cleanup step that runs always."""
    out = []
    if set(triggers(doc)) != {"workflow_dispatch"}:
        out.append(f"{path}: C1 candidate workflow must be workflow_dispatch only")
    conc = doc.get("concurrency")
    if not isinstance(conc, dict) or not conc.get("group") or conc.get("cancel-in-progress") is not False:
        out.append(f"{path}: C4 concurrency group with cancel-in-progress: false is required")
    for jid, job in (doc.get("jobs") or {}).items():
        env = job.get("environment")
        if (env.get("name") if isinstance(env, dict) else env) != CANDIDATE_ENV:
            out.append(f"{path}: job {jid}: C2 environment must be {CANDIDATE_ENV}")
        if not MAIN_ONLY.search(str(job.get("if", ""))):
            out.append(f"{path}: job {jid}: C2 job not restricted to refs/heads/main")
        if job.get("permissions") != CANDIDATE_PERMS:
            out.append(f"{path}: job {jid}: C3 job permissions must be exactly contents: read, issues: read")
        t = job.get("timeout-minutes")
        if not isinstance(t, int) or not 1 <= t <= CANDIDATE_MAX_TIMEOUT:
            out.append(f"{path}: job {jid}: C4 timeout-minutes must be 1..{CANDIDATE_MAX_TIMEOUT}")
        cleanup = False
        for s in _steps(job):
            if "uses" in s:
                u = s["uses"]
                if not u.startswith(CANDIDATE_ACTIONS):
                    out.append(f"{path}: job {jid}: C5 action not allowed in the candidate workflow: {u}")
                w = s.get("with") or {}
                if u.startswith("actions/checkout@") and (w.get("persist-credentials") is not False or w.get("fetch-depth") != 0):
                    out.append(f"{path}: job {jid}: C5 checkout needs persist-credentials: false and fetch-depth: 0")
            if "run" in s:
                r = str(s["run"]).strip()
                if "${{" in r or "\n" in r or not CANDIDATE_DRIVER.match(r):
                    out.append(f"{path}: job {jid}: C6 run must be one driver call without expression interpolation")
                elif " cleanup " in f" {r} " and str(s.get("if", "")).strip() == "always()":
                    cleanup = True
        if not cleanup:
            out.append(f"{path}: job {jid}: C7 no cleanup step with if: always()")
    return out


def is_v2(doc: dict) -> bool:
    return set((doc.get("jobs") or {})) == set(V2_JOBS)


def check_candidate_v2(path: str, doc: dict) -> list[str]:
    """B2 (ADR 0019): two jobs. `build` in `gcp-candidate-build` with `contents: read`; `execute` needs `build`, in
    `gcp-candidate` with `contents: read` and `actions: read` (approval history), and receives the expected image ID
    and artifact digest only from the build job's outputs. C1, C2, C3, C4, C6 and C7 as for v1; C5 adds: no
    `download-artifact` (B2 rebuilds; no image transfer); C9 the execute job's expected values come from
    `needs.build.outputs` exactly; C10 (GATE-PIN, doc 80) the step after the checkout is exactly `V2_PIN`, unconditional, with
    nothing at job or workflow level that could act before it; C7 changes: the cleanup runs always, except when that step refused."""
    out = []
    if set(triggers(doc)) != {"workflow_dispatch"}:
        out.append(f"{path}: C1 candidate workflow must be workflow_dispatch only")
    conc = doc.get("concurrency")
    if not isinstance(conc, dict) or not conc.get("group") or conc.get("cancel-in-progress") is not False:
        out.append(f"{path}: C4 concurrency group with cancel-in-progress: false is required")
    jobs = doc.get("jobs") or {}
    if set(jobs) != set(V2_JOBS):
        return out + [f"{path}: C2 jobs must be exactly build and execute"]
    needs = jobs["execute"].get("needs")
    if needs not in ("build", ["build"]):
        out.append(f"{path}: job execute: C2 must need build")
    for jid, (env_name, perms) in V2_JOBS.items():
        job = jobs[jid]
        env = job.get("environment")
        if (env.get("name") if isinstance(env, dict) else env) != env_name:
            out.append(f"{path}: job {jid}: C2 environment must be {env_name}")
        if not MAIN_ONLY.search(str(job.get("if", ""))):
            out.append(f"{path}: job {jid}: C2 job not restricted to refs/heads/main")
        if job.get("permissions") != perms:
            out.append(f"{path}: job {jid}: C3 job permissions must be exactly {perms}")
        t = job.get("timeout-minutes")
        if not isinstance(t, int) or not 1 <= t <= CANDIDATE_MAX_TIMEOUT:
            out.append(f"{path}: job {jid}: C4 timeout-minutes must be 1..{CANDIDATE_MAX_TIMEOUT}")
        cleanup = False
        steps = _steps(job)
        if len(steps) < 2 or not str(steps[0].get("uses", "")).startswith("actions/checkout@") or set(steps[1]) != {"name", "id", "run"} \
                or steps[1]["id"] != "pin" or steps[1]["run"] != V2_PIN \
                or set(job) - V2_JOB_KEYS or set(doc) - V2_KEYS or job.get("runs-on") != "ubuntu-24.04":
            out.append(f"{path}: job {jid}: C10 the gate must be verified against the anchor right after the checkout")
        for s in steps[:1] + steps[2:]:
            if "uses" in s:
                u = s["uses"]
                if not u.startswith(CANDIDATE_ACTIONS):
                    out.append(f"{path}: job {jid}: C5 action not allowed in the candidate workflow: {u}")
                w = s.get("with") or {}
                if u.startswith("actions/checkout@") and (w.get("persist-credentials") is not False or w.get("fetch-depth") != 0):
                    out.append(f"{path}: job {jid}: C5 checkout needs persist-credentials: false and fetch-depth: 0")
            if "run" in s:
                r = str(s["run"]).strip()
                if "${{" in r or "\n" in r or not V2_DRIVER.match(r):
                    out.append(f"{path}: job {jid}: C6 run must be one driver call without expression interpolation")
                elif " cleanup " in f" {r} " and str(s.get("if", "")).strip() == V2_CLEANUP_IF:
                    cleanup = True
                elif jid == "execute" and " run " in f" {r} ":
                    envs = s.get("env") or {}
                    for k, v in V2_EXPECTED_ENV.items():
                        if envs.get(k) != v:
                            out.append(f"{path}: job execute: C9 {k} must be {v}")
                elif jid == "execute" or " build " not in f" {r} ":
                    out.append(f"{path}: job {jid}: C6 unexpected driver subcommand")
        if not cleanup:
            out.append(f"{path}: job {jid}: C7 no cleanup step with if: {V2_CLEANUP_IF}")
    return out


def check_file(p: Path, active: bool, pairs: set) -> list[str]:
    rel = str(p.relative_to(ROOT))
    text = p.read_text()
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"{rel}: YAML error: {exc}"]
    if not isinstance(doc, dict) or "jobs" not in doc:
        return [f"{rel}: not a workflow"]
    out = check_active(rel, text, doc) if active else check_template(rel, p.name, text, doc, pairs)
    if p.name in (CANDIDATE, CANDIDATE_V2):
        out += check_candidate_v2(rel, doc) if is_v2(doc) else check_candidate(rel, doc)
        reviewed = [t.read_bytes() for t in (TEMPLATES / CANDIDATE, TEMPLATES / CANDIDATE_V2) if t.exists()]
        if active and (p.name != CANDIDATE or p.read_bytes() not in reviewed):
            out.append(f"{rel}: C8 the active candidate workflow must be byte-identical to a reviewed template")
    return out


def main() -> int:
    pairs = allowed_pairs()
    out, n = [], 0
    for folder, active in ((ACTIVE, True), (TEMPLATES, False)):
        for p in sorted(folder.glob("*.y*ml")) if folder.exists() else []:
            n += 1
            out += check_file(p, active, pairs)
    for f in out:
        print(f, file=sys.stderr)
    print(f"workflows: {n} file(s), {len(out)} finding(s)")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())

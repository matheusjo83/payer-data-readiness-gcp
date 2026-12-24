"""Candidate run driver for a GitHub-hosted runner (A24A-SIGN.3-GH; doc 56). pdr: security-relevant

Orchestrates the existing gate modules inside one ephemeral job of `.github/workflows/candidate.yml`. It adds no
decision of its own: every allow/deny comes from `runner_trust`, `run_binding`, SG4 and SG5.

    prepare  run context (main only) -> trust anchor from main (rollback checked) -> pinned policy from the same commit
             -> candidate pipeline (SG0-SG3; produces the unsigned record and the stage evidence)
             -> run envelope with a fresh nonce -> review files (record, envelope, human summary) for the owner
    execute  same context, trust and policy -> wait for exactly one SSHSIG in the tracking issue (untrusted transport)
             -> SG5 (which calls SG4 with the run envelope) -> controlled `docker run` of the exact approved ID:
             --pull=never, --platform, --network=none, --read-only, --cap-drop=ALL, no-new-privileges, --user=10001:10001;
             the only writable place added is /tmp: 64 MB in memory, noexec, nosuid, nodev, private to that user (doc 86).
             No health check of the image runs (doc 98).
             No swap, output sanitized and bounded, exact command in the evidence: `container_run` (doc 90)
    cleanup  container and work files removed; always runs (success, failure, cancellation)

Fail closed: any error, timeout or cancellation ends with a non-zero exit and a reason code; nothing executes.
No candidate pipeline is registered in this change (`PIPELINES` is empty): each candidate gets its pipeline in its
own authorized brief. Approvals stay disabled in the committed policy, so SG4 refuses every run until the owner
enables them in a reviewed change. Issue comments are data only: never interpolated into a command.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import container_run as CN  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import producers as PR  # noqa: E402
from tools.security.gate import run_binding as RB  # noqa: E402
from tools.security.gate import runner_trust as RT  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402
from tools.security.gate import sg4_approval as SG4  # noqa: E402
from tools.security.gate import sg5_preexec as SG5  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402

POLICY_PATH = "tools/security/gate/policy.json"
PIPELINES: dict = {}            # candidate id -> callable(ctx, trust, pol, workdir) -> {"record": bytes, "evidence": dict, "entry_point": str}
MAX_WAIT_MINUTES = 180
POLL_SECONDS = 30
MAX_API_BYTES = 1 << 20
VALIDITY_HOURS = 3
_CANDIDATE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
CONTAINER_FLAGS = ["--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                   "--pids-limit=512", "--memory=4g", "--memory-swap=4g", "--user=10001:10001",
                   "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001",
                   "--no-healthcheck"]  # what the image declares stays in the evidence (`what_runs`)


class CandidateError(RuntimeError):
    def __init__(self, msg: str, code: str):
        self.code = code
        super().__init__(msg)


class Cancelled(CandidateError):
    def __init__(self):
        super().__init__("run cancelled", "cancelled")


_cancel = {"flag": False}


def _on_signal(signum, frame):  # pragma: no cover - exercised through `cancelled`
    _cancel["flag"] = True


def install_signal_handlers() -> None:
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, _on_signal)


def cancelled() -> bool:
    return _cancel["flag"]


# ---------------------------------------------------------------------------------------------- trust
def load_policy(repo: Path, ctx: dict, trust: T.Trust, runner=subprocess.run) -> dict:
    """The policy blob of the run's commit, accepted only when it is the anchor's single policy pin."""
    data = RT._git(repo, "cat-file", "blob", f"{ctx['commit']}:{POLICY_PATH}", runner=runner)
    try:
        return P.load_pinned(data, trust["policy_pin"]["sha256"])
    except P.PolicyError as e:
        raise CandidateError(str(e), "policy_not_pinned") from None


def setup(repo: Path, env: dict, *, work_root: str, runner=subprocess.run, **trust_kw) -> tuple[dict, T.Trust, dict]:
    """Context, trust and policy; refuses before any download or build when the running code (`REPO`) is not the pinned one. The
    workflow already checked it before starting this file, which is itself pinned (GATE-PIN, doc 80)."""
    bad = PR.check(REPO)
    if bad:
        raise CandidateError(", ".join(n for _, n in bad), bad[0][0])
    try:
        ctx = RB.context_from_env(env)
        trust = RT.load(repo, ctx, work_root=work_root, runner=runner, **trust_kw)
    except (RB.BindingError, T.TrustError) as e:
        raise CandidateError(str(e), e.code) from None
    if SG4.verifier_identity(REPO) != trust["verifier_pin"]["sha256"]:
        raise CandidateError("the verifier bundle is not the one the anchor pins", "verifier_divergent")
    return ctx, trust, load_policy(repo, ctx, trust, runner=runner)


def _enc(o):
    """Evidence to JSON: stage records are bytes (their exact hashes matter), kept as base64."""
    if isinstance(o, (bytes, bytearray)):
        return {"b64": base64.b64encode(bytes(o)).decode("ascii")}
    if isinstance(o, dict):
        return {k: _enc(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_enc(v) for v in o]
    return o


def _dec(o):
    if isinstance(o, dict):
        if set(o) == {"b64"} and isinstance(o["b64"], str):
            return base64.b64decode(o["b64"], validate=True)
        return {k: _dec(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_dec(v) for v in o]
    return o


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------------------------------------- prepare
def prepare(repo: Path, env: dict, out: Path, *, candidate: str, now: dt.datetime, pipelines: dict | None = None,
            runner=subprocess.run, **trust_kw) -> dict:
    if not _CANDIDATE.match(candidate or ""):
        raise CandidateError("candidate id", "candidate_invalid")
    ctx, trust, pol = setup(repo, env, work_root=str(out / "work"), runner=runner, **trust_kw)
    _require_modality(trust, "sshsig")
    made = _pipeline(candidate, pipelines, ctx, trust, pol, out, repo)
    record = made["record"]
    runs = what_runs(made, env)
    envelope = RB.envelope(ctx, record, policy_sha256=pol["sha256"], now=now, hours=VALIDITY_HOURS)
    e = RB.parse(envelope)
    review = out / "review"
    _write(review / "record.json", record)
    _write(review / "envelope.json", envelope)
    _write(review / "summary.txt", (A.summary(record) + runs + review_text(e)).encode("ascii"))
    state = {"candidate": candidate, "entry_point": made["entry_point"], "nonce": e["nonce"], "issued_at": e["issued_at"],
             "envelope_sha256": hashlib.sha256(envelope).hexdigest(), "record_sha256": hashlib.sha256(record).hexdigest()}
    _write(out / "state" / "state.json", A.canonical(state))
    _write(out / "state" / "evidence.json", json.dumps(_enc(made["evidence"]), sort_keys=True).encode())
    return state


def what_runs(made: dict, env: dict) -> str:
    """For the approver (doc 97): entry point, command, health check and variables, only from the SG3 result the record names, and
    only when it is of the record's own image. Without it there is no review file and no approval text."""
    r = A.parse(made["record"])
    raws = ((made.get("evidence") or {}).get("stages") or {}).get("SG3") or []
    if len(raws) != 1 or r["evidence"]["stages"]["SG3"].get("results_sha256") != [hashlib.sha256(raws[0]).hexdigest()]:
        raise CandidateError("the record does not name exactly this image evidence", "review_incomplete")
    try:
        return SG3.review_text(raws[0], image_id=r["artifact"]["image_id"], config_digest=r["artifact"]["config_digest"],
                               secrets=[v for k, v in env.items() if CN.SECRET_NAME.search(k) and len(v) >= 8])
    except (SG3.ArchiveError, ValueError, TypeError, AttributeError, KeyError) as e:
        raise CandidateError(str(e) if isinstance(e, SG3.ArchiveError) else "image evidence malformed", "review_incomplete") from None


def _require_modality(trust: T.Trust, modality: str) -> None:
    """Each subcommand serves exactly one modality of the anchor; there is no fallback between them (ADR 0019)."""
    if getattr(trust, "modality", "sshsig") != modality:
        raise CandidateError(f"the anchor's modality is not {modality}", "modality_mismatch")


def spec_pipeline(repo: Path, runner=subprocess.run, tools=None, builds: int = 2):
    """R0: the generic pipeline of a candidate with a committed specification (build_pipeline)."""
    def pipe(ctx, trust, pol, work, *, candidate):
        spec = BP.load_spec(repo, ctx["commit"], candidate, runner)
        return BP.run(spec, ctx, trust, pol, work, repo=repo, now=C.read(C.SystemClock()), tools=tools, runner=runner,
                      builds=builds, clock=C.SystemClock())  # database freshness re-read at each use (doc 65)
    return pipe


def _pipeline(candidate: str, pipelines, ctx, trust, pol, out: Path, repo: Path | None = None, builds: int = 2) -> dict:
    if not _CANDIDATE.match(candidate or ""):
        raise CandidateError("candidate id", "candidate_invalid")
    table = PIPELINES if pipelines is None else pipelines
    pipe = table.get(candidate)
    try:
        if pipe is not None:
            made = pipe(ctx, trust, pol, out / "work")
        elif pipelines is None and repo is not None:
            made = spec_pipeline(repo, builds=builds)(ctx, trust, pol, out / "work", candidate=candidate)
        else:
            raise CandidateError(f"no pipeline registered for {candidate!r}", "pipeline_not_configured")
    except BP.PipelineError as e:
        raise CandidateError(f"pipeline: {e}", e.code) from None
    try:
        A.parse(made["record"])
    except (A.AuthorizationError, KeyError, TypeError) as e:
        raise CandidateError(f"pipeline record: {e}", "record_invalid") from None
    return made


def artifact_sha256(record: bytes) -> str:
    """Identity of everything the record says about the artifact (image, index, manifest, config, platform,
    components, build): two builds are the same artifact only when this digest is equal."""
    return hashlib.sha256(A.canonical(A.parse(record)["artifact"])).hexdigest()


# ---------------------------------------------------------------------------------------------- B2 (ADR 0019)
_HEX = re.compile(r"^[0-9a-f]{64}$")
_IMAGE = re.compile(r"^sha256:[0-9a-f]{64}$")


def build(repo: Path, env: dict, out: Path, *, candidate: str, pipelines: dict | None = None, runner=subprocess.run,
          **trust_kw) -> dict:
    """Job `build` (environment `gcp-candidate-build`): SG0-SG3 and the record; publishes the image ID and the
    artifact digest as job outputs and the exact approval comment the owner must give. Nothing executes."""
    ctx, trust, pol = setup(repo, env, work_root=str(out / "work"), runner=runner, **trust_kw)
    _require_modality(trust, "github-environment")
    made = _pipeline(candidate, pipelines, ctx, trust, pol, out, repo, builds=1)
    record = made["record"]
    runs = what_runs(made, env)
    image_id, digest = A.parse(record)["artifact"]["image_id"], artifact_sha256(record)
    comment = EA.required_comment(image_id, ctx["run_id"], ctx["run_attempt"])
    _write(out / "review" / "record.json", record)
    _write(out / "review" / "summary.txt", (A.summary(record) + runs + "\n".join([
        "--- Environment approval (ADR 0019; not equivalent to a hardware-key signature) ---",
        f"Artifact SHA-256: {digest}",
        f"Approve the environment {trust.environment} only after reviewing this evidence, with the comment:",
        f"  {comment}",
        "If the run is re-attempted, the attempt number changes and a new approval with the new number is required.",
    ]) + "\n").encode("ascii"))
    outputs = {"image_id": image_id, "artifact_sha256": digest}
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="ascii") as f:
            f.write("".join(f"{k}={v}\n" for k, v in outputs.items()))
    return outputs


def _approvals(fetch_approvals, ctx) -> list:
    try:
        return fetch_approvals(ctx)
    except (OSError, ValueError) as e:
        raise CandidateError(f"approval listing unavailable: {e}", "approval_listing_unavailable") from None


def run_approved(repo: Path, env: dict, out: Path, *, candidate: str, expected_image: str, expected_artifact: str,
                 fetch_approvals, clock, resolver, inspect=SG5.docker_inspect_id, docker=CN.stream,
                 pipelines: dict | None = None, is_cancelled=cancelled, runner=subprocess.run, verifier_root: Path = REPO,
                 **trust_kw) -> dict:
    """Job `execute` (environment `gcp-candidate`, B2): rebuild on this runner (no image transfer), require the same
    artifact identity as the `build` job, verify the environment approval bound to that image, run and attempt
    (SG4 through SG5), then run exactly the gated image. Any divergence or missing evidence refuses."""
    if not _IMAGE.match(expected_image or "") or not _HEX.match(expected_artifact or ""):
        raise CandidateError("expected image ID or artifact digest missing or malformed", "build_outputs_invalid")
    ctx, trust, pol = setup(repo, env, work_root=str(out / "work"), runner=runner, **trust_kw)
    _require_modality(trust, "github-environment")
    # (a) early check: refuse an approval that does not name this image, run and attempt before spending a rebuild.
    # It never replaces the final SG4 check below, which binds the approval to the artifact actually executed.
    early = EA.check(_approvals(fetch_approvals, ctx), image_id=expected_image, context=ctx, approvers=list(trust.approvers),
                     environment=trust.environment)
    if early:
        raise CandidateError(f"approval refused before the rebuild: {','.join(sorted({c for c, _ in early}))}", early[0][0])
    if is_cancelled():
        raise Cancelled()
    # (b) the second independent build (another runner); compared with the build job's by image ID and artifact digest
    made = _pipeline(candidate, pipelines, ctx, trust, pol, out, repo, builds=1)
    record = made["record"]
    if A.parse(record)["artifact"]["image_id"] != expected_image or artifact_sha256(record) != expected_artifact:
        raise CandidateError("the rebuild is not the artifact the build job produced", "rebuild_divergent")
    if is_cancelled():
        raise Cancelled()
    approvals = _approvals(fetch_approvals, ctx)  # read again: a rejection added during the rebuild still refuses
    res = SG5.check(made["entry_point"], reference=expected_image, pol=pol, inspect=inspect,
                    source=lambda _id: (record, None, made["evidence"]), resolver=resolver, trust=trust, clock=clock,
                    verifier_root=verifier_root, approval={"approvals": approvals, "context": ctx})
    _write(out / "review" / "record.json", record)
    _write(out / "review" / "sg5.json", json.dumps(res, sort_keys=True, default=str).encode())
    if res.get("status") != "pass":
        codes = ",".join(sorted({r.get("code", "?") for r in res.get("reasons", [])})) or "sg5_refused"
        raise CandidateError(f"SG5 refused: {codes}", "sg5_refused")
    if is_cancelled():
        raise Cancelled()
    _write(out / "review" / "what-runs.txt", what_runs(made, env).encode("ascii"))
    name = f"pdr-candidate-{ctx['run_id']}-{ctx['run_attempt']}"
    argv = SG5.run_argv(SG5.approved(res), ["docker", "run", "--name", name, *CONTAINER_FLAGS], [])
    return _start(argv, out, env, docker, is_cancelled)


def _start(argv: list[str], out: Path, env: dict, docker, is_cancelled) -> dict:
    try:
        return CN.run(argv, flags=CONTAINER_FLAGS, write=lambda name, data: _write(out / "review" / name, data), env=env, docker=docker,
                      is_cancelled=is_cancelled)
    except CN.ContainerError as e:
        raise CandidateError(str(e), e.code) from None


def review_text(e: dict) -> str:
    return "\n".join([
        "--- Run envelope (sign THIS file: ssh-keygen -Y sign -n " + RB.RUN_NAMESPACE + " -f <sk key> envelope.json) ---",
        f"Repository: {e['repository']} (id {e['repository_id']})  Workflow: {e['workflow']}",
        f"Run: {e['run_id']} attempt {e['run_attempt']}  Commit: {e['commit']}",
        f"Record SHA-256: {e['authorization_sha256']}  Image: {e['image_id']}  Policy: {e['policy_sha256']}",
        f"Nonce: {e['nonce']}  Valid: {e['issued_at']} .. {e['expires_at']} (UTC)",
        "Before signing: compare the record SHA-256 and image ID above with the evidence you reviewed; "
        "paste only the armored signature in the tracking issue.",
    ]) + "\n"


# ---------------------------------------------------------------------------------------------- signature transport
def github_comments(repository: str, issue: int, token: str, *, since: str, opener=urllib.request.urlopen) -> list:
    """Issue comments as data (bounded). The repository comes from the run context, never from an input."""
    if not isinstance(issue, int) or isinstance(issue, bool) or not 1 <= issue < 10 ** 9:
        raise CandidateError("issue number", "issue_invalid")
    url = f"https://api.github.com/repos/{repository}/issues/{issue}/comments?per_page=100&since={since}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "pdr-security-gate"})
    with opener(req, timeout=30) as r:
        data = r.read(MAX_API_BYTES + 1)
    if len(data) > MAX_API_BYTES:
        raise CandidateError("comment listing too large", "signature_transport_invalid")
    try:
        out = json.loads(data)
    except ValueError:
        raise CandidateError("comment listing is not JSON", "signature_transport_invalid") from None
    return out if isinstance(out, list) else []


def wait_signature(fetch, *, after: str, wait_minutes: int, clock, sleep=time.sleep, is_cancelled=cancelled) -> bytes:
    if not 1 <= wait_minutes <= MAX_WAIT_MINUTES:
        raise CandidateError("wait window", "signature_timeout")
    deadline = C.read(clock) + dt.timedelta(minutes=wait_minutes)
    for _ in range(wait_minutes * 60 // POLL_SECONDS + 2):  # also bounded if the clock stalls
        if is_cancelled():
            raise Cancelled()
        status, sig = RB.signature_from_comments(fetch(), after=after)
        if status == "found":
            return sig
        if status == "ambiguous":
            raise CandidateError("more than one signature in the tracking issue", "signature_ambiguous")
        if status == "invalid":
            raise CandidateError("malformed comment listing", "signature_transport_invalid")
        if C.read(clock) >= deadline:
            raise CandidateError("no signature before the deadline", "signature_timeout")
        sleep(POLL_SECONDS)
    raise CandidateError("no signature within the poll budget", "signature_timeout")


# ---------------------------------------------------------------------------------------------- execute
def execute(repo: Path, env: dict, out: Path, *, fetch, clock, resolver, inspect=SG5.docker_inspect_id,
            docker=CN.stream, sleep=time.sleep, is_cancelled=cancelled, wait_minutes: int = 120,
            runner=subprocess.run, ssh_runner=None, verifier_root: Path = REPO, **trust_kw) -> dict:
    ctx, trust, pol = setup(repo, env, work_root=str(out / "work"), runner=runner, **trust_kw)
    _require_modality(trust, "sshsig")
    state = json.loads((out / "state" / "state.json").read_bytes())
    record = (out / "review" / "record.json").read_bytes()
    envelope = (out / "review" / "envelope.json").read_bytes()
    evidence = _dec(json.loads((out / "state" / "evidence.json").read_bytes()))
    if hashlib.sha256(envelope).hexdigest() != state["envelope_sha256"] or hashlib.sha256(record).hexdigest() != state["record_sha256"]:
        raise CandidateError("review files changed after prepare", "record_tampered")
    sig = wait_signature(fetch, after=state["issued_at"], wait_minutes=wait_minutes, clock=clock, sleep=sleep,
                         is_cancelled=is_cancelled)
    if is_cancelled():
        raise Cancelled()
    image_id = A.parse(record)["artifact"]["image_id"]
    res = SG5.check(state["entry_point"], reference=image_id, pol=pol, inspect=inspect,
                    source=lambda _id: (record, sig, evidence), resolver=resolver, trust=trust, clock=clock,
                    verifier_root=verifier_root, run={"envelope": envelope, "context": ctx, "nonce": state["nonce"]},
                    **({"runner": ssh_runner} if ssh_runner else {}))
    _write(out / "review" / "sg5.json", json.dumps(res, sort_keys=True, default=str).encode())
    if res.get("status") != "pass":
        codes = ",".join(sorted({r.get("code", "?") for r in res.get("reasons", [])})) or "sg5_refused"
        raise CandidateError(f"SG5 refused: {codes}", "sg5_refused")
    if is_cancelled():
        raise Cancelled()
    _write(out / "review" / "what-runs.txt", what_runs({"record": record, "evidence": evidence}, env).encode("ascii"))
    name = f"pdr-candidate-{ctx['run_id']}-{ctx['run_attempt']}"
    argv = SG5.run_argv(SG5.approved(res), ["docker", "run", "--name", name, *CONTAINER_FLAGS], [])
    return _start(argv, out, env, docker, is_cancelled)


def cleanup(out: Path, env: dict, *, docker=subprocess.run) -> None:
    """Remove the run's container (if any) and its private work files; never fails the job on its own."""
    rid, att = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
    if rid.isdigit() and att.isdigit():
        try:
            docker(["docker", "rm", "-f", f"pdr-candidate-{rid}-{att}"], capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
    for d in ("work", "state"):
        shutil.rmtree(out / d, ignore_errors=True)


# ---------------------------------------------------------------------------------------------- CLI


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("prepare")
    p1.add_argument("--candidate", required=True)
    p1.add_argument("--out", required=True)
    p2 = sub.add_parser("execute")
    p2.add_argument("--issue", required=True, type=int)
    p2.add_argument("--out", required=True)
    p2.add_argument("--wait-minutes", type=int, default=120)
    p3 = sub.add_parser("cleanup")
    p3.add_argument("--out", required=True)
    p4 = sub.add_parser("build")
    p4.add_argument("--candidate", required=True)
    p4.add_argument("--out", required=True)
    p5 = sub.add_parser("run")
    p5.add_argument("--candidate", required=True)
    p5.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    out, env = Path(a.out), dict(os.environ)
    install_signal_handlers()
    if os.path.realpath(sys.executable) != os.path.realpath(RT.INTERPRETER) or not sys.flags.isolated:
        print("refused: interpreter_unpinned: run with /usr/bin/python3 -I", file=sys.stderr)
        return 2
    try:
        if a.cmd == "cleanup":
            cleanup(out, env)
            return 0
        if a.cmd == "prepare":
            prepare(REPO, env, out, candidate=a.candidate, now=C.read(C.SystemClock()))
            print("prepare: review files published; waiting for the owner's signature in the next step")
            return 0
        from tools.security.gate import oci_identity
        if a.cmd == "build":
            o = build(REPO, env, out, candidate=a.candidate)
            print(f"build: {o['image_id']} artifact {o['artifact_sha256']}; approval comment in summary.txt")
            return 0
        if a.cmd == "run":
            token = env.get("GH_TOKEN", "")
            res = run_approved(REPO, env, out, candidate=a.candidate, expected_image=env.get("EXPECTED_IMAGE_ID", ""),
                               expected_artifact=env.get("EXPECTED_ARTIFACT_SHA256", ""),
                               fetch_approvals=lambda ctx: EA.fetch(ctx["repository"], ctx["run_id"], token),
                               clock=C.SystemClock(), resolver=oci_identity.resolver())
            print(f"run: {res['status']} (exit code {res['returncode']}, output {res['output']})")
            return 0 if res["status"] == "pass" else 1
        ctx = RB.context_from_env(env)
        token = env.get("GH_TOKEN", "")
        fetch = lambda: github_comments(ctx["repository"], a.issue, token, since=json.loads((out / "state" / "state.json").read_bytes())["issued_at"])  # noqa: E731
        res = execute(REPO, env, out, fetch=fetch, clock=C.SystemClock(), resolver=oci_identity.resolver(), wait_minutes=a.wait_minutes)
        print(f"execute: {res['status']} (exit code {res['returncode']}, output {res['output']})")
        return 0 if res["status"] == "pass" else 1
    except (CandidateError, RB.BindingError, T.TrustError) as e:
        print(f"refused: {getattr(e, 'code', 'error')}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

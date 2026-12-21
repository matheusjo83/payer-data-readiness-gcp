"""SG2: controlled build. Static Dockerfile analysis plus a build authorization from the trusted
policy. pdr: security-relevant

Textual analysis alone cannot prove that a build executes nothing indirectly (a RUN may call a copied
script, a package manager runs maintainer scripts, a base image may carry ONBUILD triggers). So SG2
combines: (1) instruction-level analysis that flags what it can see; (2) a classification of every RUN
(`package-manager`, `download`, `gated-execution`, `indirect`, `plain`) where only `plain` is not a
finding; (3) a build authorization that must name the image, the exact Dockerfile SHA-256 and every
`review` finding, read from the trusted policy; and (4) the project entry points (build_and_scan.py,
reference_env.py) refuse to build without it (guard.py). With `build_authorizations` empty, no build is
authorized.

Findings:
- block: base image not pinned by digest (`FROM` with a tag or an ARG), `ADD` of a URL, downloads in
  RUN (curl, wget, python urllib/requests, pip/npm installs without hash pinning), DuckDB `INSTALL`/`LOAD`
  or the extension installer, execution of a gated artifact named in the policy (`java -jar`, extension
  files), blocked artifact hashes in the text, `--network=host`, `--security=insecure`;
- review: OS package managers (signed archives, versions unpinned), hash-pinned pip installs (wheels
  only is preferred), execution of a script copied from the build context (`indirect`), ONBUILD, and
  any RUN with a heredoc.
"""

from __future__ import annotations

import hashlib
import re

from tools.security.gate import policy as P
from tools.security.gate.contract import fail_closed, reason, result

_DIGEST_FROM = re.compile(r"@sha256:[0-9a-f]{64}\b")
_DOWNLOAD = re.compile(r"\b(curl|wget|fetch|aria2c)\b|urllib\.request|urlretrieve|requests\.get|Invoke-WebRequest|\bgit\s+clone\b")
_PIP = re.compile(r"\bpip3?\s+install\b|\bpython3?\s+-m\s+pip\s+install\b")
_NPM = re.compile(r"\b(npm|yarn|pnpm)\s+(install|add|ci)\b")
_PKG = re.compile(r"\b(apt-get|apt|apk|dnf|yum|microdnf|zypper)\s+(install|download|upgrade|add)\b")
# DuckDB statements are upper-case keywords followed by an extension name and a statement end; the
# Python API (`.install_extension`, `.load_extension`) and extension files are matched too.
_DUCKDB = re.compile(r"\b(?:FORCE\s+)?(?:INSTALL|LOAD)\s+'?[a-z_]+'?\s*(?:;|\"|'|$)|['\"](?:INSTALL|LOAD) ['\"]\s*\+|"
                     r"\.(?:install|load)_extension\(|duckdb_extensions\s+(?:install|verify)|\.duckdb_extension\b", re.M)
_GATED_EXEC = re.compile(r"\bjava\b[^\n]*-jar\b|\b(sh|bash|python3?|node)\s+(-[a-zA-Z]+\s+)*/?[\w./-]+\.(sh|py|js)\b|\./[\w./-]+")


def instructions(text: str) -> list[dict]:
    """Logical instructions (line continuations joined, heredocs kept with their RUN)."""
    out, buf, start, heredoc = [], "", 0, None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\n")
        if heredoc:
            buf += "\n" + line
            if line.strip() == heredoc:
                out.append({"line": start, "text": buf})
                buf, heredoc = "", None
            continue
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = n
        buf += ("\n" if buf else "") + line
        m = re.search(r"<<-?['\"]?([A-Za-z_]+)['\"]?\s*$", line)
        if m and buf.split(None, 1)[0].upper() == "RUN":
            heredoc = m.group(1)
            continue
        if line.rstrip().endswith("\\"):
            continue
        out.append({"line": start, "text": buf})
        buf = ""
    if buf:
        out.append({"line": start, "text": buf})
    for i in out:
        parts = i["text"].split(None, 1)
        i["op"], i["args"] = parts[0].upper(), (parts[1] if len(parts) > 1 else "")
    return out


_FROM_FLAG = re.compile(r"(?:^|,)from=([^,\s]+)")


def external_images(dockerfile: str) -> list[str]:
    """Every image the build would fetch from a registry (phase 0, doc 63): `FROM` bases that are not an earlier
    stage, and `COPY --from=` or `RUN --mount=...,from=` sources that are not a stage name or index. Each must be
    pinned by digest and free of build arguments; `scratch` fetches nothing. The pipeline pulls exactly these, each
    authorized by the trusted policy, before a build that may then not fetch anything (`--pull=false`).
    Raises ValueError on an unpinned or variable reference."""
    stages, refs = [], set()

    def external(ref: str, line: int) -> None:
        if ref.lower() in stages or ref.isdigit() or ref == "scratch":
            return
        if "$" in ref or not _DIGEST_FROM.search(ref):
            raise ValueError(f"line {line}: image {ref!r} is not pinned by digest")
        refs.add(ref)

    for ins in instructions(dockerfile):
        op, args, line = ins["op"], ins["args"], ins["line"]
        tokens = args.split()
        if op == "FROM":
            ref = next((t for t in tokens if not t.startswith("--")), "")
            if not ref:
                raise ValueError(f"line {line}: FROM without an image")
            external(ref, line)
            m = re.search(r"\bAS\s+(\S+)", args, re.I)
            if m:
                stages.append(m.group(1).lower())
        elif op in ("COPY", "ADD", "RUN"):
            for t in tokens:
                if not t.startswith("--"):
                    break
                if t.startswith("--from="):
                    external(t.split("=", 1)[1], line)
                elif t.startswith("--mount="):
                    for m in _FROM_FLAG.finditer(t[len("--mount="):]):
                        external(m.group(1), line)
    return sorted(refs)


def classify_run(args: str, gated_names: list[str]) -> tuple[str, list[str]]:
    kinds = []
    if _DUCKDB.search(args) or any(g and g in args for g in gated_names):
        kinds.append("gated-execution")
    if _DOWNLOAD.search(args) or (_PIP.search(args) and "--require-hashes" not in args) or _NPM.search(args):
        kinds.append("download")
    if _PKG.search(args):
        kinds.append("package-manager")
    if _PIP.search(args) and "--require-hashes" in args:
        kinds.append("pip-hashed")
    if _GATED_EXEC.search(args):
        kinds.append("indirect")
    if "<<" in args:
        kinds.append("heredoc")
    return (kinds[0] if kinds else "plain"), kinds


def analyse(dockerfile: str, p: dict) -> dict:
    gated = [b["name"].split()[0] + ".duckdb_extension" for b in p["blocked_artifacts"] if "v1." in b["name"] or "v2." in b["name"]]
    blocked_hashes = [b["sha256"] for b in p["blocked_artifacts"]]
    findings, runs, stages = [], [], []
    for ins in instructions(dockerfile):
        op, args, line = ins["op"], ins["args"], ins["line"]
        if op == "FROM":
            ref = args.split()[0]
            stage_ref = ref in stages
            m = re.search(r"\bAS\s+(\S+)", args, re.I)
            if m:
                stages.append(m.group(1))
            if not stage_ref and ("$" in ref or not _DIGEST_FROM.search(ref)) and ref != "scratch":
                findings.append({"line": line, "level": "block", "code": "base_not_pinned"})
        elif op == "ADD" and re.search(r"https?://", args):
            findings.append({"line": line, "level": "block", "code": "add_url"})
        elif op == "ONBUILD":
            findings.append({"line": line, "level": "review", "code": "onbuild"})
        elif op == "RUN":
            main, kinds = classify_run(args, gated)
            runs.append({"line": line, "kinds": kinds or ["plain"]})
            if re.search(r"--network=host|--security=insecure", args):
                findings.append({"line": line, "level": "block", "code": "run_privileged_network"})
            for k in kinds:
                level = {"gated-execution": "block", "download": "block", "package-manager": "review", "pip-hashed": "review",
                         "indirect": "review", "heredoc": "review"}[k]
                findings.append({"line": line, "level": level, "code": k})
        elif op in ("ENTRYPOINT", "CMD") and _DUCKDB.search(args):
            findings.append({"line": line, "level": "block", "code": "gated-execution-at-start"})
        if any(h in args for h in blocked_hashes):
            findings.append({"line": line, "level": "block", "code": "blocked_artifact_reference"})
    return {"sha256": hashlib.sha256(dockerfile.encode()).hexdigest(), "findings": findings, "runs": runs,
            "block": sum(f["level"] == "block" for f in findings), "review": sum(f["level"] == "review" for f in findings)}


def authorization(p: dict, image: str, dockerfile_sha256: str) -> dict | None:
    return next((a for a in p.get("build_authorizations", []) if a.get("image") == image and a.get("dockerfile_sha256") == dockerfile_sha256), None)


@fail_closed("SG2")
def check(subject: str, *, image: str, dockerfile: str, pol: dict) -> dict:
    p = pol["policy"]
    a = analyse(dockerfile, p)
    rs = [reason(f["code"], f"line {f['line']}") for f in a["findings"] if f["level"] == "block"]
    if any(b in image for b in p["blocked_image_names"]):
        rs.append(reason("image_blocked_by_policy", image))
    auth = authorization(p, image, a["sha256"]) if pol.get("trusted") else None
    if not pol.get("trusted"):
        rs.append(reason("policy_not_trusted", "restrict-only: no build can be authorized"))
    elif auth is None:
        rs.append(reason("build_not_authorized", "no build authorization for this image and Dockerfile in the trusted policy"))
    else:
        acked = {(r["code"], r["line"]) for r in auth.get("reviewed", [])}
        for f in a["findings"]:
            if f["level"] == "review" and (f["code"], f["line"]) not in acked:
                rs.append(reason("review_finding_not_acknowledged", f"{f['code']} line {f['line']}"))
    limits = ["static analysis of instructions; indirect execution (copied scripts, package maintainer scripts, ONBUILD of the base) "
              "is flagged, not proven absent; enforcement relies on the build entry points calling the guard"]
    return result("SG2", subject, reasons=rs, evidence={"image": image, "dockerfile": a, "authorization": bool(auth)}, policy=p, limits=limits)


def blocked_name(p: dict, image: str) -> bool:
    return any(b in image for b in p["blocked_image_names"]) or P.blocked_image(p, image) is not None

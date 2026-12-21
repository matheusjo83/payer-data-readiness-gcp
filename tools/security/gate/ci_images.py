"""State of the `images` check (A-24a-R3 §13; doc 45 §9). Standard library only. pdr: security-relevant

    python3 tools/security/gate/ci_images.py decide --event E --base HEAD^1 --head HEAD [--github-output F] [--summary F]
    python3 tools/security/gate/ci_images.py after-scan --evidence DIR [--github-output F] [--summary F]

States (the check's colour follows `conclusion`; a green check is never an image approval):

| state                          | conclusion | meaning                                                                   |
|--------------------------------|------------|---------------------------------------------------------------------------|
| not_applicable                 | success    | no changed path is an image input or security-relevant                    |
| static_evaluation_completed    | success    | only security tooling changed; static checks passed; nothing built        |
| static_evaluation_failed       | failure    | only security tooling changed; a static check failed                      |
| build_not_authorized           | failure    | image content changed (or a manual run) without a trusted authorization   |
| build_blocked                  | failure    | authorized, but SG2 found a blocking construct                            |
| build_authorized               | (pending)  | the build steps may run; the final state comes from `after-scan`          |
| candidate_recipe_static        | success    | only candidate Dockerfiles changed as image content; each matches exactly |
|                                |            | one trusted build authorization and passes SG2; static only, nothing built |
| scan_incomplete                | failure    | an image has no scan or no SBOM                                           |
| scan_failed                    | failure    | scanner failure: a scan result cannot be read or the summary is missing   |
| scan_rejected                  | failure    | scans complete and readable, the policy rejects them (Critical or KEV)    |
| artifact_not_approved          | failure    | scans complete, no rejecting finding, but no verified SG4 approval        |
| artifact_approved              | success    | SG1 passed and a verified SG4 approval exists for the built image ID      |

Trust: the policy comes from the pull request **base** commit (HEAD^1); when the base does not carry the
gate yet (bootstrap), the pull request's policy is used restrict-only (it can never authorize). The base
classifier copy is also run and its verdict united with this one (it can only add relevance). Fail
closed: no merge commit, a git error or an empty change list gives build_not_authorized.

Candidate recipes (doc 61): a `candidates/<id>/Dockerfile` is built only by the candidate pipeline
(`build_pipeline.py`, behind its own environment approvals), never by this workflow. When it is the only
image content changed, the check is static: the file at the merge commit must be a regular blob whose
SHA-256 matches exactly one `build_authorizations` entry of the trusted (base) policy, whose image is
`pdr-candidate/<id>:<tag>`, and SG2 must pass with that authorization. Deletion, a symlink, zero or several
matching entries, another candidate's image or any SG2 reason fails. The state is never `build_authorized`,
so no workflow step builds or scans. Any other image content in the same pull request keeps the project-image
path unchanged, and the candidate files are still judged.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # where this code comes from (the base commit copy when it exists)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
REPO = ROOT  # the tree under evaluation (--repo); set by main()

from tools.security.gate import exec_paths  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build  # noqa: E402
from tools.workflows import image_inputs as CLS  # noqa: E402

CONCLUSION = {"not_applicable": "success", "static_evaluation_completed": "success", "static_evaluation_failed": "failure",
              "build_not_authorized": "failure", "build_blocked": "failure", "build_authorized": "pending",
              "candidate_recipe_static": "success",
              "scan_incomplete": "failure", "scan_failed": "failure", "scan_rejected": "failure", "artifact_not_approved": "failure", "artifact_approved": "success"}
DOCKERFILES = ("runtime/images/api/Dockerfile", "runtime/images/generator/Dockerfile", "runtime/images/hapi-derived/Dockerfile",
               "runtime/images/pipeline/Dockerfile", "tools/equivalence/reference.Dockerfile")
RANK = {"other": 0, "security": 1, "image_content": 2}
CANDIDATE_DOCKERFILE = re.compile(r"^candidates/([a-z0-9][a-z0-9._-]{0,63})/Dockerfile$")


def git(*a: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, timeout=120)


def base_classifier(base: str) -> bool | None:
    """Verdict of the base commit's classifier copy (None when absent or failing)."""
    r = git("show", f"{base}:tools/workflows/image_inputs.py")
    if r.returncode != 0:
        return None
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "image_inputs.py"
        f.write_bytes(r.stdout)
        out = subprocess.run([sys.executable, "-I", str(f), "--base", base, "--head", "HEAD"], capture_output=True, text=True,
                             cwd=REPO, timeout=300)
    if out.returncode != 0:
        return None
    return out.stdout.strip().splitlines()[0] == "build=true" if out.stdout.strip() else None


def classify(base: str, head: str) -> dict | None:
    import os
    cwd = os.getcwd()
    try:
        os.chdir(REPO)
        return CLS.classify(base, head)
    finally:
        os.chdir(cwd)


def trusted_policy(base: str) -> dict:
    r = git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    commit = r.stdout.decode().strip()
    shown = git("show", f"{commit}:{P.POLICY_PATH}") if r.returncode == 0 else None
    if shown is not None and shown.returncode == 0:
        raw = json.loads(shown.stdout)
        from tools.security.gate.contract import digest
        return {"policy": P.validate(raw), "trusted": True, "ref": base, "commit": commit, "sha256": digest(raw)}
    return P.load_untrusted(REPO / P.POLICY_PATH)


def static_checks() -> list[str]:
    errs = []
    try:
        P.load_untrusted(REPO / P.POLICY_PATH)
    except (P.PolicyError, ValueError, OSError) as e:
        errs.append(f"policy of this change is invalid: {e}")
    errs += exec_paths.check(exec_paths.load_tree(REPO), json.loads((REPO / "tools/security/gate/exec_paths.json").read_text()))
    return errs


def dockerfile_report(pol: dict) -> dict:
    out = {}
    for f in DOCKERFILES:
        p = REPO / f
        if p.is_file():
            a = sg2_build.analyse(p.read_text(), pol["policy"])
            out[f] = {"block": a["block"], "review": a["review"], "codes": sorted({x["code"] for x in a["findings"]})}
    return out


def candidate_recipes(paths: list[str], head: str, pol: dict) -> tuple[str | None, list[dict]]:
    """Static judgement of candidate Dockerfiles: (failure state or None, per-file results). Never builds."""
    out, worst = [], None
    for path in sorted(paths):
        cid = CANDIDATE_DOCKERFILE.match(path).group(1)
        res: dict = {"path": path, "reasons": []}
        out.append(res)
        tree = git("ls-tree", head, "--", path).stdout.decode().split()
        if not tree:
            res["reasons"].append("deleted_or_absent: a candidate Dockerfile removal is not judged statically")
        elif tree[0] != "100644" or tree[1] != "blob":
            res["reasons"].append(f"not_a_regular_file: mode {tree[0]}")
        if res["reasons"]:
            worst = "build_not_authorized"
            continue
        blob = git("cat-file", "blob", f"{head}:{path}")
        if blob.returncode != 0:
            res["reasons"].append("unreadable")
            worst = "build_not_authorized"
            continue
        sha = hashlib.sha256(blob.stdout).hexdigest()
        res["sha256"] = sha
        if not pol.get("trusted"):
            res["reasons"].append("policy_not_trusted")
            worst = "build_not_authorized"
            continue
        hits = [a for a in pol["policy"]["build_authorizations"] if a.get("dockerfile_sha256") == sha]
        if len(hits) != 1:
            res["reasons"].append(f"build_authorizations_matching_sha256={len(hits)} (exactly one required)")
            worst = "build_not_authorized"
            continue
        image = str(hits[0].get("image"))
        res["image"] = image
        if not re.fullmatch(rf"pdr-candidate/{re.escape(cid)}:[A-Za-z0-9._-]+", image):
            res["reasons"].append(f"authorization_for_another_image: {image}")
            worst = "build_not_authorized"
            continue
        r = sg2_build.check(path, image=image, dockerfile=blob.stdout.decode("utf-8"), pol=pol)
        codes = sorted({x["code"] for x in r["reasons"]})
        if codes:
            res["reasons"] += codes
            if worst != "build_not_authorized":
                worst = "build_not_authorized" if "build_not_authorized" in codes else "build_blocked"
    return worst, out


def decide(event: str, base: str, head: str) -> dict:
    rec: dict = {"event": event, "evaluated": [], "not_evaluated": ["no image was built, scanned, executed or approved by this decision"]}
    if event != "pull_request":
        return {**rec, "state": "build_not_authorized", "reason": "manual run: a build needs a build authorization in the trusted policy"}
    if git("rev-parse", "--verify", "-q", f"{head}^2").returncode != 0:
        return {**rec, "state": "build_not_authorized", "reason": "HEAD is not the pull request merge commit: fail closed"}
    cats = classify(base, head)
    if not cats:
        return {**rec, "state": "build_not_authorized", "reason": "change list unavailable or empty: fail closed"}
    base_says = base_classifier(base)
    rec["classifier"] = {"base_copy_verdict": base_says, "categories": {k: sum(v == k for v in cats.values()) for k in RANK}}
    pol = trusted_policy(base)
    rec["policy"] = {"trusted": pol["trusted"], "from": "base commit" if pol["trusted"] else "this change (restrict-only, bootstrap)",
                     "version": pol["policy"]["version"], "sha256": pol["sha256"]}
    if any(p == P.POLICY_PATH for p in cats):
        rec["policy"]["changed_here"] = "the policy changed in this pull request; it is not in effect until merged and judges nothing here"
    worst = max(cats.values(), key=RANK.get)
    if worst == "other" and base_says is not True:
        rec["evaluated"].append("change classification (name and content of every changed path)")
        return {**rec, "state": "not_applicable", "reason": "no changed path is an image input or security-relevant"}
    rec["dockerfiles"] = dockerfile_report(pol)
    rec["evaluated"] += ["change classification", "static Dockerfile analysis (SG2, report only)"]
    cand = [p for p, c in cats.items() if c == "image_content" and CANDIDATE_DOCKERFILE.match(p)]
    if cand:
        cworst, rec["candidate_recipes"] = candidate_recipes(cand, head, pol)
        rec["evaluated"].append("candidate Dockerfiles: exact trusted build authorization and SG2 (static, never built here)")
        if cworst:
            return {**rec, "state": cworst, "reason": "a candidate Dockerfile is not exactly authorized by the trusted policy or fails SG2"}
        if not any(c == "image_content" for p, c in cats.items() if p not in cand):
            errs = static_checks()
            rec["evaluated"] += ["policy schema of this change", "execution-path inventory tripwire"]
            if errs:
                rec["static_errors"] = errs[:50]
                return {**rec, "state": "static_evaluation_failed", "reason": f"{len(errs)} static finding(s)"}
            return {**rec, "state": "candidate_recipe_static",
                    "reason": "only candidate Dockerfiles changed as image content; each exactly authorized; static only, nothing built"}
    if worst == "image_content":
        results = [sg2_build.check(f, image=f, dockerfile=(REPO / f).read_text(), pol=pol) for f in DOCKERFILES if (REPO / f).is_file()]
        codes = sorted({r["code"] for x in results for r in x["reasons"]})
        rec["sg2"] = codes
        if any(c in ("build_not_authorized", "policy_not_trusted") for c in codes):
            return {**rec, "state": "build_not_authorized", "reason": "image content changed; the trusted policy authorizes no build"}
        if codes:
            return {**rec, "state": "build_blocked", "reason": "SG2 blocking findings"}
        return {**rec, "state": "build_authorized", "reason": "every Dockerfile authorized by the trusted policy"}
    errs = static_checks()
    rec["evaluated"] += ["policy schema of this change", "execution-path inventory tripwire"]
    if errs:
        rec["static_errors"] = errs[:50]
        return {**rec, "state": "static_evaluation_failed", "reason": f"{len(errs)} static finding(s)"}
    return {**rec, "state": "static_evaluation_completed",
            "reason": "only security tooling changed; static checks passed; builds are not authorized, nothing built"}


def after_scan(evidence: Path) -> dict:
    rec: dict = {"evaluated": ["presence and readability of SBOMs and scans"]}
    summ = evidence / "images-summary.json"
    try:
        doc = json.loads(summ.read_text())
    except (OSError, ValueError):
        return {**rec, "state": "scan_failed", "reason": "images-summary.json missing or unreadable"}
    missing = [i["name"] for i in doc.get("images", []) if not (evidence / "scan" / f"{i['name']}.grype.json.gz").is_file()
               or not (evidence / i.get("sbom", "-")).is_file()]
    if not doc.get("images") or missing:
        return {**rec, "state": "scan_incomplete", "reason": f"missing scan or SBOM: {missing or 'no image'}"}
    crit = {i["name"]: i["scan"]["by_severity"].get("Critical", 0) for i in doc["images"]}
    kev = {i["name"]: len(i["scan"].get("kev") or []) for i in doc["images"]}
    rec["critical"], rec["kev"] = crit, kev
    if any(crit.values()) or any(kev.values()):
        return {**rec, "state": "scan_rejected", "reason": "the conventional scan reports Critical or KEV findings (zero-Critical gate, no exception)"}
    return {**rec, "state": "artifact_not_approved",
            "reason": "scans present; the compiled-component scan, SG1 and a verified SG4 approval are required and approvals are disabled"}


def emit(rec: dict, github_output: Path | None, summary: Path | None) -> int:
    rec["conclusion"] = CONCLUSION[rec["state"]]
    if github_output:
        with open(github_output, "a") as f:
            f.write(f"state={rec['state']}\nbuild={'true' if rec['state'] == 'build_authorized' else 'false'}\n")
    lines = [f"## images: `{rec['state']}` ({rec['conclusion']})", "", rec.get("reason", ""), "",
             "**Evaluated:** " + "; ".join(rec.get("evaluated", []) or ["nothing"]),
             "**Not evaluated:** " + "; ".join(rec.get("not_evaluated", [])), "",
             "A green images check is never an image approval (doc 45 §9).", "", "```json", json.dumps(rec, indent=1, sort_keys=True), "```"]
    if summary:
        with open(summary, "a") as f:
            f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 1 if rec["conclusion"] == "failure" else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--event", required=True)
    d.add_argument("--base", default="HEAD^1")
    d.add_argument("--head", default="HEAD")
    s = sub.add_parser("after-scan")
    s.add_argument("--evidence", type=Path, required=True)
    for x in (d, s):
        x.add_argument("--repo", type=Path, default=ROOT, help="tree under evaluation (default: this code's tree)")
        x.add_argument("--github-output", type=Path)
        x.add_argument("--summary", type=Path)
    a = ap.parse_args(argv)
    global REPO
    REPO = a.repo.resolve()
    rec_judge = "base commit copy" if REPO != ROOT else "this tree (bootstrap or local)"
    try:
        rec = decide(a.event, a.base, a.head) if a.cmd == "decide" else after_scan(a.evidence)
    except Exception as e:  # noqa: BLE001 - fail closed
        rec = {"state": "build_not_authorized" if a.cmd == "decide" else "scan_failed", "reason": f"internal error: {type(e).__name__}"}
    rec["judge_code"] = rec_judge
    rc = emit(rec, a.github_output, a.summary)
    if a.cmd == "decide" and rec["state"] == "build_authorized":
        return 0
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

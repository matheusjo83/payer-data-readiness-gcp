"""Reproducible reference environment for the equivalence harness (0.5-02 block A; doc 42 §2).

    python3 tools/equivalence/reference_env.py all [--root DIR]
    python3 tools/equivalence/reference_env.py verify [--root DIR] [--json out.json]
    python3 tools/equivalence/reference_env.py verify --static [--image-archive saved.tar] [--root DIR] [--json out.json]

Preventive security gate (A-24a-R3; doc 45): every step that would start a container, build an
image or install DuckDB extensions goes through tools/security/gate/guard.py first and is blocked
while no verified approval exists. `verify --static` runs no container, no build, no pip inside an
image, no INSTALL or LOAD and no download: it reads git objects, file digests, `docker image inspect`
metadata and, with `--image-archive` (a `docker image save` output), the image's files as data. It
reports `static` (passed / incomplete / failed) separately from `functional` (not executed /
blocked); it never replaces the functional check, which stays behind the gate.

Idempotent: each step verifies what exists and only builds what is missing; a mismatch is an
error (nothing is rebuilt over a wrong artifact). No cloud credentials, no personal paths: the
root is `--root`, else `$PDR_EQ_ROOT`, else `$XDG_CACHE_HOME/pdr-equivalence` (default
`~/.cache/pdr-equivalence`). Nothing is written to any existing repository.

Steps:
- `upstream`: shallow clone of the pinned tag into `<root>/upstream-v3.10.0`; HEAD must be the
  commit in upstream.lock, the tag object must be the one recorded there, and
  `git archive HEAD | sha256sum` must equal ARCHIVE_SHA256; the copy is then made read-only.
- `suite`: the SQL on FHIR suite at upstream's pinned commit (fhir/conformance.py SUITE_COMMIT),
  `tests/*.json` flattened as upstream does, checked by its tree digest; read-only.
- `image`: the reference image `pdreq-reference:v3.10.0` FROM the python:3.12-slim digest pinned in
  upstream.lock (the base upstream's own Python images use), with upstream's requirements
  installed from `reference-requirements.lock` (`--require-hashes --no-deps`). Python 3.12.16, the
  same patch as the candidate image. The pip freeze inside must equal the lock exactly.
- `extensions`: DuckDB 1.5.6 `ducklake` and `postgres_scanner`, installed once by the reference
  image and checked by digest; mounted read-only on both sides (no egress during a campaign).
- `venv` (optional): a host venv from any local Python 3.12.x with the same hashed lock (the A-22
  mode; with 3.12.15 it is the additional control of the patch-version variable).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.equivalence import provenance as P  # noqa: E402
from tools.security.gate import guard  # noqa: E402

HERE = Path(__file__).resolve().parent
LOCK = HERE / "reference-requirements.lock"
DOCKERFILE = HERE / "reference.Dockerfile"
ARCHIVE_SHA256 = "25855e9fdeedf42258c467d1736ae44e7c8944359dcfaa4f368499fde7dc6be6"  # git archive of 659ffa0 (A-22)
ARCHIVE_FILES = 340
SUITE_REPO = "FHIR/sql-on-fhir.js"
SUITE_COMMIT = "0821b673346bb859658dfc65f6b4808c23e028db"
SUITE_TREE = {"files": 22, "sha256": "7fe3a3e71c64429bd98c121cbc28342af7e1ec7f0f81d90c447297f6cc5b725e"}
IMAGE = "pdreq-reference:v3.10.0"
# DuckDB 1.5.6 extensions the lakehouse loads (ingestion/lakehouse.py INSTALL/LOAD). Neither image
# ships them and the campaign networks have no egress, so they are installed once from the public
# DuckDB extension repository and mounted read-only on both sides; DuckDB also checks their
# signatures when loading. Digests recorded at the first install (A-23).
DUCKDB_VERSION = "v1.5.6"
EXTENSIONS = {"ducklake.duckdb_extension": "ea906a0ffba2dabe96935e8ca19b5214b50640490a27db9139e86c5d369edb64",
              "postgres_scanner.duckdb_extension": "6706047a549bbb4b73afe6c81c87df2f6daf863545bf38b8af2fc2d60e501fc3"}
PYTHON_PATCH = "3.12.16"


class EnvError(RuntimeError):
    pass


def default_root() -> Path:
    if os.environ.get("PDR_EQ_ROOT"):
        return Path(os.environ["PDR_EQ_ROOT"])
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "pdr-equivalence"


def _git(*args, cwd=None, check=True) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if check and r.returncode != 0:
        raise EnvError(f"git {args[0]} failed: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def archive_sha256(copy: Path) -> str:
    p = subprocess.run(["git", "-C", str(copy), "archive", "HEAD"], capture_output=True)
    if p.returncode != 0:
        raise EnvError("git archive failed")
    return hashlib.sha256(p.stdout).hexdigest()


def verify_upstream(copy: Path) -> dict:
    pin = P.pinned()
    head = _git("rev-parse", "HEAD", cwd=copy)
    tag_obj = _git("rev-parse", f"refs/tags/{pin['tag']}", cwd=copy, check=False)
    files = len(_git("ls-files", cwd=copy).splitlines())
    digest = archive_sha256(copy)
    out = {"path_kind": "read-only shallow clone", "head": head, "tag_object": tag_obj, "files": files, "archive_sha256": digest}
    errs = []
    if head != pin["commit"]:
        errs.append("HEAD is not the pinned commit")
    if tag_obj != pin["tag_object"]:
        errs.append("tag object differs from upstream.lock")
    if digest != ARCHIVE_SHA256 or files != ARCHIVE_FILES:
        errs.append("archive digest or file count differs from the recorded one")
    if errs:
        raise EnvError("; ".join(errs))
    return out


def _clone_url(repository: str) -> str:
    """upstream.lock may hold the repository as a URL or as owner/name."""
    if repository.startswith("https://"):
        return repository if repository.endswith(".git") else repository + ".git"
    return f"https://github.com/{repository}.git"


def step_upstream(root: Path) -> dict:
    pin = P.pinned()
    copy = root / f"upstream-{pin['version']}"
    if not copy.exists():
        root.mkdir(parents=True, exist_ok=True)
        _git("clone", "--quiet", "--depth", "1", "--branch", pin["tag"], _clone_url(pin["repository"]), str(copy))
    out = verify_upstream(copy)
    for p in [copy, *copy.rglob("*")]:
        if not p.is_symlink():
            mode = p.stat().st_mode
            os.chmod(p, mode & ~0o222)
    return out


def step_suite(root: Path) -> dict:
    d = root / f"sof-suite-{SUITE_COMMIT[:8]}"
    if not d.exists():
        url = f"https://codeload.github.com/{SUITE_REPO}/tar.gz/{SUITE_COMMIT}"
        tmp = Path(tempfile.mkdtemp(prefix=".suite-", dir=root))
        with urllib.request.urlopen(url, timeout=120) as r:
            data = r.read()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for m in tar.getmembers():
                parts = Path(m.name).parts
                if m.isfile() and len(parts) == 3 and parts[1] == "tests" and parts[2].endswith(".json"):
                    (tmp / parts[2]).write_bytes(tar.extractfile(m).read())
        tmp.rename(d)
    got = P.tree_digest(d)
    if got != SUITE_TREE:
        raise EnvError(f"SQL on FHIR suite tree digest differs: {got}")
    for p in [d, *d.iterdir()]:
        os.chmod(p, 0o555 if p.is_dir() else 0o444)
    return {"commit": SUITE_COMMIT, **got}


def lock_packages() -> dict[str, str]:
    out = {}
    for ln in LOCK.read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==(\S+)", ln)
        if m:
            out[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = m.group(2)
    return out


def freeze_packages(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==(\S+)", ln.strip())
        if m:
            out[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = m.group(2)
    return out


def step_image(root: Path, docker="docker") -> dict:
    pin = P.pinned()
    copy = root / f"upstream-{pin['version']}"
    have = subprocess.run([docker, "image", "inspect", IMAGE, "--format", "{{.Id}}"], capture_output=True, text=True)
    if have.returncode != 0:
        guard.require_build(IMAGE, DOCKERFILE.read_text())  # SG2: blocks unless the trusted policy authorizes this build
        ctx = Path(tempfile.mkdtemp(prefix=".ctx-", dir=root))
        try:
            shutil.copyfile(LOCK, ctx / "reference-requirements.lock")
            shutil.copyfile(copy / "requirements.txt", ctx / "requirements.txt")
            r = subprocess.run([docker, "build", "-q", "-t", IMAGE, "-f", str(DOCKERFILE), "--label", f"pdr.upstream.commit={pin['commit']}",
                                str(ctx)], capture_output=True, text=True)
            if r.returncode != 0:
                raise EnvError("reference image build failed: " + r.stderr.strip()[-300:])
        finally:
            shutil.rmtree(ctx, ignore_errors=True)
    return verify_image(docker)


def verify_image(docker="docker") -> dict:
    iid = subprocess.run([docker, "image", "inspect", IMAGE, "--format", "{{.Id}}"], capture_output=True, text=True).stdout.strip()
    if not iid:
        raise EnvError("reference image missing")
    from tools.security.gate.sg5_preexec import platform_args
    approved = guard.require_image(IMAGE, "reference-functional-verify")  # SG5: approved image ID or GateBlocked
    if approved != iid:
        raise EnvError("reference image changed during the check")
    r = subprocess.run([docker, "run", "--pull=never", *platform_args(approved), "--rm", "--network", "none", "--entrypoint", "python", approved, "-c",
                        "import sys,subprocess;print(sys.version.split()[0]);sys.stdout.write(subprocess.run([sys.executable,'-m','pip','freeze',"
                        "'--disable-pip-version-check'],capture_output=True,text=True).stdout)"], capture_output=True, text=True)
    if r.returncode != 0:
        raise EnvError("reference image does not run")
    version, _, freeze = r.stdout.partition("\n")
    if version.strip() != PYTHON_PATCH:
        raise EnvError(f"reference image Python {version.strip()} is not {PYTHON_PATCH}")
    if freeze_packages(freeze) != lock_packages():
        raise EnvError("reference image packages differ from reference-requirements.lock")
    return {"image": IMAGE, "image_id": iid, "python": version.strip(), "packages": len(lock_packages())}


def verify_extensions(root: Path) -> dict:
    d = root / "duckdb-extensions" / DUCKDB_VERSION / "linux_amd64"
    got = {n: P.sha256_file(d / n) if (d / n).is_file() else None for n in EXTENSIONS}
    if got != EXTENSIONS:
        raise EnvError("DuckDB extension digests differ from the recorded ones")
    return {"duckdb": DUCKDB_VERSION, "files": sorted(EXTENSIONS)}


def step_extensions(root: Path, docker="docker") -> dict:
    ext = root / "duckdb-extensions"
    if not (ext / DUCKDB_VERSION / "linux_amd64").is_dir():
        guard.refuse("reference-env-extensions-install", "DuckDB INSTALL inside the reference image is blocked (A-24a-R3)")
        ext.mkdir(parents=True, exist_ok=True)
        os.chmod(ext, 0o777)  # written by the image's non-root user
        code = ("import duckdb;c=duckdb.connect();c.execute(\"SET extension_directory='/ext'\")\n"
                "for e in ('ducklake','postgres'): c.execute('INSTALL '+e)")
        r = subprocess.run([docker, "run", "--pull=never", "--rm", "--label", "pdr.equivalence.run=extfetch", "-v", f"{ext}:/ext",
                            "--entrypoint", "python", IMAGE, "-c", code], capture_output=True, text=True)
        if r.returncode != 0:
            raise EnvError("extension install failed: " + r.stderr.strip()[-200:])
        os.chmod(ext, 0o755)
    return verify_extensions(root)


SITE = "usr/local/lib/python3.12/site-packages/"
FREEZE_EXCLUDES = {"pip", "setuptools", "wheel", "distribute"}


def _archive_packages(archive: Path) -> dict[str, str]:
    """Installed distributions read from `*.dist-info` names in a saved image (data only, nothing extracted)."""
    from tools.security.gate import policy as GP
    from tools.security.gate import sg3_image
    img = sg3_image.read_image(archive, GP.load_untrusted(ROOT / GP.POLICY_PATH)["policy"]["limits"], watch=set())
    out = {}
    for path, e in img["files"].items():
        if e.get("type") == "dir" and path.startswith(SITE) and path.endswith(".dist-info") and path.count("/") == SITE.count("/"):
            name, _, ver = path[len(SITE):-len(".dist-info")].rpartition("-")
            norm = re.sub(r"[-_.]+", "-", name).lower()
            if norm not in FREEZE_EXCLUDES:  # `pip freeze` (the functional check) omits these too
                out[norm] = ver
    return {"identities": img["identities"], "packages": out, "img": img}


def sg3_image_identity(img: dict, iid: str) -> str | None:
    from tools.security.gate import sg3_image
    return sg3_image.identity_kind(img, iid)


def verify_static(root: Path, docker="docker", archive: Path | None = None) -> dict:
    """Static verification only (see the module docstring). Never raises for a missing piece: each part
    reports passed / incomplete / failed, and the functional verification is reported as not executed."""
    parts: dict = {}

    def part(name, fn):
        try:
            parts[name] = {"status": "passed", **fn()}
        except EnvError as e:
            parts[name] = {"status": "failed", "error": str(e)}
        except (OSError, ValueError, KeyError) as e:
            parts[name] = {"status": "incomplete", "error": type(e).__name__}
    pin = P.pinned()
    part("upstream", lambda: verify_upstream(root / f"upstream-{pin['version']}"))

    def suite():
        d = root / f"sof-suite-{SUITE_COMMIT[:8]}"
        if not d.is_dir():
            raise OSError("absent")
        got = P.tree_digest(d)
        if got != SUITE_TREE:
            raise EnvError("suite digest differs")
        return {"commit": SUITE_COMMIT, **got}
    part("suite", suite)

    def image():
        r = subprocess.run([docker, "image", "inspect", IMAGE, "--format",
                            "{{.Id}}|{{index .Config.Labels \"pdr.upstream.commit\"}}|{{.Os}}/{{.Architecture}}|{{.Config.User}}|{{json .Config.Env}}"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise OSError("image absent")
        iid, label, plat, user, env = r.stdout.strip().split("|", 4)
        pyver = next((e.split("=", 1)[1] for e in json.loads(env) if e.startswith("PYTHON_VERSION=")), None)
        errs = [m for c, m in ((label != pin["commit"], "upstream label differs"), (pyver != PYTHON_PATCH, "Python version differs"),
                               (plat != "linux/amd64", "platform differs"), (user in ("", "0", "root"), "runs as root")) if c]
        out = {"image_id": iid, "python_declared": pyver, "platform": plat, "packages": "not verified (needs --image-archive)"}
        if archive:
            got = _archive_packages(archive)
            if sg3_image_identity(got["img"], iid) is None:
                errs.append("archive is not the inspected image")
            elif got["packages"] != lock_packages():
                errs.append("installed distributions differ from reference-requirements.lock")
            else:
                out["packages"] = f"{len(got['packages'])} equal to the lock (dist-info names in the saved image)"
                out["id_kind"] = sg3_image_identity(got["img"], iid)
                out["identity_chain"] = got["identities"].get("chain", [])
        if errs:
            raise EnvError("; ".join(errs))
        if not archive:
            raise ValueError("packages not verified")
        return out
    part("image", image)
    if parts["image"]["status"] == "incomplete" and parts["image"].get("error") == "ValueError":
        parts["image"]["error"] = "packages not verified statically: pass --image-archive"

    def extensions():
        res = verify_extensions(root)
        from tools.security.gate import policy as GP
        p = GP.load_for_enforcement()["policy"]
        res["blocked_by_policy"] = sorted(n for n, h in EXTENSIONS.items() if GP.blocked_artifact(p, h))
        return res
    part("extensions", extensions)
    states = {v["status"] for v in parts.values()}
    static = "failed" if "failed" in states else ("incomplete" if "incomplete" in states else "passed")
    blocked = bool(parts.get("extensions", {}).get("blocked_by_policy"))
    return {"mode": "static", "static": static, "parts": parts,
            "functional": "blocked" if blocked else "not executed",
            "functional_note": "the functional check (container start, pip freeze) is not replaced by this; it runs only behind the security gate",
            "evidence_class": "static"}


def step_venv(root: Path, python: str) -> dict:
    v = subprocess.run([python, "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"], capture_output=True, text=True).stdout.strip()
    if not v.startswith("3.12."):
        raise EnvError(f"{python} is Python {v or '?'}, not 3.12.x")
    venv = root / f"venv-ref-{v}"
    if not venv.exists():
        subprocess.run([python, "-m", "venv", str(venv)], check=True)
        r = subprocess.run([str(venv / "bin" / "python"), "-m", "pip", "install", "-q", "--disable-pip-version-check", "--require-hashes",
                            "--no-deps", "-r", str(LOCK)], capture_output=True, text=True)
        if r.returncode != 0:
            raise EnvError("venv install failed: " + r.stderr.strip()[-300:])
    freeze = subprocess.run([str(venv / "bin" / "python"), "-m", "pip", "freeze", "--disable-pip-version-check"], capture_output=True, text=True).stdout
    if freeze_packages(freeze) != lock_packages():
        raise EnvError("venv packages differ from reference-requirements.lock")
    return {"venv": venv.name, "python": v, "packages": len(lock_packages())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["upstream", "suite", "image", "extensions", "venv", "all", "verify"])
    ap.add_argument("--root", type=Path, default=None)
    ap.add_argument("--python", default=None, help="for venv: a local Python 3.12.x interpreter")
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--static", action="store_true", help="verify: static checks only (no container, build, pip, INSTALL, LOAD, download)")
    ap.add_argument("--image-archive", type=Path, default=None, help="verify --static: `docker image save` output of the reference image")
    a = ap.parse_args(argv)
    if (a.static or a.image_archive) and a.cmd != "verify":
        ap.error("--static and --image-archive apply to verify only")
    root = (a.root or default_root()).resolve()
    out: dict = {"root_kind": "--root" if a.root else ("PDR_EQ_ROOT" if os.environ.get("PDR_EQ_ROOT") else "XDG cache")}
    try:
        if a.cmd in ("upstream", "all"):
            out["upstream"] = step_upstream(root)
        if a.cmd in ("suite", "all"):
            out["suite"] = step_suite(root)
        if a.cmd in ("image", "all"):
            out["image"] = step_image(root)
        if a.cmd in ("extensions", "all"):
            out["extensions"] = step_extensions(root)
        if a.cmd == "venv" or (a.cmd == "all" and a.python):
            if not a.python:
                raise EnvError("venv needs --python")
            out["venv"] = step_venv(root, a.python)
        if a.cmd == "verify" and a.static:
            out.update(verify_static(root, archive=a.image_archive))
        elif a.cmd == "verify":
            pin = P.pinned()
            out["upstream"] = verify_upstream(root / f"upstream-{pin['version']}")
            got = P.tree_digest(root / f"sof-suite-{SUITE_COMMIT[:8]}")
            if got != SUITE_TREE:
                raise EnvError("suite digest differs")
            out["suite"] = {"commit": SUITE_COMMIT, **got}
            out["image"] = verify_image()
            out["extensions"] = verify_extensions(root)
    except EnvError as e:
        print(json.dumps({"error": str(e)}))
        return 1
    except guard.GateBlocked as e:
        print(json.dumps({"blocked": str(e), "functional": "blocked"}))
        return 3
    text = json.dumps(out, indent=1, sort_keys=True)
    if a.json:
        a.json.write_text(text + "\n")
    print(text)
    if a.cmd == "verify" and a.static:
        return {"passed": 0, "incomplete": 4}.get(out["static"], 1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

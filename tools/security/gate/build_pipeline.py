"""R0: generic, provider-neutral candidate build pipeline (SG0-SG3, two reproducible builds, record). pdr: security-relevant

Called by `candidate_run` (`build`, `run`, `prepare`) for a candidate that has a committed specification
`security/candidates/<id>.json` (`pdr.candidate-spec/1.0`), read from the git object of the run's commit, never
from the working tree. It reuses the gate stages as they are; it adds only orchestration:

1. **Context from git**: `git archive <commit> <context>` into a fresh directory (no untracked file, no local
   modification, fixed modes); the Dockerfile and inventory are read from the same commit.
2. **SG0**: each acquisition (an SG0 lock entry plus `context_path` and `image_path`) is fetched download-only
   over HTTPS into the work area, checked by SG0 with the lock read from the trusted commit, then copied into the
   build context. Nothing fetched is executed.
3. **SG2** before any build (`guard.require_build`): the trusted policy must authorize this image name and the
   exact Dockerfile SHA-256. The scanner's grants (`pull`, `db-update`, `artifact-read`, one pinned database
   snapshot) are checked here too, so a missing grant refuses before hours of building (phase 0, doc 63).
3a. **Explicit pulls by digest** (phase 0, doc 63): every external image of the Dockerfile
   (`sg2_build.external_images`: bases and `--from` sources, all digest-pinned) must be listed in the trusted
   policy's `pull_authorizations` with purpose `candidate-base` (`guard.require_pull`), and the scanner image needs its `pull` grant
   (`guard.require_tool_image`). Each is pulled anonymously (no registry credential), for the spec's or the tool's
   platform, and accepted only when Docker reports the same repository digest. The build then runs with
   `--pull=false` on images already present: it has nothing left to fetch.
3b. **Containerd image store** (doc 67), before the pulls: the `docker` driver writes an image archive only with it.
   Turned on only on a disposable GitHub-hosted runner, then verified in the daemon and in the builder; anything
   else refuses. The host is never changed elsewhere.
4. **Two builds**, each from a fresh copy of the context, with the same deterministic arguments
   (`SOURCE_DATE_EPOCH` from the specification, `rewrite-timestamp`, no cache, no provenance or SBOM attestation,
   `--network=none` for build steps, one platform). Both archives are read by SG3's reader; the config digest,
   manifest digest and layer digests must be equal, or the candidate is refused (`build_not_reproducible`).
5. **SG3** on the first archive after loading it; the image ID Docker reports must be one of its verified
   content addresses.
6. **Scans** with the digest-pinned tool image named by the policy (`guard.require_tool_image`, a grant of the
   trusted policy per action); conventional scan of the image archive, compiled scan of the inventory's
   CycloneDX. **SG1** on both. The database is the **pinned snapshot** (doc 65): the committed locator
   `security/vulnerability-db.json` names its archive, SHA-256 and build time, which must equal the
   `tool-execution` grant's `db`; the archive is fetched from `DB_BASE` only, over HTTPS, with no redirect, and must
   have that SHA-256. The snapshot age (at most `max_age_hours_at_execution`) and the grant validity are checked
   before the builds, before the download, before the import and before each scan, with the real clock. Any
   absence, divergence or expiry refuses; there is no fallback to another snapshot.
7. The record (`pdr.signed-authorization/1.3`, kind `execution`) binds the artifact, every stage result and the
   evidence. It is a candidate: SG4 still decides, through the anchor's modality.

Spec 1.1 (contract 1.3, doc 59): an acquisition with `image_path: null` is a **build input** (SG0-verified, bound
in `artifact.inputs`, not a component); `built` lists the image paths the build produces (hashed from the image
after the reproducibility check, bound as components, inventoried by SG1); `inventory: {source: image, path}`
reads the build-produced inventory from the image archive as data. Components with `cpe_status: inferred` get a
supplementary advisory record (`supplementary.py`), only if the trusted policy lists the advisory source.

Fail closed: any stage not passing, any missing or divergent value, any tool error raises `PipelineError`.
The artifact identity (`candidate_run.artifact_sha256`) depends only on the built image and the SG0 components,
so a rebuild on another runner has the same identity when, and only when, the build is reproducible (B2).

Reuse: no provider name, credential or endpoint; AWS and Azure use the same module with their own specs.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from tools.security import evidence_sanitizer as ES
from tools.security import scan_compare as SC
from tools.security.gate import authorization as A
from tools.security.gate import clock as C
from tools.security.gate import coverage as COV
from tools.security.gate import env_approval as EA
from tools.security.gate import guard as G
from tools.security.gate import observe as OBS
from tools.security.gate import sg0_acquire as SG0
from tools.security.gate import sg1_inspect as SG1
from tools.security.gate import sg2_build as SG2
from tools.security.gate import sg3_image as SG3
from tools.security.gate import strictjson as SJ
from tools.security.gate import supplementary as SUP
from tools.security.gate import text_guard as TG
from tools.security.gate import unknown_severity as US
from tools.security.gate.contract import canonical

SPEC_SCHEMA = "pdr.candidate-spec/1.1"
OLD_SPEC_SCHEMA = "pdr.candidate-spec/1.0"
SPEC_DIR = "security/candidates"
VALIDITY_HOURS = 3
MAX_FETCH_BYTES = 2 << 30
# Pinned scanner database snapshot (doc 65): the archive named by the committed locator, never the listing's "latest"
DB_BASE = "https://grype.anchore.io/databases/v6/"
DB_LOCATOR = "security/vulnerability-db.json"
DB_LOCATOR_SCHEMA = "pdr.vulnerability-db-locator/1.0"
_DB_PATH = re.compile(r"^vulnerability-db_(v6\.[0-9]{1,3}\.[0-9]{1,3})_[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z_[0-9]{1,12}\.tar\.zst$")
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_REL = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./+-]{0,299}$")
_IMAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,120}:[A-Za-z0-9._-]{1,64}$")
SPEC_FIELDS = {"schema", "id", "purpose", "entry_point", "platform", "build", "acquisitions", "inventory", "triage"}
SPEC_FIELDS_11 = SPEC_FIELDS | {"built"}
INVENTORY_SOURCES = ("commit", "image")
BUILD_FIELDS = {"image", "dockerfile", "context", "source_date_epoch"}
ACQ_EXTRA = {"context_path", "image_path"}


class PipelineError(RuntimeError):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------------------------- specification
def _rel(v, where: str) -> str:
    if not isinstance(v, str) or not _REL.match(v) or ".." in v.split("/") or v.startswith("/"):
        raise PipelineError(f"{where}: relative path without '..'", "spec_invalid")
    return v


def parse_spec(data: bytes, candidate: str) -> dict:
    try:
        s = SJ.loads(data, max_bytes=64 << 10)
    except SJ.StrictJSONError as e:
        raise PipelineError(f"spec: {e}", "spec_invalid") from None
    if not isinstance(s, dict) or not ((s.get("schema") == SPEC_SCHEMA and set(s) == SPEC_FIELDS_11) or
                                       (s.get("schema") == OLD_SPEC_SCHEMA and set(s) == SPEC_FIELDS)):
        raise PipelineError("spec fields or schema", "spec_invalid")
    if s["schema"] == OLD_SPEC_SCHEMA:  # 1.0: every acquisition is in the image; inventory committed; nothing built
        s = dict(s, built=[], inventory={"source": "commit", "path": s["inventory"]})
    if s["id"] != candidate or not _ID.match(candidate):
        raise PipelineError("spec id must equal the candidate id", "spec_invalid")
    if not isinstance(s["purpose"], str) or not A._TEXT.match(s["purpose"]) or not A._NAME.match(str(s["entry_point"])):
        raise PipelineError("purpose or entry point", "spec_invalid")
    p = s["platform"]
    if not isinstance(p, dict) or set(p) != {"os", "architecture", "variant"} or p["os"] != "linux" or \
            p["architecture"] not in ("amd64", "arm64") or p["variant"] is not None:
        raise PipelineError("platform: linux/amd64 or linux/arm64", "spec_invalid")
    b = s["build"]
    if not isinstance(b, dict) or set(b) != BUILD_FIELDS or not _IMAGE_NAME.match(str(b["image"])):
        raise PipelineError("build fields or image name", "spec_invalid")
    _rel(b["dockerfile"], "build.dockerfile")
    _rel(b["context"], "build.context")
    e = b["source_date_epoch"]
    if not isinstance(e, int) or isinstance(e, bool) or not 315532800 <= e < 4102444800:
        raise PipelineError("build.source_date_epoch: a fixed UNIX time (1980..2100)", "spec_invalid")
    acq = s["acquisitions"]
    if not isinstance(acq, list) or len(acq) > 50:
        raise PipelineError("acquisitions: at most 50", "spec_invalid")
    seen, ctx_seen = set(), set()
    for a in acq:
        if not isinstance(a, dict) or not ACQ_EXTRA <= set(a):
            raise PipelineError("acquisition needs context_path and image_path", "spec_invalid")
        _rel(a["context_path"], "acquisitions[].context_path")
        if a["context_path"] in ctx_seen:
            raise PipelineError("acquisitions[].context_path: unique", "spec_invalid")
        ctx_seen.add(a["context_path"])
        if a["image_path"] is None:  # 1.3: a build input, not a component of the image
            if s["schema"] == OLD_SPEC_SCHEMA:
                raise PipelineError("acquisitions[].image_path: required in spec 1.0", "spec_invalid")
            continue
        if not A._PATH.match(str(a["image_path"])) or a["image_path"] in seen:
            raise PipelineError("acquisitions[].image_path: unique image path without a leading slash", "spec_invalid")
        seen.add(a["image_path"])
    built = s["built"]
    if not isinstance(built, list) or len(built) > 50 or built != sorted(set(built)) or \
            not all(isinstance(x, str) and A._PATH.match(x) for x in built) or set(built) & seen:
        raise PipelineError("built: sorted unique image paths, none of them an acquisition", "spec_invalid")
    inv = s["inventory"]
    if not isinstance(inv, dict) or set(inv) != {"source", "path"} or inv["source"] not in INVENTORY_SOURCES:
        raise PipelineError("inventory: {source: commit|image, path}", "spec_invalid")
    if inv["source"] == "commit":
        _rel(inv["path"], "inventory.path")
    elif not A._PATH.match(str(inv["path"])) or inv["path"] in built or inv["path"] in seen:
        raise PipelineError("inventory.path: an image path that is not a component", "spec_invalid")
    if built and inv["source"] != "image":
        raise PipelineError("built components need the inventory the build produced (source: image)", "spec_invalid")
    if s["triage"] is not None:
        _rel(s["triage"], "triage")
    return s


MAX_BLOB = 16 << 20


def _git(repo: Path, *args: str, runner=subprocess.run) -> bytes:
    r = runner(["git", "-C", str(repo), *args], capture_output=True, timeout=60)
    if r.returncode != 0:
        raise PipelineError(f"git {args[0]} failed", "source_unreadable")
    return r.stdout


def git_bytes(repo: Path, commit: str, path: str, runner=subprocess.run) -> bytes:
    """A committed regular file of the run's commit (mode 100644, bounded), never the working tree."""
    out = _git(repo, "ls-tree", commit, "--", path, runner=runner).decode()
    meta, _, name = out.strip().partition("\t")
    if not meta or name != path:
        raise PipelineError(f"{path}: not in the commit", "source_unreadable")
    mode, typ, oid = meta.split()
    if typ != "blob" or mode != "100644":
        raise PipelineError(f"{path}: not a regular file", "source_unreadable")
    if int(_git(repo, "cat-file", "-s", oid, runner=runner).decode().strip()) > MAX_BLOB:
        raise PipelineError(f"{path}: too large", "source_unreadable")
    return _git(repo, "cat-file", "blob", oid, runner=runner)


def load_spec(repo: Path, commit: str, candidate: str, runner=subprocess.run) -> dict:
    if not _ID.match(candidate or ""):
        raise PipelineError("candidate id", "candidate_invalid")
    try:
        data = git_bytes(repo, commit, f"{SPEC_DIR}/{candidate}.json", runner)
    except PipelineError as e:
        raise PipelineError(f"no committed specification for {candidate!r}: {e}", "pipeline_not_configured") from None
    return parse_spec(data, candidate)


def load_db_locator(repo: Path, commit: str, runner=subprocess.run) -> dict:
    """The pinned snapshot's locator, from the git object of the run's commit (doc 65). It only locates: the policy's
    `tool-execution` grant remains the authorization, and the locator must name exactly its snapshot."""
    try:
        data = git_bytes(repo, commit, DB_LOCATOR, runner)
    except PipelineError:
        raise PipelineError("no committed database locator", "db_locator_missing") from None
    try:
        loc = SJ.loads(data, max_bytes=4096)
    except SJ.StrictJSONError as e:
        raise PipelineError(f"database locator: {e}", "db_locator_invalid") from None
    if not isinstance(loc, dict) or set(loc) != {"schema", "path", "sha256", "built", "schema_version"} or \
            loc["schema"] != DB_LOCATOR_SCHEMA:
        raise PipelineError("database locator fields", "db_locator_invalid")
    m = _DB_PATH.match(str(loc["path"]))
    if not m or loc["schema_version"] != m.group(1) or not re.match(r"^[0-9a-f]{64}$", str(loc["sha256"])):
        raise PipelineError("database locator values", "db_locator_invalid")
    try:
        C.parse_utc(loc["built"])
    except (C.ClockError, ValueError, TypeError):
        raise PipelineError("database locator built time", "db_locator_invalid") from None
    return loc


# ---------------------------------------------------------------------------------------------- tools (injectable)
def build_argv(*, image: str, dockerfile: Path, context: Path, platform: dict, epoch: int, dest: Path) -> list[str]:
    """One deterministic build: the same argv for every build of the same spec, except `dest`."""
    return ["docker", "buildx", "build", "--no-cache", "--pull=false", "--network=none", "--provenance=false",
            "--sbom=false", f"--platform={platform['os']}/{platform['architecture']}",
            f"--build-arg=SOURCE_DATE_EPOCH={epoch}", f"--tag={image}",
            f"--output=type=docker,dest={dest},rewrite-timestamp=true",
            f"--file={dockerfile}", str(context)]


# Docker error text (doc 67). The run log is public: sanitized, one line, bounded; withheld if anything is left.
# The sanitizer's time grows with the square of a line's length, so a longer line is removed whole, with its size stated (docs 97 and 98: `text_guard`).
MAX_ERROR_READ, MAX_ERROR_SECONDS, MAX_ERROR_CHARS = 1 << 16, 20, 1500
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_URL_PRIVATE = re.compile(r"(?i)(https?://)(?:[^\s/@\"']+@)?([^\s\"'?#<>]+)(\?(?:<redacted-query>|[^\s\"'<>]*))?")
_SECRET_NAME = re.compile(r"(?i)token|secret|password|credential|private_key")


def _known_secrets(env: dict | None) -> list[str]:
    return [v for k, v in (os.environ if env is None else env).items() if _SECRET_NAME.search(k) and len(v) >= 8]


def run_tool(argv: list[str], *, timeout: float, env: dict | None = None, capture_output: bool = True) -> subprocess.CompletedProcess:
    """`subprocess.run` with both streams captured, except that of stderr only the end stays in memory, however much there is."""
    tail = bytearray()

    def drain(pipe):
        with pipe:
            while data := os.read(pipe.fileno(), 1 << 16):
                tail.extend(data)
                if len(tail) > 4 * MAX_ERROR_READ:
                    del tail[:-MAX_ERROR_READ - TG.CONTEXT]
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as p:
        err, p.stderr = p.stderr, None
        reader = threading.Thread(target=drain, args=(err,), daemon=True)
        reader.start()
        try:
            out, _ = p.communicate(timeout=timeout)
        except BaseException:
            p.kill()
            raise
        reader.join(10)  # a process left behind may hold the stream open; the result does not wait for it
    return subprocess.CompletedProcess(argv, p.returncode, out, bytes(tail[-MAX_ERROR_READ - TG.CONTEXT:]))  # with what came just before the cut


def error_text(stderr, env: dict | None = None) -> str:
    """The end of a tool's stderr, safe for a public log: known secrets of the environment, credentials, URL user
    information and queries, and identifiers are replaced; control characters and line breaks are removed."""
    raw = stderr if isinstance(stderr, (bytes, bytearray)) else str(stderr or "").encode()
    cut = len(raw) > MAX_ERROR_READ
    lines = _ANSI.sub("", bytes(raw[-MAX_ERROR_READ:]).decode("utf-8", "replace")).replace("\r", "\n").split("\n")
    if cut:  # the first line's beginning is lost, so a credential in it might not be recognised
        gone = bytes(raw[:-MAX_ERROR_READ]).decode("utf-8", "replace") + lines.pop(0)
        before, key_open = TG.pass_over(b"", False, _ANSI.sub("", gone).encode())  # colour codes would hide a label or a key there too
    try:
        with TG.time_limit(MAX_ERROR_SECONDS):
            san = TG.sanitizer(_known_secrets(env))
            s = "\n".join(lines)
            s = san.text(TG.without_long_lines(TG.after_cut(s, before.decode("utf-8", "replace"), key_open) if cut else s)[0])
            s = _URL_PRIVATE.sub(lambda m: m.group(1) + m.group(2) + ("?<redacted-query>" if m.group(3) else ""), s)
            s = TG.AUTH_VALUE.sub(r"\1<redacted-credential>", s)
            left = san.findings_text(s)
    except (ES.SanitizationError, ValueError, RecursionError, TG.TooSlow):
        left, s = ["not sanitized"], ""
    if left:
        return "error text withheld by the sanitizer"
    s = " | ".join(x for x in (" ".join("".join(c if " " <= c <= "~" else " " for c in ln).split()) for ln in s.split("\n")) if x)
    return (s if len(s) <= MAX_ERROR_CHARS else "..." + s[-MAX_ERROR_CHARS:]) or "no error text"


CONTAINERD_DRIVER_TYPE = "io.containerd.snapshotter.v1"  # `docker info` DriverStatus with the containerd image store
SNAPSHOTTER_LABEL = "org.mobyproject.buildkit.worker.snapshotter"  # what buildx reads to allow type=docker,dest=


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The pinned database comes from `DB_BASE` itself: any redirect is refused before it is followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PipelineError(f"redirect {code} refused for the pinned database", "origin_not_authorized")


class Tools:
    """Real adapters. Tests replace each method; none is called before the stage that allows it passed."""

    def __init__(self, runner=run_tool, opener=urllib.request.urlopen, db_opener=None, *, env=None, sleep=time.sleep,
                 daemon_config: Path = Path("/etc/docker/daemon.json"), user: tuple[int, int] | None = None):
        self.runner, self.opener = runner, opener
        self.env, self.sleep, self.daemon_config = os.environ if env is None else env, sleep, daemon_config
        self.user = user or (os.geteuid(), os.getegid())  # of the scanner containers (doc 68)
        self.db_opener = db_opener or urllib.request.build_opener(_NoRedirect()).open

    def git_archive(self, repo: Path, commit: str, path: str, dest: Path) -> None:
        r = self.runner(["git", "-C", str(repo), "archive", "--format=tar", commit, "--", path],
                        capture_output=True, timeout=300)
        if r.returncode != 0:
            raise PipelineError("git archive failed", "context_unavailable")
        with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:") as t:
            t.extractall(dest, filter="data")

    def fetch(self, url: str, dest: Path) -> None:
        if not url.startswith("https://"):
            raise PipelineError("only HTTPS downloads", "origin_not_authorized")
        with self.opener(urllib.request.Request(url, headers={"User-Agent": "pdr-security-gate"}), timeout=300) as r:
            if not str(r.geturl()).startswith("https://"):
                raise PipelineError("redirect away from HTTPS", "origin_not_authorized")
            n = 0
            with open(dest, "xb") as f:
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > MAX_FETCH_BYTES:
                        raise PipelineError("download too large", "artifact_too_large")
                    f.write(chunk)

    def _failed(self, what: str, code: str, r) -> PipelineError:
        return PipelineError(f"{what}: {error_text(r.stderr, self.env)}", code)

    def _buildx(self, argv: list[str], extra: dict, timeout: int):
        """buildx must write its state (doc 67): a private, empty, temporary configuration directory per call, removed
        afterwards. No Docker configuration of the host is read, so no registry credential is available."""
        with tempfile.TemporaryDirectory(prefix="pdr-docker-config-") as d:  # mode 0700
            env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "DOCKER_CONFIG": d, "BUILDX_CONFIG": f"{d}/buildx", **extra}
            return self.runner(argv, capture_output=True, timeout=timeout, env=env)

    def build(self, argv: list[str], epoch: int) -> None:
        r = self._buildx(argv, {"SOURCE_DATE_EPOCH": str(epoch), "DOCKER_BUILDKIT": "1"}, 7200)
        if r.returncode != 0:
            raise self._failed("build failed", "build_failed", r)

    def _containerd_active(self) -> bool:
        r = self.runner(["docker", "info", "--format", "{{json .DriverStatus}}"], capture_output=True, timeout=60,
                        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "DOCKER_CONFIG": "/nonexistent"})
        try:
            status = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            status = None
        return isinstance(status, list) and ["driver-type", CONTAINERD_DRIVER_TYPE] in status

    def containerd_store(self) -> None:
        """The containerd image store, required by `--output=type=docker,dest=` with the `docker` driver (doc 67).
        Already active: nothing changes. Otherwise it is turned on only on a GitHub-hosted (disposable) runner, keeping
        the daemon's other settings. Then both the daemon and the builder must report it, or the run refuses."""
        if not self._containerd_active():
            if self.env.get("GITHUB_ACTIONS") != "true" or self.env.get("RUNNER_ENVIRONMENT") != "github-hosted":
                raise PipelineError("the containerd image store is off and this is not a disposable GitHub-hosted runner",
                                    "containerd_store_unavailable")
            try:
                cfg = SJ.loads(self.daemon_config.read_bytes(), max_bytes=1 << 16) if self.daemon_config.exists() else {}
            except (OSError, SJ.StrictJSONError) as e:
                raise PipelineError(f"Docker daemon configuration unreadable: {type(e).__name__}", "containerd_store_unavailable") from None
            if not isinstance(cfg, dict) or not isinstance(cfg.get("features", {}), dict):
                raise PipelineError("Docker daemon configuration is not an object", "containerd_store_unavailable")
            cfg["features"] = {**cfg.get("features", {}), "containerd-snapshotter": True}
            with tempfile.TemporaryDirectory(prefix="pdr-daemon-") as d:
                new = Path(d) / "daemon.json"
                new.write_text(json.dumps(cfg, indent=1, sort_keys=True) + "\n", encoding="utf-8")
                for argv in (["/usr/bin/install", "-D", "-m", "0644", str(new), str(self.daemon_config)],
                             ["/usr/bin/systemctl", "restart", "docker.service"]):
                    r = self.runner(["/usr/bin/sudo", "-n", *argv], capture_output=True, timeout=180, env={"PATH": "/usr/bin:/bin"})
                    if r.returncode != 0:
                        raise self._failed("containerd image store not activated", "containerd_store_unavailable", r)
            for _ in range(15):
                if self._containerd_active():
                    break
                self.sleep(2)
            else:
                raise PipelineError("the Docker daemon does not report the containerd image store", "containerd_store_unavailable")
        r = self._buildx(["docker", "buildx", "inspect", "default"], {}, 120)
        if r.returncode != 0:
            raise self._failed("builder inspection failed", "exporter_unsupported", r)
        out = bytes(r.stdout or b"").decode("utf-8", "replace")
        if not re.search(r"(?m)^Driver:\s+docker\s*$", out) or not re.search(rf"(?m)^\s*{re.escape(SNAPSHOTTER_LABEL)}:\s+\S+\s*$", out):
            raise PipelineError("the default builder cannot write an image archive (docker driver without the containerd snapshotter)",
                                "exporter_unsupported")

    def load(self, archive: Path, image: str) -> str:
        r = self.runner(["docker", "load", "--input", str(archive)], capture_output=True, timeout=1800)
        if r.returncode != 0:
            raise self._failed("docker load failed", "load_failed", r)
        r = self.runner(["docker", "image", "inspect", "--format", "{{.Id}}", image], capture_output=True, timeout=60)
        out = r.stdout.decode("ascii", "replace").strip() if r.returncode == 0 else ""
        if not re.match(r"^sha256:[0-9a-f]{64}$", out):
            raise PipelineError("loaded image has no ID", "load_failed")
        return out

    def pull(self, reference: str, platform: str) -> None:
        """Actions `pull` (scanner, grant) and SG5 `pull` (bases, `pull_authorizations`): one digest-pinned image,
        anonymously (no Docker configuration, so no registry credential), then the repository digest Docker
        records must be the pinned one."""
        digest = reference.split("@", 1)[1] if "@sha256:" in reference else None
        if not digest or not re.match(r"^sha256:[0-9a-f]{64}$", digest):
            raise PipelineError("pull reference not pinned by digest", "pull_not_authorized")
        env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "DOCKER_CONFIG": "/nonexistent"}
        r = self.runner(["docker", "pull", "--quiet", f"--platform={platform}", reference], capture_output=True,
                        timeout=1800, env=env)
        if r.returncode != 0:
            raise self._failed(f"pull of {reference} failed", "pull_failed", r)
        r = self.runner(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", reference],
                        capture_output=True, timeout=60, env=env)
        try:
            seen = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            seen = None
        name = reference.split("@", 1)[0]
        if ":" in name.rsplit("/", 1)[-1]:  # drop the tag: Docker records repository@digest
            name = name.rsplit(":", 1)[0]
        if not isinstance(seen, list) or not any(isinstance(d, str) and d.endswith("@" + digest) and
                                                 d.rsplit("@", 1)[0].endswith(name) for d in seen):
            raise PipelineError(f"pulled image {reference} has not the pinned digest", "pull_unverified")

    _BASE = ["docker", "run", "--rm", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
             "--network=none"]

    def _scanner(self, read: Path, db: Path, tool: str, args: list[str], *, db_writable: bool, timeout: int):
        """One scanner container (doc 68). It runs as this process's own unprivileged user: with every capability
        dropped, the image's root cannot write a directory of another user, and the scanner keeps its database in a
        0700 directory, so import and scans need the same user. Writable: only a private /tmp and, for the import, the
        database directory. No update check, no network."""
        uid, gid = self.user
        if uid == 0:
            raise PipelineError("the scanner never runs as root", "scanner_user_privileged")
        for d in (read, db):  # a missing bind source would be created by Docker as root; a shared one could be altered
            st = os.lstat(d) if os.path.lexists(d) else None
            if st is None or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
                raise PipelineError(f"{d.name}: not a private directory of this user", "scanner_workspace_invalid")
        return self.runner([*self._BASE, f"--user={uid}:{gid}", f"--tmpfs=/tmp:noexec,nosuid,nodev,mode=0700,uid={uid},gid={gid}",
                            f"--volume={read}:/in:ro", f"--volume={db}:/db" + ("" if db_writable else ":ro"),
                            "--env=HOME=/tmp", "--env=GRYPE_DB_CACHE_DIR=/db", "--env=GRYPE_DB_AUTO_UPDATE=false",
                            "--env=GRYPE_CHECK_FOR_APP_UPDATE=false", tool, *args], capture_output=True, timeout=timeout)

    def db_fetch(self, dest: Path, path: str) -> Path:
        """Action `db-update` (network): the pinned snapshot's own archive, `DB_BASE` + `path`, over HTTPS, with no
        redirect and a size bound. Unavailable, redirected or oversized: refused, never replaced by another snapshot.
        The caller accepts the file only if its SHA-256 is the pinned one."""
        if not isinstance(path, str) or not _DB_PATH.match(path):
            raise PipelineError("database archive name", "db_locator_invalid")
        url = DB_BASE + path
        out = dest / path
        try:
            with self.db_opener(urllib.request.Request(url, headers={"User-Agent": "pdr-security-gate"}), timeout=300) as r:
                if str(r.geturl()) != url:
                    raise PipelineError("the database was served from another address", "origin_not_authorized")
                n = 0
                with open(out, "xb") as f:
                    while chunk := r.read(1 << 20):
                        n += len(chunk)
                        if n > MAX_FETCH_BYTES:
                            raise PipelineError("database archive too large", "artifact_too_large")
                        f.write(chunk)
        except PipelineError:
            raise
        except (OSError, ValueError) as e:  # urllib.error.URLError and HTTPError are OSError
            raise PipelineError(f"pinned database unavailable: {type(e).__name__}", "db_unavailable") from None
        return out

    def db_import(self, tool: str, archive: Path, db: Path) -> None:
        """Import the verified archive into the database directory, without network."""
        r = self._scanner(archive.parent, db, tool, ["db", "import", f"/in/{archive.name}"], db_writable=True, timeout=1800)
        if r.returncode != 0:
            raise self._failed("scanner database import failed", "db_unavailable", r)

    def supplementary(self, key: str, source: dict, now: dt.datetime) -> bytes:
        """Action `advisory-query` (network, data only): the supplementary record of `supplementary.scan`."""
        try:
            return SUP.scan(key, source, now=now, opener=self.opener)
        except SUP.Inconclusive as e:
            raise PipelineError(f"supplementary scan of {key}: {e}", "supplementary_inconclusive") from None

    def scan(self, tool: str, target: str, mount: Path, db: Path) -> bytes:
        """Actions `tool-execution` and `artifact-read`: no network, database and target read-only; the target is
        read as data, never executed."""
        r = self._scanner(mount, db, tool, [target, "--output=json"], db_writable=False, timeout=3600)
        if r.returncode != 0:
            raise self._failed("scanner failed", "scan_failed", r)
        return r.stdout


# ---------------------------------------------------------------------------------------------- refusal list (doc 86)
# A line GitHub's log could read as a command is never written, wherever the marker is
_LOG_LINE = re.compile(r"(?!.*(?:::|##\[))[ -~]{1,600}")


def refusal_lines(res: dict, env: dict | None = None) -> list[str]:
    """The refusal list of a blocked SG1 result as log lines: fixed prefix, one line per finding, sanitized once more; then one per reason."""
    d = (res.get("evidence") or {}).get("refusal_list")
    san = TG.sanitizer(_known_secrets(env))
    why = []
    for r in res.get("reasons", [])[:SG1.LIST_MAX]:
        s = san.text(f"{r.get('code')} | {r.get('detail') or ''}".replace("::", " > "))
        why.append("sg1-refusal: reason | " + (s if _LOG_LINE.fullmatch(s) and not san.findings_text(s) else f"{r.get('code')} | withheld by the sanitizer"
                                              if SG1._LIST_CODE.fullmatch(str(r.get("code"))) else "withheld by the sanitizer"))
    if not isinstance(d, dict) or d.get("schema") != SG1.LIST_SCHEMA or d.get("authorizes") is not False:
        return ["sg1-refusal: list unavailable; the refusal below stands", *why]
    return _finding_lines(d, "sg1-refusal: ", san) + why


def _finding_lines(d: dict, prefix: str, san) -> list[str]:
    out = [f"{prefix}{d['schema']} authorizes=false findings={int(d['total'])} shown={int(d['shown'])}"]
    for f in d["findings"][:SG1.LIST_MAX]:
        s = san.text(" | ".join([",".join(f["reasons"]), f["id"], f["package"], f["version"], f["severity"],
                                 "exploited" if f["exploited"] else "not listed as exploited"]))
        out.append(prefix + (s if _LOG_LINE.fullmatch(s) and not san.findings_text(s) else "withheld by the sanitizer"))
    return out


def print_refusal(res: dict, env: dict | None = None, out=None) -> None:
    """Only for a refusal already decided. Any error here is dropped: the caller refuses in every case."""
    try:
        text = "\n".join(refusal_lines(res, env)) + "\n"
    except Exception:  # noqa: BLE001
        text = "sg1-refusal: list unavailable; the refusal below stands\n"
    try:
        stream = sys.stderr if out is None else out
        stream.write(text)
        stream.flush()
    except Exception:  # noqa: BLE001
        pass


def print_findings(res: dict, env: dict | None = None, out=None) -> None:
    """What a passing SG1 was based on (doc 105). It is published or the run stops: here an error is not dropped."""
    d = (res.get("evidence") or {}).get("findings_list")
    try:
        if d["schema"] != SG1.FINDINGS_SCHEMA or d["authorizes"] is not False:
            raise ValueError("another list")
        stream = sys.stderr if out is None else out
        stream.write("\n".join(_finding_lines(d, "sg1-findings: ", TG.sanitizer(_known_secrets(env)))) + "\n")
        stream.flush()
    except Exception as e:  # noqa: BLE001
        raise PipelineError(f"the findings of SG1 were not published: {type(e).__name__}", "findings_not_published") from None


# ---------------------------------------------------------------------------------------------- pipeline
def _stage(res: dict) -> bytes:
    if res.get("status") != "pass":
        # the detail says how much was found (doc 68): without it a refusal in a run cannot be acted on
        why = "\n".join(sorted({": ".join(x for x in (str(r.get("code", "?")), str(r.get("detail") or "")) if x) for r in res.get("reasons", [])}))
        raise PipelineError(f"{res.get('stage')} refused: {error_text(why)}", "stage_refused")
    return canonical(res)


def _identity(archive: Path, limits: dict) -> tuple:
    img = SG3.read_image(archive, limits)
    return img["identities"].get("config"), img["manifest_digest"], tuple(img["diff_ids"]), img


def _tool(pol: dict, role: str) -> str:
    refs = [t["reference"] for t in pol["policy"]["tool_authorizations"] if t["role"] == role]
    if len(refs) != 1:
        raise PipelineError(f"exactly one pinned {role} tool", "tool_not_pinned")
    return refs[0]


def run(spec: dict, ctx: dict, trust, pol: dict, work: Path, *, repo: Path, now: dt.datetime, tools: Tools | None = None,
        verifier_sha256: str | None = None, runner=subprocess.run, builds: int = 2, clock=None) -> dict:
    """The pipeline contract of `candidate_run`: {"record", "evidence", "entry_point"}.

    `builds`: 2 compares two builds on this runner; 1 only for B2, where the two independent builds are the `build`
    job's and the `execute` job's (other runners), compared by `candidate_run.run_approved` through the image ID and
    the artifact digest (which binds config, manifest and therefore every layer).

    `clock`: the real clock for the database freshness checks during the run (doc 65); default: `now`, fixed."""
    if builds not in (1, 2):
        raise PipelineError("builds: 1 (B2, compared across jobs) or 2", "spec_invalid")
    tools = tools or Tools()
    commit, b, p = ctx["commit"], spec["build"], pol["policy"]
    if work.exists():
        shutil.rmtree(work)
    (work / "acq").mkdir(parents=True)
    # SG0: fetch download-only, check against the lock of the trusted commit
    components, inputs, sg0 = {}, {}, []
    for a in spec["acquisitions"]:
        entry = {k: v for k, v in a.items() if k not in ACQ_EXTRA}
        f = work / "acq" / hashlib.sha256(a["context_path"].encode()).hexdigest()
        tools.fetch(str(entry.get("url", "")), f)
        sg0.append(_stage(SG0.check(a["image_path"] or a["context_path"], entry=entry, file=f, pol=pol,
                                    lock_trusted=bool(pol.get("trusted")))))
        if a["image_path"] is None:
            inputs[a["context_path"]] = entry["sha256"]
        else:
            components[a["image_path"]] = entry["sha256"]
    # SG2 before any build
    dockerfile = git_bytes(repo, commit, b["dockerfile"], runner)
    try:
        sg2 = canonical(G.require_build(b["image"], dockerfile.decode("utf-8"), pol=pol))
    except G.GateBlocked as e:
        raise PipelineError(f"SG2 refused: {e}", "stage_refused") from None
    except UnicodeDecodeError:
        raise PipelineError("Dockerfile is not UTF-8", "spec_invalid") from None
    # scanner grants checked before any build (fail fast); `tool-execution` is checked again with the real snapshot
    tool = _tool(pol, "vulnerability-scan")
    pinned = [g["db"] for g in p.get("tool_grants", []) if g["reference"] == tool and g["action"] == "tool-execution"]

    def allow(action: str, db: dict | None = None) -> None:
        try:
            G.require_tool_image(tool, action, pol=pol, trust_loader=lambda: trust, clock=C.FixedClock(now), db=db)
        except G.GateBlocked as e:
            raise PipelineError(f"scanner not authorized: {e}", "tool_not_authorized") from None
    for action in ("pull", "db-update", "artifact-read"):
        allow(action)
    if len(pinned) != 1:
        raise PipelineError("exactly one scan grant with a pinned database snapshot", "tool_not_authorized")
    # pinned snapshot: the committed locator names exactly the grant's snapshot, still fresh (doc 65)
    locator = load_db_locator(repo, commit, runner)
    if (locator["sha256"], locator["built"]) != (pinned[0]["sha256"], pinned[0]["built"]):
        raise PipelineError("the database locator does not name the granted snapshot", "db_locator_mismatch")
    scan_grant = next(g for g in p["tool_grants"] if g["reference"] == tool and g["action"] == "tool-execution")
    clock = clock or C.FixedClock(now)
    max_age = dt.timedelta(hours=p["vulnerability_db"]["max_age_hours_at_execution"])

    def fresh(step: str) -> None:
        t = C.read(clock)
        if not C.parse_utc(scan_grant["valid_from"]) <= t < C.parse_utc(scan_grant["valid_until"]):
            raise PipelineError(f"scan grant not valid at {step}", "tool_grant_expired")
        if not dt.timedelta(0) <= t - C.parse_utc(locator["built"]) <= max_age:
            raise PipelineError(f"database snapshot older than {max_age} at {step}", "db_expired")
    fresh("start")
    # explicit pulls by digest: the Dockerfile's external images (trusted pull_authorizations) and the scanner
    try:
        bases = SG2.external_images(dockerfile.decode("utf-8"))
    except ValueError as e:
        raise PipelineError(f"external image: {e}", "stage_refused") from None
    for ref in bases:
        try:
            G.require_pull(ref, pol=pol, purpose="candidate-base")
        except G.GateBlocked as e:
            raise PipelineError(f"pull of {ref} not authorized: {e}", "pull_not_authorized") from None
    target = f"{spec['platform']['os']}/{spec['platform']['architecture']}"
    tools.containerd_store()  # before the pulls: images pulled into another store are not visible in this one (doc 67)
    for ref in bases:
        tools.pull(ref, target)
    tool_platform = next(t["platform"] for t in p["tool_authorizations"] if t["reference"] == tool)
    tools.pull(tool, tool_platform)
    # two builds from fresh copies of the committed context
    archives = []
    for n in range(1, builds + 1):
        ctxdir = work / f"context{n}"
        ctxdir.mkdir()
        tools.git_archive(repo, commit, b["context"], ctxdir)
        root = ctxdir / b["context"]
        for a in spec["acquisitions"]:
            dst = root / a["context_path"]
            if dst.exists() or dst.is_symlink():
                raise PipelineError(f"{a['context_path']} already in the committed context", "spec_invalid")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(work / "acq" / hashlib.sha256(a["context_path"].encode()).hexdigest(), dst)
        df = work / f"Dockerfile{n}"
        df.write_bytes(dockerfile)
        archives.append(work / f"image{n}.tar")
        tools.build(build_argv(image=b["image"], dockerfile=df, context=root, platform=spec["platform"],
                               epoch=b["source_date_epoch"], dest=archives[-1]), b["source_date_epoch"])
    try:
        ids = [_identity(x, p["limits"]) for x in archives]
    except (SG3.ArchiveError, tarfile.TarError, OSError, ValueError, KeyError) as e:
        raise PipelineError(f"image archive: {e}", "archive_invalid") from None
    first = ids[0]
    if any(x[:3] != first[:3] for x in ids[1:]):
        raise PipelineError("two builds of the same commit differ", "build_not_reproducible")
    image_id = tools.load(archives[0], b["image"])
    img = first[3]
    # 1.3: built components are hashed from the image (the two builds already agree on every layer); the inventory
    # the build produced is read from the image as data, never executed
    inv = spec["inventory"]
    inventory_raw = None
    if spec["built"] or inv["source"] == "image":
        want = set(spec["built"]) | ({inv["path"]} if inv["source"] == "image" else set())
        try:
            files = SG3.read_image(archives[0], p["limits"], watch={SG3._norm(x, p["limits"]) for x in want},
                                   capture={SG3._norm(inv["path"], p["limits"])})["files"]
        except (SG3.ArchiveError, tarfile.TarError, OSError, ValueError, KeyError) as e:
            raise PipelineError(f"image archive: {e}", "archive_invalid") from None
        for path in spec["built"]:
            e = files.get(SG3._norm(path, p["limits"])) or {}
            if e.get("type") not in ("file", "hardlink") or not e.get("sha256"):
                raise PipelineError(f"built component {path} absent or not a regular file", "built_component_missing")
            components[path] = e["sha256"]
        if inv["source"] == "image":
            inventory_raw = (files.get(SG3._norm(inv["path"], p["limits"])) or {}).get("data")
            if inventory_raw is None:
                raise PipelineError("the build produced no readable inventory", "inventory_missing")
    sg3 = _stage(SG3.check(b["image"], archive=archives[0], pol=pol, expected_image_id=image_id,
                           expected_binaries=components, platform={k: v for k, v in spec["platform"].items() if v}, secrets=_known_secrets(getattr(tools, "env", None))))
    # scans (pinned tool image, already pulled; grants of the trusted policy) and SG1
    try:
        inventory = SJ.loads(inventory_raw if inventory_raw is not None else git_bytes(repo, commit, inv["path"], runner),
                             max_bytes=4 << 20)
        SC.check_inventory(inventory)
    except (SJ.StrictJSONError, ValueError) as e:
        raise PipelineError(f"inventory: {e}", "inventory_invalid") from None
    listed = {a["name"]: a.get("sha256") for a in inventory.get("artifacts", [])}
    for path in spec["built"]:
        if listed.get(path) != components[path]:
            raise PipelineError(f"inventory does not describe the built component {path} with its hash", "inventory_mismatch")
    # supplementary advisory queries (contract 1.3) for components whose scanner identity is only inferred
    inferred = {f"{a['name']}::{c['name']}": c for a in inventory.get("artifacts", []) for c in a["components"]
                if c.get("cpe_status") is not None}
    supplementary: dict = {}
    if inferred:
        if SUP.ENDPOINT not in p.get("advisory_sources", []):
            raise PipelineError("the trusted policy authorizes no supplementary advisory source", "supplementary_not_authorized")
        fetched = {a["context_path"]: (a.get("url"), work / "acq" / hashlib.sha256(a["context_path"].encode()).hexdigest())
                   for a in spec["acquisitions"] if a["image_path"] is None}
        for key, c in sorted(inferred.items()):
            src = c.get("source")
            try:
                SUP.validate_source(src)
            except SUP.Inconclusive as e:
                raise PipelineError(f"{key}: {e}", "supplementary_identity_unverified") from None
            if src["input"] not in fetched or not SUP.identity_verified(src, str(fetched[src["input"]][0]), fetched[src["input"]][1]):
                raise PipelineError(f"{key}: the declared commit is not the one the verified input records", "supplementary_identity_unverified")
            supplementary[key] = tools.supplementary(key, src, now)
    # what the bytes of the image have inside, read as data, for SG1 to compare with that inventory (doc 105)
    try:
        observation = OBS.observe(archives[0], p["limits"], [a["name"] for a in inventory["artifacts"]])
    except (SG3.ArchiveError, tarfile.TarError, OSError, ValueError, KeyError, TypeError) as e:
        raise PipelineError(f"image not read for the inventory: {error_text(str(e))}", "observation_failed") from None
    triage = SJ.loads(git_bytes(repo, commit, spec["triage"], runner), max_bytes=4 << 20) if spec["triage"] else {}
    triage_evidence = {path: git_bytes(repo, commit, path, runner) for path in US.evidence_paths(triage)}
    cdx = canonical(SC.cyclonedx(inventory))
    for d in ("scan", "db", "dbarchive"):  # mounted in the scanner's container: private to this user (doc 68)
        (work / d).mkdir()
        (work / d).chmod(0o700)  # exact, whatever the umask
    (work / "scan" / "compiled.cdx.json").write_bytes(cdx)
    (work / "scan" / "coverage.cdx.json").write_bytes(canonical(COV.sbom(inventory)))
    shutil.copyfile(archives[0], work / "scan" / "image.tar")
    fresh("download")
    db_archive = tools.db_fetch(work / "dbarchive", locator["path"])
    got = SG0.sha256_file(db_archive, MAX_FETCH_BYTES)[0]
    if got != locator["sha256"]:
        raise PipelineError("the downloaded database is not the pinned snapshot", "db_mismatch")
    allow("tool-execution", {"sha256": got, "built": pinned[0]["built"]})
    fresh("import")
    tools.db_import(tool, db_archive, work / "db")
    fresh("conventional scan")
    conv_raw = tools.scan(tool, "docker-archive:/in/image.tar", work / "scan", work / "db")
    fresh("compiled scan")
    comp_raw = tools.scan(tool, "sbom:/in/compiled.cdx.json", work / "scan", work / "db")
    fresh("coverage scan")
    cover_raw = tools.scan(tool, "sbom:/in/coverage.cdx.json", work / "scan", work / "db")
    try:
        conv, comp, cover = json.loads(conv_raw), json.loads(comp_raw), json.loads(cover_raw)
    except ValueError:
        raise PipelineError("scanner output is not JSON", "scan_failed") from None
    for x in (conv, comp, cover):
        built = (((x.get("descriptor") or {}).get("db") or {}).get("status") or {}).get("built")
        if built != pinned[0]["built"]:
            raise PipelineError("the scan did not use the pinned database snapshot", "db_mismatch")
    stamp = A.fmt_utc(now)
    config_hex = img["identities"]["config"].split(":", 1)[1]
    scans = {"conventional": SG1.scan_record("conventional", conv, target_sha256=config_hex, scanned_at=stamp),
             "compiled": SG1.scan_record("compiled", comp, target_sha256=SG1.sbom_sha256(inventory), scanned_at=stamp),
             "coverage": SG1.scan_record("coverage", cover, target_sha256=SG1.coverage_sha256(inventory), scanned_at=stamp)}
    decided = SG1.check(b["image"], inventory=inventory, scans=scans, results={"conventional": conv, "compiled": comp, "coverage": cover},
                        pol=pol, triage=triage, image_policy={}, conventional_target=config_hex,
                        conventional_target_type="image_config", now=now, supplementary=supplementary,
                        triage_evidence=triage_evidence, observation=observation)
    if decided.get("status") != "pass":
        print_refusal(decided, getattr(tools, "env", None))
    else:
        print_findings(decided, getattr(tools, "env", None))
    sg1 = _stage(decided)
    provenance = canonical({"schema": "pdr.candidate-provenance/1.0", "candidate": spec["id"], "commit": commit,
                            "repository": ctx["repository"], "spec_sha256": hashlib.sha256(canonical(spec)).hexdigest(),
                            "dockerfile_sha256": hashlib.sha256(dockerfile).hexdigest(),
                            "source_date_epoch": b["source_date_epoch"], "builds": builds, "pulled": bases + [tool],
                            "identity": {"config": first[0], "manifest": first[1], "layers": list(first[2])}})
    evidence = {"sbom": cdx, "conventional_scan": conv_raw, "compiled_scan": comp_raw, "provenance": provenance,
                "stages": {"SG0": sg0, "SG1": [sg1], "SG2": [sg2], "SG3": [sg3]},
                "supplementary": [supplementary[k] for k in sorted(supplementary)]}
    h = lambda x: hashlib.sha256(x).hexdigest()  # noqa: E731
    st = (conv.get("descriptor") or {}).get("db", {}).get("status", {})
    stages_block = {k: ({"status": "pass", "results_sha256": sorted({h(x) for x in v})} if v else
                        {"status": "not_applicable", "justification": "no_gated_components"}) for k, v in evidence["stages"].items()}
    supplementary_sha256 = sorted({h(x) for x in evidence["supplementary"]})
    ev_block = {"sbom_sha256": h(cdx), "conventional_scan_sha256": h(conv_raw), "compiled_scan_sha256": h(comp_raw),
                "provenance_sha256": h(provenance), "supplementary_sha256": supplementary_sha256,
                "scanners": {k: {"name": (x.get("descriptor") or {}).get("name"), "version": (x.get("descriptor") or {}).get("version")}
                             for k, x in (("conventional", conv), ("compiled", comp))},
                "db": {"schema_version": st.get("schemaVersion"), "built": st.get("built"), "source": st.get("from")},
                "stages": stages_block}
    artifact = {"image_id": image_id, "index_digest": img["identities"].get("top") if img["identities"].get("top") != img["manifest_digest"] else None,
                "manifest_digest": img["manifest_digest"], "config_digest": img["identities"]["config"],
                "platform": dict(spec["platform"]), "components": components, "built": list(spec["built"]), "inputs": inputs,
                "build": {"image": b["image"], "dockerfile_sha256": h(dockerfile)}}
    if getattr(trust, "modality", "sshsig") == "github-environment":
        principal = EA.PRINCIPAL
    else:
        principals = sorted({s["principal"] for s in trust["signers"]})
        if len(principals) != 1:
            raise PipelineError("the anchor must name exactly one signer principal", "principal_ambiguous")
        principal = principals[0]
    if verifier_sha256 is None:
        from tools.security.gate import verifier as V
        verifier_sha256 = V.bundle_sha256()
    try:
        record = A.candidate(kind="execution", purpose=spec["purpose"], entry_points=[spec["entry_point"]], artifact=artifact,
                             evidence=ev_block, policy={"version": p["version"], "sha256": pol["sha256"]},
                             verifier_sha256=verifier_sha256, principal=principal, issued_at=now,
                             expires_at=now + dt.timedelta(hours=VALIDITY_HOURS))
    except A.AuthorizationError as e:
        raise PipelineError(f"record: {e}", "record_invalid") from None
    return {"record": record, "evidence": evidence, "entry_point": spec["entry_point"]}

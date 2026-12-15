"""Isolated execution of a check on the reference and on the candidate (0.5-01; doc 41 §7).

Reference: the pinned upstream run with the reference interpreter (a venv with upstream's pinned
requirements, Python 3.12) in a fresh working directory exported with `git archive` from the
read-only reference copy. The copy itself is never written.

Candidate: the same check inside the GCP pipeline runtime image, with the image's own
interpreter and its copy of upstream, as a local container that is:
- named `pdreq-<run id>-<case>` and labelled `pdr.equivalence.run=<run id>`;
- `--network none`, `--rm`, no volume except one run-owned directory mounted on data/;
- never given credentials (no environment is passed; HOME and cloud configuration are not mounted).
Cleanup removes only containers carrying this run's label; it never prunes and never touches any
other container, image, network or volume. Blocked images (generator, HAPI derived) are refused.

Every execution failure (missing interpreter, image, timeout, docker error) is returned as an
`infrastructure` result: the case becomes INCONCLUSIVE, never DIVERGENT.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from tools.security.gate.sg5_preexec import platform_args as PF  # R2: the approved platform, never the daemon's choice

BLOCKED_IMAGES = ("generator", "hapi-derived", "hapiproject/hapi")


def default_gate(image: str, purpose: str):
    """Preventive security gate SG5 (A-24a-R3; doc 45): returns the approved image ID or raises."""
    from tools.security.gate import guard
    return guard.require_image(image, purpose)
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


class Refused(RuntimeError):
    pass


def export_checkout(reference_copy: Path, dest_parent: Path, commit: str) -> Path:
    """`git archive <commit>` of the read-only copy into a fresh directory under dest_parent."""
    dest = Path(tempfile.mkdtemp(prefix="ref-", dir=dest_parent))
    tar = dest_parent / f"{dest.name}.tar"
    with open(tar, "wb") as fh:
        r = subprocess.run(["git", "-C", str(reference_copy), "archive", "--format=tar", commit], stdout=fh,
                           stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise RuntimeError("git archive failed")
    with tarfile.open(tar) as tf:
        tf.extractall(dest, filter="data")
    tar.unlink()
    return dest


def run_reference(checkout: Path, python: str, argv: list[str], timeout_s: float, env_extra: dict | None = None) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(checkout), "LANG": "C.UTF-8", "PYTHONHASHSEED": "0", **(env_extra or {})}
    t0 = time.monotonic()
    try:
        r = subprocess.run([python, *argv], cwd=checkout, env=env, capture_output=True, text=True, timeout=timeout_s)
        return {"kind": "completed", "exit": r.returncode, "stdout": r.stdout, "stderr": r.stderr,
                "seconds": round(time.monotonic() - t0, 3)}
    except subprocess.TimeoutExpired:
        return {"kind": "infrastructure", "error": "timeout", "seconds": round(time.monotonic() - t0, 3)}
    except OSError as e:
        return {"kind": "infrastructure", "error": type(e).__name__, "seconds": round(time.monotonic() - t0, 3)}


class Docker:
    """Thin docker CLI wrapper restricted to this run's containers. `cli` is injectable for tests."""

    def __init__(self, run_id: str, cli=subprocess.run, gate=None):
        if not NAME.match(run_id):
            raise Refused("run id must be a plain lower-case name")
        self.gate = gate or default_gate  # injectable for tests only; no switch turns it off
        self.run_id, self.cli, self.label = run_id, cli, f"pdr.equivalence.run={run_id}"
        self.started: list[str] = []

    def name(self, case: str) -> str:
        n = f"pdreq-{self.run_id}-{case}".lower()
        if not NAME.match(n):
            raise Refused("container name not allowed")
        return n

    def run(self, image: str, case: str, argv: list[str], data_dir: Path, timeout_s: float, workdir: str = "/opt/upstream",
            mount_root: bool = False) -> dict:
        """`mount_root`: mount `data_dir` as the whole working directory (the reference image carries no code)."""
        if any(b in image for b in BLOCKED_IMAGES):
            raise Refused(f"image {image!r} is blocked (HAPI/generator gates); not executed")
        image = self.gate(image, f"equivalence-{case}")
        name = self.name(case)
        cmd = ["docker", "run", "--pull=never", *PF(image), "--rm", "--name", name, "--label", self.label, "--network", "none",
               "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "-e", "PYTHONHASHSEED=0",
               "-v", f"{data_dir}:{workdir}" if mount_root else f"{data_dir}:{workdir}/data", "-w", workdir,
               "--entrypoint", "python", image, *argv]
        self.started.append(name)
        t0 = time.monotonic()
        try:
            r = self.cli(cmd, capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.cli(["docker", "rm", "-f", name], capture_output=True, text=True)
            return {"kind": "infrastructure", "error": "timeout", "seconds": round(time.monotonic() - t0, 3)}
        except OSError as e:
            return {"kind": "infrastructure", "error": type(e).__name__, "seconds": round(time.monotonic() - t0, 3)}
        if r.returncode == 125 or (r.returncode != 0 and "Unable to find image" in (r.stderr or "")):
            return {"kind": "infrastructure", "error": "docker could not start the container", "seconds": round(time.monotonic() - t0, 3)}
        return {"kind": "completed", "exit": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "seconds": round(time.monotonic() - t0, 3)}

    def exec_python(self, image: str, case: str, code: str, args: list[str], timeout_s: float = 120) -> dict:
        if any(b in image for b in BLOCKED_IMAGES):
            raise Refused(f"image {image!r} is blocked")
        image = self.gate(image, f"equivalence-{case}")
        name = self.name(case)
        self.started.append(name)
        r = self.cli(["docker", "run", "--pull=never", *PF(image), "--rm", "--name", name, "--label", self.label, "--network", "none",
                      "--entrypoint", "python", image, "-c", code, *args], capture_output=True, text=True, timeout=timeout_s)
        return {"exit": r.returncode, "stdout": r.stdout, "stderr": r.stderr}

    def release(self, image: str, case: str, host_dir: Path, timeout_s: float = 120) -> int:
        """Make files written by an image's non-root user removable by the owner of the run directory
        (chmod inside a run-labelled container, no network, only `host_dir` mounted)."""
        if any(b in image for b in BLOCKED_IMAGES):
            raise Refused(f"image {image!r} is blocked")
        image = self.gate(image, f"equivalence-{case}-release")
        name = self.name(case)
        self.started.append(name)
        r = self.cli(["docker", "run", "--pull=never", *PF(image), "--rm", "--name", name, "--label", self.label, "--network", "none", "-v", f"{host_dir}:/d",
                      "--entrypoint", "chmod", image, "-R", "-f", "a+rwX", "/d"], capture_output=True, text=True, timeout=timeout_s)
        return r.returncode

    def image_id(self, image: str) -> str | None:
        r = self.cli(["docker", "image", "inspect", image, "--format", "{{.Id}}"], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None

    def leftovers(self) -> list[str]:
        r = self.cli(["docker", "ps", "-a", "--filter", f"label={self.label}", "--format", "{{.Names}}"],
                     capture_output=True, text=True)
        return [n for n in (r.stdout or "").split() if n]

    def cleanup(self) -> dict:
        """Remove only this run's containers (by label and by the names it started)."""
        left = self.leftovers()
        removed = []
        for n in left:
            if n.startswith(f"pdreq-{self.run_id}-"):
                self.cli(["docker", "rm", "-f", n], capture_output=True, text=True)
                removed.append(n)
        return {"removed": removed, "left_after": self.leftovers()}


def copy_plain(src: Path, dst: Path) -> None:
    """Copy a tree without its permission bits (staged inputs may be read-only)."""
    dst.mkdir(parents=True, exist_ok=True)
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src)
        if p.is_symlink():
            continue
        if p.is_dir():
            (dst / rel).mkdir(parents=True, exist_ok=True)
        elif p.is_file():
            (dst / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dst / rel)


def remove_owned(path: Path) -> None:
    """Remove a run-owned directory, making read-only entries writable first."""
    if not path.exists():
        return
    for p in [path, *path.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
    shutil.rmtree(path)


def owned_dir(parent: Path, case: str, seed_from: Path | None = None) -> Path:
    """A run-owned data directory writable by the image's non-root user."""
    d = Path(tempfile.mkdtemp(prefix=f"data-{case}-", dir=parent))
    if seed_from and seed_from.exists():
        copy_plain(seed_from, d / seed_from.name)
    for p in [d, *d.rglob("*")]:
        os.chmod(p, 0o777 if p.is_dir() else 0o666)
    return d

"""The one place that starts an approved container and handles what comes out of it (doc 90). pdr: security-relevant

It takes no decision about the image: SG5 has already approved it. In order:
1. the command must have exactly the reviewed form, and its memory limits must be compatible (`check_command`);
2. the machine must be able to enforce them (`check_host`): without swap accounting Docker only warns and drops the limit;
3. the command is written to the evidence, from the same list that is then executed;
4. the container runs. Its output is read continuously and discarded beyond a fixed amount, so that a talkative container neither
   fills the memory nor blocks;
5. the output is sanitized and only then printed and written to the evidence, with what was cut stated. What must be recognized over
   several lines is replaced before a long line is removed, and the state at the cut is remembered (`text_guard`, doc 98).

The exit code is Docker's and nothing in step 5 changes it: output that cannot be shown is withheld, and the result stays.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.security import evidence_sanitizer as ES  # noqa: E402
from tools.security.gate import text_guard as TG  # noqa: E402

COMMAND_SCHEMA = "pdr.container-command/1.0"
OUTPUT_SCHEMA = "pdr.container-output/1.0"
KEEP = 64 << 10        # bytes kept from the start of each stream, and again from its end
MAX_LINES = 400        # lines shown from the start of what was kept, and again from its end
MAX_LINE = 1000        # characters of a line
SECONDS = 30           # to clean one stream; then it is withheld
JOIN_SECONDS = 10      # for the readers, once the process has ended
WITHHELD = "<withheld by the sanitizer>"
SECRET_NAME = re.compile(r"(?i)token|secret|password|credential|private_key")
HOST_LIMITS = ["docker", "info", "--format", "{{json .MemoryLimit}} {{json .SwapLimit}} {{json .PidsLimit}}"]
_NAME = re.compile(r"pdr-candidate-[0-9]{1,20}-[0-9]{1,6}")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_PLATFORM = re.compile(r"[a-z0-9]{1,16}/[a-z0-9]{1,16}(?:/[a-z0-9]{1,16})?")
_SIZE = re.compile(r"([1-9][0-9]{0,12})([bkmg]?)")
_RESOURCE = ("-m", "--memory", "--oom", "--kernel-memory", "--cgroup")


class ContainerError(RuntimeError):
    def __init__(self, msg: str, code: str):
        self.code = code
        super().__init__(msg)


# ---------------------------------------------------------------------------------------------- before the start
def _bytes(v: str) -> int | None:
    m = _SIZE.fullmatch(v)
    return int(m[1]) << {"": 0, "b": 0, "k": 10, "m": 20, "g": 30}[m[2]] if m else None


def memory_problem(flags: list[str]) -> str | None:
    """`--memory` and `--memory-swap` once each, as `--name=value`, and equal: Docker's second value is memory plus swap, so equal
    means no swap. Absent, 0 or -1 would allow swap; any other option on memory is refused instead of being interpreted."""
    seen: dict = {}
    for f in flags:
        name, eq, value = f.partition("=")
        if not name.startswith(_RESOURCE):
            continue
        if name not in ("--memory", "--memory-swap") or not eq or name in seen:
            return f"unexpected or repeated option {name[:40]}"
        seen[name] = _bytes(value)
    if set(seen) != {"--memory", "--memory-swap"} or None in seen.values():
        return "a memory limit and a swap limit are both required, as positive sizes"
    return None if seen["--memory"] == seen["--memory-swap"] else "the swap limit must equal the memory limit"


def check_command(argv: list[str], flags: list[str], secrets: list[str]) -> None:
    """The whole command, argument by argument: nothing outside the reviewed form is started, or written to the evidence."""
    ok = isinstance(argv, list) and all(isinstance(a, str) for a in argv) and len(argv) == len(flags) + 8
    ok = ok and argv[:4] == ["docker", "run", "--pull=never", "--platform"] and argv[5] == "--name" and argv[7:-1] == list(flags)
    if not (ok and _PLATFORM.fullmatch(argv[4]) and _NAME.fullmatch(argv[6]) and _IMAGE.fullmatch(argv[-1])):
        raise ContainerError("the command does not have the reviewed form", "command_unexpected")
    why = memory_problem(flags)
    if why:
        raise ContainerError(why, "limits_incompatible")
    if any(s in a for s in secrets for a in argv):
        raise ContainerError("the command contains a secret of this job", "command_secret")


def check_host(docker, env: dict) -> None:
    try:
        r = docker(HOST_LIMITS, timeout=60, env=env)
        got = r.stdout.raw().split() if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        got = []
    if got != [b"true"] * 3:
        raise ContainerError("Docker here cannot enforce the limits of memory, swap and processes, or does not say so", "limits_unsupported")


# ---------------------------------------------------------------------------------------------- the process
class Kept:
    """The start and the end of a stream, in fixed memory, and how much there was."""

    def __init__(self, data: bytes = b""):
        self.head, self.tail, self.total, self._lock = bytearray(), bytearray(), 0, threading.Lock()
        self._state = None  # (last bytes dropped, private key open), once something was dropped
        self.feed(data)

    def feed(self, data: bytes) -> None:
        with self._lock:
            self.total += len(data)
            room = KEEP - len(self.head)
            self.head += data[:room]
            self.tail += data[room:]
            if len(self.tail) > 2 * KEEP:
                self._state = self._after(bytes(self.tail[:-KEEP]))
                del self.tail[:-KEEP]

    def _after(self, dropped: bytes) -> tuple[bytes, bool]:
        return TG.pass_over(*(self._state or TG.pass_over(b"", False, bytes(self.head))), dropped)

    def state_at_cut(self) -> tuple[str, bool]:
        """What was known just before the text `parts` gives as the end."""
        with self._lock:
            tail = bytes(self.tail[-KEEP:])
            before, key_open = self._after(bytes(self.tail[:-KEEP]) + tail[:tail.find(b"\n") + 1])
        return before.decode("utf-8", "replace"), key_open

    def raw(self) -> bytes:
        return self.parts()[0]

    def parts(self) -> tuple[bytes, bytes, int]:
        """(start, end, bytes dropped between them). At a cut the broken lines go too: half a secret has no recognizable form."""
        with self._lock:
            head, tail, total = bytes(self.head), bytes(self.tail[-KEEP:]), self.total
        if len(head) + len(tail) == total:
            return head + tail, b"", 0
        head, tail = head[:head.rfind(b"\n") + 1], tail[tail.find(b"\n") + 1:] if b"\n" in tail else b""
        return head, tail, total - len(head) - len(tail)


class Captured:
    def __init__(self, returncode: int | None, stdout=b"", stderr=b"", ended: str = "exited", complete: bool = True):
        self.returncode, self.ended, self.complete = returncode, ended, complete
        self.stdout, self.stderr = (s if isinstance(s, Kept) else Kept(s) for s in (stdout, stderr))


def _drain(pipe, kept: Kept) -> None:
    try:
        while data := os.read(pipe.fileno(), 65536):
            kept.feed(data)
    except (OSError, ValueError):
        pass
    finally:
        pipe.close()


def stream(argv: list[str], *, timeout: float, env: dict | None = None, is_cancelled=lambda: False, poll: float = 0.2) -> Captured:
    """Run without a shell and without input. Both streams are read to the end, whatever their size."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = Kept(), Kept()
    readers = [threading.Thread(target=_drain, args=x, daemon=True) for x in ((p.stdout, out), (p.stderr, err))]
    for t in readers:
        t.start()
    limit, ended = time.monotonic() + timeout, "exited"
    while True:
        try:
            p.wait(timeout=poll)
            break
        except subprocess.TimeoutExpired:
            ended = "cancelled" if is_cancelled() else "timeout" if time.monotonic() >= limit else "exited"
            if ended != "exited":
                p.kill()  # Docker's client; the container is removed by the cleanup step, which always runs
                p.wait()
                break
    until = time.monotonic() + JOIN_SECONDS
    for t in readers:
        t.join(max(0.0, until - time.monotonic()))
    return Captured(p.returncode if ended == "exited" else None, out, err, ended, not any(t.is_alive() for t in readers))


# ---------------------------------------------------------------------------------------------- the output
def _printable(line: str) -> str:
    """ASCII only, control characters as text, and without the marker that GitHub's log obeys anywhere in a line. (The other one,
    `::`, counts only at the start of a line, and no line here starts with the container's text.)"""
    return "".join(c if " " <= c <= "~" else f"\\x{ord(c):02x}" for c in line.rstrip("\r")).replace("##[", "## [")


def _clean(text: str, san: ES.EvidenceSanitizer) -> list[str]:
    """Sanitized as a whole first, for what spans lines; then each line; then the result once more."""
    if not text:
        return []
    text = san.text(text)
    lines = [_printable(x) for x in text.removesuffix("\n").split("\n")]
    if san.findings_text("\n".join(lines)):
        lines = [WITHHELD if san.findings_text(x) else x for x in lines]
        if san.findings_text("\n".join(lines)):
            raise ES.SanitizationError("residual finding across lines")
    return lines


def shown(kept: Kept, secrets: list[str]) -> dict:
    head, tail, dropped = kept.parts()
    rec = {"bytes_total": kept.total, "bytes_dropped": dropped, "lines_omitted": 0, "lines_cut": 0, "withheld": False, "lines": []}
    try:
        san = TG.sanitizer(secrets)
        head, tail = head.decode("utf-8", "replace"), tail.decode("utf-8", "replace")
        with TG.time_limit(SECONDS):
            if dropped and TG.is_part_of_json(head):
                head, tail = "<part of a JSON text not shown>\n", ""
            elif dropped:
                tail = TG.after_cut(tail, *kept.state_at_cut())
            (head, a), (tail, b) = TG.without_long_lines(head), TG.without_long_lines(tail)
            rec["lines_cut"] = a + b
            first, last = _clean(head, san), _clean(tail, san)
        if len(first) + len(last) > 2 * MAX_LINES:
            every = first + last
            rec["lines_omitted"] = len(every) - 2 * MAX_LINES
            first, last = every[:MAX_LINES], every[-MAX_LINES:]
        mark = [f"<cut here: {dropped} bytes and {rec['lines_omitted']} lines not shown>"] if dropped or rec["lines_omitted"] else []
        for x in [*first, *mark, *last]:
            rec["lines_cut"] += len(x) > MAX_LINE
            rec["lines"].append(x if len(x) <= MAX_LINE else x[:MAX_LINE] + " <line cut>")
    except Exception:  # noqa: BLE001 - what cannot be proven clean is not shown
        rec.update(withheld=True, lines=[WITHHELD], lines_cut=0)
    rec["truncated"] = bool(dropped or rec["lines_omitted"] or rec["lines_cut"])
    return rec


def _say(lines: list[str], out=None) -> None:
    try:
        f = sys.stdout if out is None else out
        f.write("".join(x + "\n" for x in lines))
        f.flush()
    except Exception:  # noqa: BLE001 - a closed log does not change a result
        pass


# ---------------------------------------------------------------------------------------------- all together
def run(argv: list[str], *, flags: list[str], write, env: dict, docker=stream, timeout: float = 3600, is_cancelled=lambda: False) -> dict:
    """`write(name, bytes)` stores one evidence file. Returns the result with Docker's own exit code; raises before the start when
    anything is not as reviewed, and after it only for a timeout or a cancellation, with the output already published."""
    secrets = [v for k, v in env.items() if SECRET_NAME.search(k) and len(v) >= 8]
    client_env = {k: v for k, v in env.items() if not SECRET_NAME.search(k)}
    argv = list(argv) if isinstance(argv, (list, tuple)) else argv
    check_command(argv, flags, secrets)
    check_host(docker, client_env)
    listed = json.dumps(argv)
    write("container-command.json", json.dumps({"schema": COMMAND_SCHEMA, "argv": argv, "argv_sha256": hashlib.sha256(listed.encode()).hexdigest(),
                                                "host_enforces": ["memory", "swap", "pids"]}, sort_keys=True).encode())
    _say([f"container command: {listed}"])
    if is_cancelled():
        raise ContainerError("run cancelled", "cancelled")
    r = docker(argv, timeout=timeout, env=client_env, is_cancelled=is_cancelled)
    res = {"status": "pass" if r.returncode == 0 else "fail", "returncode": r.returncode, "ended": r.ended, "argv": argv, "output": "published"}
    rec = {"schema": OUTPUT_SCHEMA, "returncode": r.returncode, "ended": r.ended, "complete": r.complete,
           "streams": {n: shown(k, secrets) for n, k in (("stdout", r.stdout), ("stderr", r.stderr))}}
    for n, s in rec["streams"].items():
        _say([f"container {n} | {x}" for x in s["lines"]])
        if s["truncated"] or s["withheld"]:
            _say([f"container {n}: {s['bytes_total']} bytes in total; truncated={s['truncated']} withheld={s['withheld']}"])
    if any(s["withheld"] for s in rec["streams"].values()):
        res["output"] = "withheld"
    try:
        write("container-output.json", json.dumps(rec, sort_keys=True).encode())
    except OSError:
        res["output"] = "unavailable"
        _say(["container output: the evidence file could not be written; the result below stands"])
    if r.ended != "exited":
        raise ContainerError(f"the container did not end: {r.ended}", "cancelled" if r.ended == "cancelled" else "execution_timeout")
    return res

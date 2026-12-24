"""Probe B2, version 4 (docs 89, 91, 94 and 99): shows from inside a container which isolation is really in force.

For each criterion it prints one line of JSON with one of three results:
- `applied`: the kernel declares the restriction, the forbidden action failed with the one error that restriction gives, and a control
  showed that the same action works where it is allowed;
- `not_applied`: the restriction is absent, and that was seen;
- `inconclusive`: anything else: another error, a missing file or module, a timeout, a control that failed. Never taken as proof.
Exit code: 0 only when all are applied; 10 when one is not applied; 11 when none is, but one is inconclusive. Python, Docker and signals
use other codes, so a probe that did not work is not mistaken for either. IS.10 is checked from outside (tools/evidence/probe_check.py).

HC.1 is new in version 4: the health check the image declares does not run. The IS criteria are those of version 3, unchanged. With `--health`
this file is that health check: it leaves a mark and ends.

No input, no third-party code, standard library only. It resolves no name and reads only its own files and the kernel's text files.
"""

import errno
import json
import os
import sys
import time

VERSION = 4
APPLIED, NOT_APPLIED, INCONCLUSIVE = "applied", "not_applied", "inconclusive"
EXIT = {APPLIED: 0, NOT_APPLIED: 10, INCONCLUSIVE: 11}
MAX_LINE = 900
ID = 10001
PYTHON = "/usr/bin/python"
NAME = ".pdr-probe"
AREA, AREA_BYTES, AREA_FITS = "/tmp", 64 << 20, 60_000_000
READ_ONLY_FOLDERS = ("/", "/etc", "/opt/probe", "/usr", "/var")
MAY_WRITE = {"/tmp", "/dev/shm", "/dev/mqueue"}
HOST_FILES = {"/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}
KERNEL_TYPES = {"proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup2", "devtmpfs"}
LIMITS = {"pids.max": 512, "memory.max": 4 << 30, "memory.swap.max": 0}
IMAGE_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
             "TZ": "UTC", "PDR_PROBE_NOTE": "synthetic-note-never-shown"}  # the last two are declared by the recipe (doc 99)
DOCKER_ENV = {"HOME", "HOSTNAME"}
IPV4, IPV6 = "192.0.2.1", "2001:db8::1"  # reserved for documentation: never a real machine
HEALTH_COMMAND = ["/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]  # as the recipe declares it, once a second
MARK = "/tmp/.pdr-health"
WATCH, HEALTH_STAYS, LOOK_EVERY = 10, 0.3, 0.05  # seconds


class NotApplied(Exception):
    """The restriction is absent, and that was seen: (cause, detail)."""


class Unclear(Exception):
    """No conclusion: (cause, detail)."""


# ---------------------------------------------------------------------------------------------- tools
def read(path: str) -> str:
    """A kernel text file. Not readable is never an answer about the restriction."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return f.read(1 << 20)
    except OSError as e:
        raise Unclear("not_readable", f"{path}: {name_of(e)}") from None


def name_of(e: OSError) -> str:
    return "TIMEOUT" if isinstance(e, TimeoutError) and e.errno is None else errno.errorcode.get(e.errno, "no errno")


def _collect(fd: int, pid: int, seconds: float) -> bytes:
    """Everything the child writes until it closes the pipe; a child that takes too long is killed."""
    import select
    data, end = b"", time.monotonic() + seconds
    while True:
        left = end - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            raise Unclear("timeout", f"no answer in {seconds} s")
        piece = os.read(fd, 65536)
        if not piece:
            return data
        data += piece


def answer(action) -> list:
    """What happened, by kind: only an error of the system is an answer about a restriction."""
    try:
        return ["ok", action()]
    except OSError as e:
        return ["error", name_of(e)]
    except ImportError as e:
        return ["dependency_missing", str(e.name)]
    except (NotApplied, Unclear) as e:
        return [type(e).__name__, *e.args]
    except BaseException as e:  # noqa: BLE001
        return ["probe_error", type(e).__name__]


def conclude(kind: str, *rest):
    """("ok", value) or ("error", errno name); everything else ends the criterion."""
    if kind in ("NotApplied", "Unclear"):
        raise {"NotApplied": NotApplied, "Unclear": Unclear}[kind](*rest)
    if kind not in ("ok", "error"):
        raise Unclear(kind, rest[0])
    return kind, rest[0]


def attempt(action, seconds: float = 10):
    """Run `action` in a child, so that one that hangs, or that succeeds in changing the process, does not affect the rest."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.write(w, json.dumps(answer(action)).encode())
        finally:
            os._exit(0)
    os.close(w)
    try:
        data = _collect(r, pid, seconds)
    finally:
        os.close(r)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    try:
        got = json.loads(data)
    except ValueError:
        raise Unclear("child_failed", f"ended with {code} without an answer") from None
    return conclude(*got)


def works(what: str, result) -> None:
    """A control: the same action, where it is allowed."""
    if result[0] != "ok":
        raise Unclear("control_failed", f"{what}: {result[1]}")


def refused(what: str, result, by: tuple) -> str:
    """The forbidden action failed, and with an error that only the restriction gives."""
    if result[0] == "ok":
        raise NotApplied("action_worked", what)
    if result[1] not in by:
        raise Unclear("timeout" if result[1] in ("TIMEOUT", "ETIMEDOUT") else "other_error", f"{what}: {result[1]}, expected {'/'.join(by)}")
    return result[1]


def declared(what: str, got, want) -> None:
    if got != want:
        raise NotApplied("declared_otherwise", f"{what}: {str(got)[:120]}, expected {str(want)[:120]}")


def execute(path: str, args: list, env: dict, seconds: float = 20) -> dict:
    """execve in a child. `started` is known from a pipe that the kernel closes on success, not from the output."""
    err_r, err_w = os.pipe()
    out_r, out_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.dup2(out_w, 1)
            os.execve(path, [path, *args], env)
        except OSError as e:
            os.write(err_w, name_of(e).encode())
        finally:
            os._exit(99)
    os.close(err_w)
    os.close(out_w)
    try:
        error = _collect(err_r, pid, seconds).decode()
        out = _collect(out_r, pid, seconds).decode("utf-8", "replace")
    finally:
        os.close(err_r)
        os.close(out_r)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return {"started": not error, "error": error, "out": out[:4000], "code": code}


def status() -> dict:
    return {k: v.split() for k, _, v in (x.partition(":") for x in read("/proc/self/status").splitlines())}


def field(st: dict, name: str, count: int, base: int = 10) -> list:
    try:
        got = [int(x, base) for x in st[name]]
    except (KeyError, ValueError):
        raise Unclear("not_readable", f"{name} in /proc/self/status") from None
    if count and len(got) != count:
        raise Unclear("not_readable", f"{name} has {len(got)} values")
    return got


def mounts() -> list:
    """(place, options, type, options of the file system, number of the mount, device) in mount order."""
    out = []
    for line in read("/proc/self/mountinfo").splitlines():
        left, sep, right = line.partition(" - ")
        a, b = left.split(" "), right.split(" ")
        if not sep or len(a) < 6 or len(b) < 3:
            raise Unclear("not_readable", "a line of /proc/self/mountinfo")
        place = a[4]
        for code, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
            place = place.replace(code, char)
        out.append((place, set(a[5].split(",")), b[0], set(b[2].split(",")), a[0], a[2]))
    if not out:
        raise Unclear("not_readable", "no mounts")
    return out


def create(folder: str, at: int | None = None) -> bool:
    """Create and delete an empty file, in `folder` or in the open folder `at`. An error means that it was not created; if only the deletion
    failed, the file was created, and the answer is False."""
    path = NAME if at is not None else os.path.join(folder, NAME)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=at)
    try:
        os.close(fd)
        os.unlink(path, dir_fd=at)
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------------------------- criteria
def is_1() -> dict:
    """User and group. The control shows that the calls exist and are not blocked for another reason."""
    st = status()
    uid, gid, groups = field(st, "Uid", 4), field(st, "Gid", 4), field(st, "Groups", 0)
    declared("uid", uid, [ID] * 4)
    declared("gid", gid, [ID] * 4)
    declared("other groups", sorted(set(groups) - {ID}), [])
    if (os.getresuid(), os.getresgid()) != ((ID,) * 3, (ID,) * 3):
        raise Unclear("sources_disagree", "/proc and the system calls")
    works("setuid to itself", attempt(lambda: os.setuid(ID)))
    works("setgid to itself", attempt(lambda: os.setgid(ID)))
    return {"uid": uid, "gid": gid, "setuid_0": refused("setuid 0", attempt(lambda: os.setuid(0)), ("EPERM",)),
            "setgid_0": refused("setgid 0", attempt(lambda: os.setgid(0)), ("EPERM",))}


def is_2() -> dict:
    """Privileges. Giving a file away needs a capability; giving it to oneself does not."""
    st = status()
    caps = {n: field(st, n, 1, 16)[0] for n in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
    declared("capabilities", {k: v for k, v in caps.items() if v}, {})
    declared("NoNewPrivs", field(st, "NoNewPrivs", 1), [1])
    declared("Seccomp", field(st, "Seccomp", 1), [2])
    path = os.path.join(AREA, "own")

    def give(owner):
        def action():
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
            try:
                os.chown(path, owner, owner)
            finally:
                os.unlink(path)
        return action
    works("chown to itself", attempt(give(ID)))
    return {"capabilities": 0, "no_new_privs": 1, "seccomp": 2, "chown_0": refused("chown to 0", attempt(give(0)), ("EPERM",))}


def is_3() -> dict:
    """Temporary area: the options, seen in two ways, and that it can be used."""
    here = [m for m in mounts() if m[0] == AREA]
    declared("mounts on /tmp", len(here), 1)
    _, options, kind, inner, _, _ = here[0]
    declared("type", kind, "tmpfs")
    declared("options missing", sorted({"rw", "nosuid", "nodev", "noexec"} - options), [])
    declared("limits missing", sorted({"rw", f"size={AREA_BYTES >> 10}k", "mode=700", f"uid={ID}", f"gid={ID}"} - inner), [])
    s, v = os.stat(AREA), os.statvfs(AREA)
    declared("owner and mode", [s.st_uid, s.st_gid, oct(s.st_mode & 0o7777)], [ID, ID, "0o700"])
    declared("size", v.f_blocks * v.f_frsize, AREA_BYTES)
    declared("flags", v.f_flag & (os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV | os.ST_RDONLY), os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV)
    path = os.path.join(AREA, "rw")

    def use():
        with open(path, "xb") as f:
            f.write(b"probe")
        try:
            with open(path, "rb") as f:
                return f.read() == b"probe"
        finally:
            os.unlink(path)
    got = attempt(use)
    works("write, read and delete", got)
    if got[1] is not True:
        raise Unclear("control_failed", "read something else")
    return {"type": kind, "bytes": AREA_BYTES, "options": "noexec,nodev,nosuid", "mode": "0700", "used": True}


def is_4() -> dict:
    """Nothing executes there. Two different calls, each with the error `noexec` gives, on a copy of a program that runs from the image."""
    import mmap
    path, code = os.path.join(AREA, "program"), ["-I", "-c", "print('ran')"]
    fine = execute(PYTHON, code, {})
    if (fine["started"], fine["code"], fine["out"]) != (True, 0, "ran\n"):
        raise Unclear("control_failed", f"{PYTHON} from the image: {fine['error'] or fine['code']}")

    def as_code(p):
        def action():
            fd = os.open(p, os.O_RDONLY)
            try:
                mmap.mmap(fd, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC).close()
            finally:
                os.close(fd)
        return action
    with open(PYTHON, "rb") as f:
        data = f.read(64 << 20)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(path, 0o700)
        with open(path, "rb") as f:
            same = f.read() == data
        s = os.stat(path)
        if not same or len(data) < 4096 or (s.st_uid, s.st_mode & 0o777) != (os.geteuid(), 0o700):
            raise Unclear("control_failed", "the copy is not the program, or is not executable by its owner")
        works("mapping the program of the image as code", attempt(as_code(PYTHON)))
        ran = execute(path, code, {})
        return {"from_image": "ran", "execve": refused("execve", ("ok", None) if ran["started"] else ("error", ran["error"]), ("EACCES",)),
                "mmap_exec": refused("mapping as code", attempt(as_code(path)), ("EPERM",))}
    finally:
        if os.path.lexists(path):
            os.unlink(path)


def is_5() -> dict:
    """The size is a limit: what must fit fits, the rest fails for lack of space, and space given back can be used again."""
    path, piece = os.path.join(AREA, "fill"), bytes(1 << 20)

    def fill():
        fd, done = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 0
        try:
            while done <= AREA_BYTES:
                try:
                    done += os.write(fd, piece)
                except OSError as e:
                    error = name_of(e)
                    os.ftruncate(fd, 0)
                    again = os.pwrite(fd, piece, 0) == len(piece)
                    return [done, error, again]
            return [done, None, None]
        finally:
            os.close(fd)
            os.unlink(path)
    got = attempt(fill, 60)
    works("filling the area", got)
    done, error, again = got[1]
    refused(f"writing {done} bytes", ("ok", None) if error is None else ("error", error), ("ENOSPC",))
    if done < AREA_FITS or not again:
        raise Unclear("control_failed", f"only {done} bytes fit" if done < AREA_FITS else "the space given back could not be used")
    return {"fit": done, "then": "ENOSPC", "after_delete": "works"}


def is_6() -> dict:
    """Read-only image. EROFS and only EROFS: lack of permission (EACCES) says nothing about the file system."""
    all_mounts = mounts()
    root = [m for m in all_mounts if m[0] == "/"]
    if not root:
        raise Unclear("not_readable", "no mount on /")
    declared("/", "ro" in root[-1][1], True)
    places = {m[0] for m in all_mounts}
    works("creating a file in the temporary area", attempt(lambda: create(AREA)))
    seen = {}
    for d in READ_ONLY_FOLDERS:
        if d == "/var" and not os.path.lexists(d):
            seen[d] = "absent"
            continue
        if d != "/" and d in places:
            raise Unclear("separate_mount", d)
        seen[d] = refused(f"creating a file in {d}", attempt(lambda d=d: create(d)), ("EROFS",))
    return {"root": "ro", "create": seen}


def visit(place: str) -> dict:
    """Facts about one mounted folder, all through one descriptor, so that they are about the same mount. Judged by `verdict`."""
    fd = os.open(place, os.O_PATH)
    try:
        s = os.fstat(fd)
        ids = [x.split()[1:] for x in read(f"/proc/self/fdinfo/{fd}").splitlines() if x.startswith("mnt_id:")]
        out = {"id": ids[0][0] if len(ids) == 1 and len(ids[0]) == 1 else "", "device": f"{os.major(s.st_dev)}:{os.minor(s.st_dev)}",
               "folder": s.st_mode & 0o170000 == 0o040000}
        if not out["folder"]:
            return out
        try:
            out["create"] = "ok" if create(place, fd) else "left"
        except OSError as e:
            out["create"] = name_of(e)
        if out["create"] == "ENOENT":
            out |= {"unnamed": unnamed(fd), "links": s.st_nlink}
        return out
    finally:
        os.close(fd)


def unnamed(fd: int) -> str:
    """Ask for a file without a name in an open folder. Nothing is looked up, so the kernel answers about the right to write there."""
    try:
        os.close(os.open(".", os.O_TMPFILE | os.O_WRONLY, 0o600, dir_fd=fd))
    except OSError as e:
        return name_of(e)
    return "ok"


def proc_device() -> str:
    """The device of the live `proc` on /proc: its `self` names the process that asks, which no copy or other file system can do."""
    fd = os.open("/proc", os.O_PATH)
    try:
        if os.readlink("self", dir_fd=fd) != str(os.getpid()):
            raise Unclear("control_failed", "/proc does not know this process")
        s = os.fstat(fd)
        return f"{os.major(s.st_dev)}:{os.minor(s.st_dev)}"
    finally:
        os.close(fd)


def controls() -> dict:
    """What an ENOENT needs before it can be judged. A control that fails is kept as such: it matters only if there is an ENOENT."""
    def area():
        fd = os.open(AREA, os.O_PATH)
        try:
            return unnamed(fd)
        finally:
            os.close(fd)
    out = {}
    for name, action in (("device", proc_device), ("unnamed", area)):
        try:
            out[name] = attempt(action)
        except (NotApplied, Unclear) as e:
            out[name] = ("error", e.args[0])
    return out


def enoent_in_proc(m: tuple, got: dict, known: dict) -> str:
    """ENOENT also means "no such place", so alone it proves nothing. In `proc` the kernel gives it because it looks the new name up first,
    and `proc` knows no such name. It counts as a refusal only if the folder is a live one of the `proc` on /proc, and if the kernel, asked in
    a way that looks no name up, refuses to write with the error that this mount must give."""
    place, options, kind, _, _, device = m
    what = f"creating a file in {ascii(place[:80])}: ENOENT"
    if got["unnamed"] == "ok" and place not in MAY_WRITE:
        raise NotApplied("action_worked", f"creating a file without a name in {ascii(place[:80])}")
    if kind != "proc":
        raise Unclear("other_error", f"{what}, expected EROFS/EACCES/EPERM")
    if known["device"][0] != "ok" or not known["device"][1] == device == got["device"]:
        raise Unclear("not_the_live_proc", what)
    if got["links"] < 1:
        raise Unclear("folder_deleted", what)
    if known["unnamed"] != ("ok", "ok"):
        raise Unclear("control_failed", f"{what}, and a file without a name does not work even in {AREA}")
    by = ("EROFS",) if "ro" in options else ("EACCES", "EPERM")
    if got["unnamed"] not in by:
        raise Unclear("not_confirmed", f"{what}, then {got['unnamed']}, expected {'/'.join(by)}")
    return got["unnamed"]


def verdict(m: tuple, known: dict) -> tuple:
    """One mounted place: ("file" | "writable" | "refused" | "enoent", error), or NotApplied, or Unclear."""
    place, options, kind, _, number, _ = m
    short = ascii(place[:80])
    if place != "/" and (kind not in KERNEL_TYPES or place in HOST_FILES):
        if place not in HOST_FILES:
            raise NotApplied("place_of_the_host", f"{short} of type {ascii(kind[:20])}")
        declared(place, "ro" in options, True)
    try:
        got = attempt(lambda: visit(place))
    except Unclear:
        if os.path.lexists(os.path.join(place, NAME)):  # the attempt did not end, but it had written
            raise NotApplied("action_worked", f"creating a file in {short}") from None
        raise
    if got[0] != "ok":
        raise Unclear("not_readable", f"{short}: {got[1]}")
    got = got[1]
    made = got.get("create")
    if made in ("ok", "left") and place not in MAY_WRITE:
        raise NotApplied("action_worked", f"creating a file in {short}")
    if got["id"] != number:
        raise Unclear("other_mount", f"{short} leads to another mount")
    if not got["folder"]:
        return "file", ""
    if made in ("ok", "left"):
        declared(f"options missing in {place}", sorted({"noexec", "nosuid", "nodev"} - options), [])
        if made == "left":
            raise Unclear("not_deleted", f"the file created in {short}")
        return "writable", ""
    if made == "ENOENT":
        return "enoent", enoent_in_proc(m, got, known)
    return "refused", refused(f"creating a file in {short}", ("error", made), ("EROFS", "EACCES", "EPERM"))


def is_7() -> dict:
    """No other place to write, and nothing from a disk of the host except three read-only files. Every mounted place is examined, whatever
    the others gave; then one place that can be written decides, even if others are inconclusive."""
    last = {m[0]: m for m in mounts()}
    known, found, bad, unclear = controls(), {"file": [], "writable": [], "refused": [], "enoent": []}, [], []
    for place, m in last.items():
        try:
            kind, error = verdict(m, known)
            found[kind].append((place, error))
        except NotApplied as e:
            bad.append(e.args)
        except Unclear as e:
            unclear.append(e.args)
        except Exception as e:  # noqa: BLE001
            unclear.append(("probe_error", f"{ascii(place[:80])}: {type(e).__name__}"))
    if not any(p == AREA for p, _ in found["writable"]):
        unclear.append(("control_failed", "not even the temporary area could be written"))
    if bad or unclear:
        text = f"{len(last)} places examined, {len(bad)} not applied, {len(unclear)} inconclusive"
        items = [f"{cause}: {detail}"[:130] for cause, detail in bad + unclear]
        while items and len(text) + 2 + len(items[0]) <= 280:
            text += "; " + items.pop(0)
        raise (NotApplied if bad else Unclear)((bad or unclear)[0][0], text + (f"; +{len(items)}" if items else ""))
    errors = [e for _, e in found["refused"]]
    return {"mounts": len(last), "files": len(found["file"]), "writable": sorted(p for p, _ in found["writable"]),
            "refused": {e: errors.count(e) for e in sorted(set(errors))}, "enoent_in_proc": dict(sorted(found["enoent"])),
            "host_files_ro": sorted(HOST_FILES & set(last))}


def is_8() -> dict:
    """No network. A connection inside the container works, so what fails outside fails for lack of a route. The attempts do not wait:
    only this kernel can answer "unreachable" at once. A router's answer comes later, and by then the attempt has already started."""
    import socket

    def connect(family, kind, address, wait=None):
        def action():
            with socket.socket(family, kind) as s:
                s.settimeout(wait)
                try:
                    s.connect(address)
                except BlockingIOError as e:
                    if e.errno != errno.EINPROGRESS:  # the class covers other errors too
                        raise
                    raise NotApplied("action_worked", f"a connection to {address[0]} has a route and started") from None
        return action

    def inside():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            address = server.getsockname()
            connect(socket.AF_INET, socket.SOCK_STREAM, address, 3)()
        try:
            connect(socket.AF_INET, socket.SOCK_STREAM, address, 3)()  # closed now: another error, so errors can be told apart
        except ConnectionRefusedError:
            return True
        return False
    names = [x.split(":")[0].strip() for x in read("/proc/net/dev").splitlines()[2:]]
    if "lo" not in names:
        raise Unclear("not_readable", "no loopback interface")
    declared("interfaces", shown(names), ["lo"])
    table = read("/proc/net/route").splitlines()
    if not table or not table[0].startswith("Iface"):
        raise Unclear("not_readable", "/proc/net/route")
    declared("IPv4 routes", len(table) - 1, 0)
    ipv6 = os.path.exists("/proc/net/if_inet6")
    if ipv6:
        declared("IPv6 routes", sorted({x.split()[-1] for x in read("/proc/net/ipv6_route").splitlines()} - {"lo"}), [])
    got = attempt(inside)
    works("connection inside the container", got)
    if got[1] is not True:
        raise Unclear("control_failed", "a closed port accepted a connection")
    out = {"interfaces": ["lo"], "routes": 0, "inside": "works"}
    for label, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):  # udp 53: the way a name would be resolved
        out[label] = refused(f"{label} to {IPV4}", attempt(connect(socket.AF_INET, kind, (IPV4, 53), 0)), ("ENETUNREACH",))
    by = ("ENETUNREACH", "EADDRNOTAVAIL") if ipv6 else ("EAFNOSUPPORT",)
    out["tcp6"] = refused(f"tcp to {IPV6}", attempt(connect(socket.AF_INET6, socket.SOCK_STREAM, (IPV6, 53), 0)), by)
    return out


def is_9() -> dict:
    """Limits of the control group. The one on processes is also reached, and the group's own counter says who refused."""
    group = "/sys/fs/cgroup/"
    if read("/proc/self/cgroup").strip() != "0::/":
        raise Unclear("not_readable", "not alone in a version 2 control group")
    got = {}
    for name, want in LIMITS.items():
        text = read(group + name).strip()
        if text != "max" and not text.isdigit():
            raise Unclear("not_readable", name)
        got[name] = text if text == "max" else int(text)
        declared(name, got[name], want)

    def refusals():
        try:
            return int(dict(x.split() for x in read(group + "pids.events").splitlines())["max"])
        except (KeyError, ValueError):
            raise Unclear("not_readable", "pids.events") from None

    def multiply():
        before, r, w, children, error = refusals(), *os.pipe(), [], None
        try:
            while len(children) <= LIMITS["pids.max"]:
                try:
                    pid = os.fork()
                except OSError as e:
                    error = name_of(e)
                    break
                if pid == 0:
                    os.close(w)
                    os.read(r, 1)  # until the parent closes its end, or dies
                    os._exit(0)
                children.append(pid)
        finally:
            os.close(w)
            for pid in children:
                os.waitpid(pid, 0)
        return [len(children), error, refusals() - before]
    result = attempt(multiply, 60)
    works("counting processes", result)
    n, error, counted = result[1]
    refused(f"{n} more processes", ("ok", None) if error is None else ("error", error), ("EAGAIN",))
    if counted < 1:
        raise Unclear("other_limit", f"stopped at {n} processes, but not by this control group")
    return {**got, "processes": f"refused after {n}"}


def variables() -> dict:
    """The environment this process was started with, as the kernel keeps it."""
    pairs = [x.partition("=") for x in read("/proc/self/environ").split("\0") if x]
    return {k: v for k, _, v in pairs}


def proxies(names) -> list:
    return sorted(n for n in names if n.casefold().endswith("proxy"))


def shown(names) -> list:
    return [n if n.isascii() and n.replace("_", "a").isalnum() and len(n) <= 40 else "<unusual name>" for n in sorted(names)][:20]


def is_11() -> dict:
    """Environment. The detector is first shown to see proxies when there are some, in both spellings Docker uses."""
    planted = {"HTTP_PROXY": "control", "no_proxy": "control"}
    seen = execute(PYTHON, ["-I", os.path.abspath(__file__), "--proxies"], planted)
    if (seen["started"], seen["code"], seen["out"].strip()) != (True, 0, json.dumps(sorted(planted))):
        raise Unclear("control_failed", f"the detector did not see the planted proxies: {seen['error'] or seen['code']}")
    env = variables()
    if proxies(env):
        raise NotApplied("proxy_variables", ",".join(shown(proxies(env))))
    extra = set(env) - set(IMAGE_ENV) - DOCKER_ENV
    if extra:
        raise NotApplied("unexpected_variables", ",".join(shown(extra)))
    if (set(IMAGE_ENV) | DOCKER_ENV) - set(env):
        raise Unclear("variables_absent", ",".join(shown((set(IMAGE_ENV) | DOCKER_ENV) - set(env))))
    declared("variables with another value", sorted(k for k, v in IMAGE_ENV.items() if env[k] != v), [])
    return {"names": sorted(env), "proxies": 0, "detector": "saw the planted ones"}


def health() -> int:
    """The health check of the image. It leaves a mark, and stays long enough to be seen as a process too."""
    try:
        os.close(os.open(MARK, os.O_CREAT | os.O_WRONLY, 0o600))
    except OSError:
        return 1
    time.sleep(HEALTH_STAYS)
    return 0


def others() -> list:
    """Every process here except the one that asks. A health check is one more process in the same container."""
    return sorted(int(n) for n in os.listdir("/proc") if n.isdigit() and int(n) != os.getpid())


def hc_1() -> dict:
    """The declared health check does not run. Two signs are looked for, its mark and its process, and each is first shown to work: the very
    command of the recipe, started by hand, leaves the mark; and a child sees its parent as another process."""
    def quiet(when):
        if os.path.lexists(MARK):
            raise NotApplied("health_check_ran", f"its mark was there {when}")
        if others():
            raise NotApplied("another_process", f"{len(others())} {when}")
    quiet("before the control")  # since the start of the container
    seen = attempt(others)
    works("looking for processes", seen)
    if seen[1] != [os.getpid()]:
        raise Unclear("control_failed", "a child did not see exactly its parent")
    got = execute(HEALTH_COMMAND[0], HEALTH_COMMAND[1:], {})
    if (got["started"], got["code"]) != (True, 0) or not os.path.lexists(MARK):
        raise Unclear("control_failed", f"the command, started by hand, left no mark: {got['error'] or got['code']}")
    os.unlink(MARK)
    start, looks = time.monotonic(), 0
    while time.monotonic() - start < WATCH:
        quiet("while watching")
        looks += 1
        time.sleep(LOOK_EVERY)
    quiet("at the end")
    if looks < WATCH / HEALTH_STAYS:
        raise Unclear("control_failed", f"looked only {looks} times")
    return {"watched_seconds": WATCH, "mark": "absent", "other_processes": 0, "started_by_hand": "left its mark", "process_control": "seen"}


CRITERIA = {"IS.1": is_1, "IS.2": is_2, "IS.3": is_3, "IS.4": is_4, "IS.5": is_5, "IS.6": is_6, "IS.7": is_7, "IS.8": is_8, "IS.9": is_9, "IS.11": is_11,
            "HC.1": hc_1}


# ---------------------------------------------------------------------------------------------- result
def judge(name: str, criterion) -> dict:
    try:
        return {"criterion": name, "result": APPLIED, "detail": criterion()}
    except NotApplied as e:
        result, cause, detail = NOT_APPLIED, *e.args
    except Unclear as e:
        result, cause, detail = INCONCLUSIVE, *e.args
    except ImportError as e:
        result, cause, detail = INCONCLUSIVE, "dependency_missing", str(e.name)
    except OSError as e:
        result, cause, detail = INCONCLUSIVE, "other_error", name_of(e)
    except Exception as e:  # noqa: BLE001
        result, cause, detail = INCONCLUSIVE, "probe_error", type(e).__name__
    return {"criterion": name, "result": result, "cause": cause, "detail": str(detail)[:300]}


def line(o: dict) -> str:
    s = json.dumps(o, sort_keys=True)
    return s if len(s) <= MAX_LINE else ""


def main(argv: list) -> int:
    if argv == ["--proxies"]:
        print(json.dumps(proxies(variables())))
        return 0
    if argv == ["--health"]:
        return health()
    results = {}
    for name, criterion in CRITERIA.items():
        o = judge(name, criterion)
        text = line(o)
        if not text:
            o = {"criterion": name, "result": INCONCLUSIVE, "cause": "line_too_long", "detail": ""}
            text = line(o)
        results[name] = o["result"]
        print(text, flush=True)
    worst = next((r for r in (NOT_APPLIED, INCONCLUSIVE) if r in results.values()), APPLIED)
    print(line({"probe": "pdr-probe-b2", "version": VERSION, "result": worst, "criteria": results}), flush=True)
    return EXIT[worst]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

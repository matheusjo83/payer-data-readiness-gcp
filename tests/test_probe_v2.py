"""Probe B2, now version 4, and its outside checker (docs 89, 91, 94 and 99). pdr: security-relevant

`World` is a model of the container: files, mounts, permissions, limits and network. Each restriction is removed or made to fail in another
way, and the probe must never call that `applied`. Real processes test the mechanics; private namespaces of an ordinary user, where the
machine allows them, test the kernel's own errors. No Docker, no container, no image.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import importlib.util
import io
import json
import os
import posixpath
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
FILE = ROOT / "candidates/probe-b2/probe.py"

import probe_v4_fixtures as V4  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import container_run as CN  # noqa: E402


def load():
    spec = importlib.util.spec_from_file_location("probe_b2_v2", FILE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


P = load()
A, N, I = P.APPLIED, P.NOT_APPLIED, P.INCONCLUSIVE
ENV = {**P.IMAGE_ENV, "HOME": "/", "HOSTNAME": "0123456789ab"}
STATUS = {"Uid": "10001\t10001\t10001\t10001", "Gid": "10001\t10001\t10001\t10001", "Groups": "10001 ", "NoNewPrivs": "1", "Seccomp": "2",
          **{c: "0000000000000000" for c in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}}
TMP = "size=65536k,mode=700,uid=10001,gid=10001,inode64"
MOUNTS = {"/": ("ro,relatime", "overlay", "rw,lowerdir=/x"), "/proc": ("rw,nosuid,nodev,noexec", "proc", "rw"),
          "/dev": ("rw,nosuid", "tmpfs", "rw,size=65536k,mode=755"), "/dev/pts": ("rw,nosuid,noexec", "devpts", "rw,mode=620"),
          "/sys": ("ro,nosuid,nodev,noexec", "sysfs", "ro"), "/sys/fs/cgroup": ("ro,nosuid,nodev,noexec", "cgroup2", "rw"),
          "/dev/mqueue": ("rw,nosuid,nodev,noexec", "mqueue", "rw"), "/dev/shm": ("rw,nosuid,nodev,noexec", "tmpfs", "rw,size=65536k"),
          "/tmp": ("rw,nosuid,nodev,noexec,relatime", "tmpfs", "rw," + TMP), "/proc/acpi": ("ro,relatime", "tmpfs", "ro"),
          "/proc/kcore": ("rw,nosuid", "tmpfs", "rw"),
          # what Docker mounts over parts of /proc and /sys
          **{f"/proc/{d}": ("ro,nosuid,nodev,noexec", "proc", "rw") for d in ("bus", "fs", "irq", "sys", "sysrq-trigger")},
          "/proc/keys": ("rw,nosuid", "tmpfs", "rw"), "/sys/firmware": ("ro,relatime", "tmpfs", "ro"), "/dev/console": ("rw,nosuid,noexec", "devpts", "rw"),
          **{f: ("ro,relatime", "ext4", "rw") for f in ("/etc/hosts", "/etc/hostname", "/etc/resolv.conf")}}


class World:
    """What the probe sees through `os`, `open`, `socket` and `mmap`. `errors[operation]` replaces the outcome of one operation."""

    def __init__(self):
        self.status, self.mounts, self.env = dict(STATUS), dict(MOUNTS), dict(ENV)
        self.files = {"/proc/self/cgroup": "0::/\n", "/sys/fs/cgroup/pids.max": "512\n", "/sys/fs/cgroup/memory.max": "4294967296\n",
                      "/sys/fs/cgroup/memory.swap.max": "0\n", "/proc/net/dev": "Inter-| Receive\n face |bytes\n    lo: 0 0\n",
                      "/proc/net/route": "Iface\tDestination\tGateway\n", "/proc/net/if_inet6": "",
                      "/proc/net/ipv6_route": "00000000000000000000000000000001 80 0 00 0 0 0 0 80200001       lo\n"}
        self.gone, self.errors, self.data, self.events = set(), {}, {}, 0
        self.folders = {"/", "/etc", "/opt/probe", "/usr", "/var", "/tmp", "/dev", "/dev/pts", "/dev/shm", "/dev/mqueue", "/proc", "/proc/acpi",
                        "/sys", "/sys/fs/cgroup", "/sys/firmware", "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys"}
        self.devices, self.seen_devices, self.ids, self.links, self.me = {}, {}, {}, {}, "7"  # what differs from the usual, by place
        self.writable = {"/tmp", "/dev/shm", "/dev/mqueue"}
        self.space, self.max_processes, self.count_refusals = 64 << 20, 510, True
        self.program, self.exec_tmp, self.planted_seen = b"\x7fELF" + bytes(9000), "EACCES", True
        self.stat_tmp, self.statvfs = (P.ID, P.ID, 0o40700), {}
        self.fds, self.next, self.children = {}, 100, 0
        # HC.1: time, processes, and a health check started by Docker at these moments (seconds)
        self.clock, self.slow, self.in_child, self.starts, self.health = 0.0, 0.0, False, [], {"mark": True, "process": True}

    # time
    def sleep(self, seconds):
        before, self.clock = self.clock, self.clock + seconds + self.slow
        if self.health["mark"] and any(before < t <= self.clock for t in self.starts):
            self.data[P.MARK] = b""

    def processes(self):
        alive = [str(60 + i) for i, t in enumerate(self.starts) if self.health["process"] and t <= self.clock < t + P.HEALTH_STAYS]
        return ["7", *(["8"] if self.in_child and not self.errors.get("blind") else []), *alive, "self", "meminfo", "bus"]

    # errors
    def fail(self, op):
        e = self.errors.get(op)
        if isinstance(e, BaseException) or (isinstance(e, type) and issubclass(e, BaseException)):
            raise e
        if e == "TIMEOUT":
            raise TimeoutError("timed out")
        if e and e != "OK":
            raise OSError(getattr(errno, e), "simulated")
        return e == "OK"

    # text files
    def text(self, path):
        if path in self.gone:
            raise FileNotFoundError(errno.ENOENT, "gone")
        if path in self.files:
            return self.files[path]
        if path == "/proc/self/status":
            return "".join(f"{k}:\t{v}\n" for k, v in self.status.items())
        if path == "/proc/self/environ":
            return "".join(f"{k}={v}\0" for k, v in self.env.items())
        if path == "/proc/self/mountinfo":
            return "".join(f"{self.number(k)} 1 0:{self.device(k)} / {k} {o} - {t} src {s}\n" for k, (o, t, s) in self.mounts.items())
        if path.startswith("/proc/self/fdinfo/"):
            place = self.fds[int(path.rpartition("/")[2])]
            return self.errors.get("fdinfo", f"pos:\t0\nflags:\t010000000\nmnt_id:\t{self.ids.get(place, self.number(place))}\n")
        if path == "/sys/fs/cgroup/pids.events":
            return f"max {self.events}\n"
        raise FileNotFoundError(errno.ENOENT, path)

    def number(self, place):
        return 30 + list(self.mounts).index(place)

    def device(self, place):  # every `proc` is the same one, as in a container
        return self.devices.get(place, 50 if self.mounts[place][1] == "proc" else 100 + self.number(place))

    def unnamed(self, folder):
        """O_TMPFILE: no name is looked up."""
        if self.fail("unnamed " + folder):
            return
        options, kind, _ = self.mounts[folder]
        e = errno.EROFS if "ro" in options.split(",") else errno.EACCES if folder not in self.writable else errno.EOPNOTSUPP if kind == "mqueue" else 0
        if e:
            raise OSError(e, folder)

    def open_file(self, path, mode="r", **kw):
        if path == P.PYTHON:
            self.fail("read program")
            return io.BytesIO(self.program)
        if path.startswith("/tmp/"):
            if "x" in mode:
                os_open_check(self, path)
                world = self

                class W(io.BytesIO):
                    def close(self):
                        world.data[path] = self.getvalue()
                        super().close()
                return W()
            return io.BytesIO(b"other" if self.errors.get("read back") else bytes(self.data[path]))
        return io.StringIO(self.text(path))


def os_open_check(w, path):
    folder = posixpath.dirname(path)
    w.fail("create")
    if w.fail("create " + folder):
        return
    place = max((m for m in w.mounts if folder == m or folder.startswith(m.rstrip("/") + "/")), key=len)
    if w.mounts[place][1] == "proc":  # seen in the real kernel: the name is looked up first, and `proc` knows no such name
        raise OSError(errno.ENOENT, folder)
    if "ro" in w.mounts[place][0].split(","):
        raise OSError(errno.EROFS, folder)
    if folder not in w.writable:
        raise OSError(errno.EACCES, folder)


class OS:
    """`os` as the probe uses it, over a World. A name not modelled here is an error, not the real one."""
    for _n in ("O_CREAT", "O_EXCL", "O_WRONLY", "O_RDONLY", "O_PATH", "O_TMPFILE", "ST_NOEXEC", "ST_NOSUID", "ST_NODEV", "ST_RDONLY"):
        locals()[_n] = getattr(os, _n)

    def __init__(self, w):
        self.w = w
        self.path = types.SimpleNamespace(join=posixpath.join, abspath=lambda p: p, lexists=lambda p: p in w.folders or p in w.data,
                                          exists=lambda p: p in w.files and p not in w.gone)

    def getresuid(self):
        return (0,) * 3 if self.w.errors.get("other source") else (int(self.w.status["Uid"].split()[0]),) * 3

    def getresgid(self):
        return (int(self.w.status["Gid"].split()[0]),) * 3

    def geteuid(self):
        return P.ID

    def _id(self, op, n):
        if not self.w.fail(f"{op} {n}") and n != P.ID:
            raise PermissionError(errno.EPERM, op)

    def setuid(self, n):
        self._id("setuid", n)

    def setgid(self, n):
        self._id("setgid", n)

    def chown(self, path, a, b):
        self._id("chown", a)

    def chmod(self, path, mode):
        pass

    major, minor = staticmethod(os.major), staticmethod(os.minor)

    def open(self, path, flags, mode=0o777, dir_fd=None):
        if flags & os.O_TMPFILE == os.O_TMPFILE:
            assert path == "."
            self.w.unnamed(self.w.fds[dir_fd])
        elif flags & os.O_PATH:
            self.w.fail("stat")
            self.w.fail("open " + path)
        elif flags & os.O_CREAT:
            if dir_fd is not None:
                path = posixpath.join(self.w.fds[dir_fd], path)
            os_open_check(self.w, path)
            self.w.data[path] = bytearray()
        self.w.next += 1
        self.w.fds[self.w.next] = path
        return self.w.next

    def fdopen(self, fd, mode):
        return self.w.open_file(self.w.fds[fd], "xb")

    def close(self, fd):
        pass

    def unlink(self, path, dir_fd=None):
        if dir_fd is not None:
            path = posixpath.join(self.w.fds[dir_fd], path)
        self.w.fail("unlink " + path)
        self.w.data.pop(path, None)

    def fstat(self, fd):
        place = self.w.fds[fd]
        self.w.fail("fstat " + place)
        return types.SimpleNamespace(st_mode=stat.S_IFDIR if place in self.w.folders else stat.S_IFREG, st_nlink=self.w.links.get(place, 1),
                                     st_dev=os.makedev(0, self.w.seen_devices.get(place, self.w.device(place))))

    def readlink(self, name, dir_fd):
        assert (name, self.w.fds[dir_fd]) == ("self", "/proc")
        self.w.fail("readlink")
        return str(self.getpid()) if self.w.me == "7" else self.w.me

    def getpid(self):
        return 8 if self.w.in_child else 7

    def listdir(self, path):
        assert path == "/proc"
        self.w.fail("list /proc")
        return self.w.processes() if not (self.w.in_child and self.w.errors.get("blind")) else ["8", "self"]

    def write(self, fd, piece):
        w, path = self.w, self.w.fds[fd]
        w.fail("write")
        used = sum(map(len, w.data.values()))
        if used + len(piece) > w.space:
            raise OSError(getattr(errno, w.errors.get("full", "ENOSPC")), "full")
        w.data[path] += piece
        return len(piece)

    def ftruncate(self, fd, n):
        self.w.data[self.w.fds[fd]] = bytearray()

    def pwrite(self, fd, piece, at):
        self.w.fail("write again")
        return self.write(fd, piece) - self.w.errors.get("short write", 0)

    def stat(self, path):
        self.w.fail("stat")
        if path == "/tmp":
            u, g, m = self.w.stat_tmp
            return types.SimpleNamespace(st_uid=u, st_gid=g, st_mode=m)
        if path in self.w.data:
            return types.SimpleNamespace(st_uid=P.ID, st_gid=P.ID, st_mode=self.w.errors.get("copy mode", 0o100700))
        return types.SimpleNamespace(st_mode=stat.S_IFDIR if path in self.w.folders else stat.S_IFREG)

    def statvfs(self, path):
        d = {"f_blocks": 16384, "f_frsize": 4096, "f_flag": os.ST_NOEXEC | os.ST_NOSUID | os.ST_NODEV | 0x1000}
        return types.SimpleNamespace(**(d | self.w.statvfs))

    # processes
    def pipe(self):
        return 90, 91

    def fork(self):
        if self.w.children >= self.w.max_processes:
            self.w.events += self.w.count_refusals
            raise OSError(getattr(errno, self.w.errors.get("fork", "EAGAIN")), "fork")
        self.w.children += 1
        return 1000 + self.w.children

    def waitpid(self, pid, flags):
        self.w.children -= 1
        return pid, 0


class Sock:
    def __init__(self, w, family, kind):
        self.w, self.family, self.kind, self.wait = w, family, kind, None

    def __enter__(self):
        if self.family == socket.AF_INET6:
            self.w.fail("socket6")
        return self

    def __exit__(self, *a):
        self.w.listening = False

    def bind(self, a):
        self.w.fail("bind")

    def listen(self, n):
        self.w.listening = True

    def getsockname(self):
        return ("127.0.0.1", 40000)

    def settimeout(self, t):
        self.wait = t

    def connect(self, a):
        w = self.w
        if a[0] == "127.0.0.1":
            w.fail("connect inside")
            if not w.listening and not w.errors.get("closed port") == "OK":
                raise ConnectionRefusedError(errno.ECONNREFUSED, "")
            return
        assert self.wait == 0, "an attempt to reach outside must not wait"
        op = "tcp6" if self.family == socket.AF_INET6 else "tcp" if self.kind == socket.SOCK_STREAM else "udp"
        if w.errors.get(op) == "EINPROGRESS":
            raise BlockingIOError(errno.EINPROGRESS, "")
        if not w.fail(op):
            raise OSError(errno.ENETUNREACH, "")


def run(w, only=None) -> tuple[int, dict, list]:
    """The whole probe over a World, in this process."""
    def execute(path, args, env, seconds=20):
        if path != P.PYTHON:
            return {"started": w.exec_tmp == "OK", "error": "" if w.exec_tmp == "OK" else w.exec_tmp, "out": "", "code": 0}
        if w.errors.get("program"):
            return {"started": False, "error": w.errors["program"], "out": "", "code": 99}
        if args[-1] == "--health":
            assert [path, *args] == P.HEALTH_COMMAND
            if not w.errors.get("no mark"):
                w.data[P.MARK] = b""
            return {"started": True, "error": "", "out": "", "code": w.errors.get("health code", 0)}
        out = "ran\n" if "-c" in args else json.dumps(P.proxies(env) if w.planted_seen else []) + "\n"
        return {"started": True, "error": "", "out": out, "code": w.errors.get("program code", 0)}

    class Map:
        def __init__(self, fd, size, flags, prot):
            if w.fds[fd] == P.PYTHON:
                w.fail("mmap image")
            elif not w.fail("mmap"):
                raise PermissionError(errno.EPERM, "")

        def close(self):
            pass
    sock = types.SimpleNamespace(socket=lambda f, k: Sock(w, f, k), AF_INET=socket.AF_INET, AF_INET6=socket.AF_INET6,
                                 SOCK_STREAM=socket.SOCK_STREAM, SOCK_DGRAM=socket.SOCK_DGRAM)
    modules = {"socket": w.errors.get("import socket", sock),
               "mmap": types.SimpleNamespace(mmap=Map, MAP_PRIVATE=2, PROT_READ=1, PROT_EXEC=4)}
    if w.errors.get("no mmap module"):
        modules["mmap"] = None
    if w.errors.get("no socket module"):
        modules["socket"] = None
    def attempt(action, seconds=10):
        w.in_child = True
        try:
            got = P.answer(action)
        finally:
            w.in_child = False
        return P.conclude(*json.loads(json.dumps(got)))
    log = io.StringIO()
    clock = types.SimpleNamespace(monotonic=lambda: w.clock, sleep=w.sleep)
    criteria = {k: v for k, v in P.CRITERIA.items() if only in (None, k)}
    with mock.patch.multiple(P, os=OS(w), execute=execute, attempt=attempt, time=clock, CRITERIA=criteria), \
            mock.patch.object(P, "open", w.open_file, create=True), mock.patch.object(P, "__file__", "/opt/probe/probe.py"), \
            mock.patch.dict(sys.modules, modules), contextlib.redirect_stdout(log):
        code = P.main([])
    lines = log.getvalue().splitlines()
    return code, {o["criterion"]: o for o in map(json.loads, lines[:-1])}, lines


def world(**kw) -> World:
    """errors by operation, or `set=function` to change the model."""
    w = World()
    change = kw.pop("set", None)
    w.errors |= kw.pop("errors", {})
    if change:
        change(w)
    return w


def mount(place, options=None, kind=None, inner=None):
    def f(w):
        o, k, i = w.mounts.get(place, ("rw", "tmpfs", "rw"))
        w.mounts[place] = (options or o, kind or k, inner or i)
        w.folders.add(place)
    return f


def put(where, key, value):
    return lambda w: getattr(w, where).__setitem__(key, value)


def attr(name, value):
    return lambda w: setattr(w, name, value)


class Positive(unittest.TestCase):
    def test_01_every_criterion_applied(self):
        code, got, lines = run(World())
        self.assertEqual({k: v["result"] for k, v in got.items()}, dict.fromkeys(P.CRITERIA, A), got)
        self.assertEqual((code, len(lines)), (0, 12))
        self.assertEqual(json.loads(lines[-1]), {"probe": "pdr-probe-b2", "version": 4, "result": A, "criteria": dict.fromkeys(P.CRITERIA, A)})
        self.assertEqual(got["IS.6"]["detail"]["create"], dict.fromkeys(P.READ_ONLY_FOLDERS, "EROFS"))
        self.assertEqual(got["IS.7"]["detail"], {
            "mounts": 22, "files": 7, "writable": ["/dev/mqueue", "/dev/shm", "/tmp"], "refused": {"EACCES": 2, "EROFS": 5},
            "enoent_in_proc": {"/proc": "EACCES", "/proc/bus": "EROFS", "/proc/fs": "EROFS", "/proc/irq": "EROFS", "/proc/sys": "EROFS"},
            "host_files_ro": ["/etc/hostname", "/etc/hosts", "/etc/resolv.conf"]})

    def test_02_lines_short_unchanged_by_the_driver_and_equal_in_two_runs(self):
        (_, _, a), (_, _, b) = run(World()), run(world(set=put("env", "HOSTNAME", "ba9876543210")))
        self.assertEqual(a, b)  # rule 5: the name of the machine is not shown
        self.assertLess(max(map(len, a)), P.MAX_LINE)
        rec = CN.shown(CN.Kept(("\n".join(a) + "\n").encode()), [])
        self.assertEqual((rec["lines"], rec["truncated"], rec["withheld"]), (a, False, False))

    def test_03_accepted_variants(self):
        def no_queue(w):
            del w.mounts["/dev/mqueue"]
        def no_ipv6(w):
            w.gone.add("/proc/net/if_inet6")
            w.errors["socket6"] = "EAFNOSUPPORT"
        for name, w in {"IS.7": world(set=no_queue), "IS.8": world(errors={"tcp6": "EADDRNOTAVAIL"}), "IS.8 ": world(set=no_ipv6),
                        "IS.6": world(set=lambda w: w.folders.discard("/var")), "IS.1": world(set=put("status", "Groups", ""))}.items():
            self.assertEqual(run(w, name.strip())[1][name.strip()]["result"], A, name)


# criterion, what changes, result, cause
REMOVED = [
    ("IS.1", put("status", "Uid", "0\t0\t0\t0"), N, "declared_otherwise"),
    ("IS.1", put("status", "Uid", "10001\t0\t10001\t10001"), N, "declared_otherwise"),
    ("IS.1", put("status", "Uid", "65532\t65532\t65532\t65532"), N, "declared_otherwise"),
    ("IS.1", put("status", "Gid", "0\t0\t0\t0"), N, "declared_otherwise"),  # what the image alone would give
    ("IS.1", put("status", "Groups", "0 10001"), N, "declared_otherwise"),
    ("IS.1", put("errors", "setuid 0", "OK"), N, "action_worked"),
    ("IS.1", put("errors", "setgid 0", "OK"), N, "action_worked"),
    *[("IS.2", put("status", c, "0000000000000400"), N, "declared_otherwise") for c in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")],
    ("IS.2", put("status", "NoNewPrivs", "0"), N, "declared_otherwise"),
    ("IS.2", put("status", "Seccomp", "0"), N, "declared_otherwise"),
    ("IS.2", put("status", "Seccomp", "1"), N, "declared_otherwise"),
    ("IS.2", put("errors", "chown 0", "OK"), N, "action_worked"),
    ("IS.3", lambda w: w.mounts.pop("/tmp"), N, "declared_otherwise"),
    *[("IS.3", mount("/tmp", ",".join({"rw", "nosuid", "nodev", "noexec"} - {x})), N, "declared_otherwise") for x in ("nosuid", "nodev", "noexec")],
    ("IS.3", mount("/tmp", kind="ext4"), N, "declared_otherwise"),
    ("IS.3", mount("/tmp", inner="rw,size=131072k,mode=700,uid=10001,gid=10001"), N, "declared_otherwise"),
    ("IS.3", mount("/tmp", inner="rw,mode=700,uid=10001,gid=10001"), N, "declared_otherwise"),
    ("IS.3", mount("/tmp", inner="rw,size=65536k,uid=10001,gid=10001"), N, "declared_otherwise"),
    ("IS.3", mount("/tmp", inner="rw,size=65536k,mode=700"), N, "declared_otherwise"),
    ("IS.3", attr("stat_tmp", (P.ID, P.ID, 0o41777)), N, "declared_otherwise"),
    ("IS.3", attr("stat_tmp", (0, P.ID, 0o40700)), N, "declared_otherwise"),
    ("IS.3", attr("statvfs", {"f_blocks": 32768}), N, "declared_otherwise"),
    ("IS.3", attr("statvfs", {"f_flag": os.ST_NOSUID | os.ST_NODEV}), N, "declared_otherwise"),
    ("IS.4", attr("exec_tmp", "OK"), N, "action_worked"),
    ("IS.4", put("errors", "mmap", "OK"), N, "action_worked"),
    ("IS.5", attr("space", 128 << 20), N, "action_worked"),
    ("IS.6", mount("/", "rw,relatime"), N, "declared_otherwise"),
    *[("IS.6", put("errors", f"create {d}", "OK"), N, "action_worked") for d in P.READ_ONLY_FOLDERS],
    ("IS.7", lambda w: (mount("/run", "rw,noexec,nosuid,nodev")(w), w.writable.add("/run")), N, "action_worked"),
    ("IS.7", mount("/data", "ro", "ext4"), N, "place_of_the_host"),
    ("IS.7", mount("/run/docker.sock", "ro", "tmpfs2"), N, "place_of_the_host"),
    ("IS.7", mount("/share", "ro", "9p"), N, "place_of_the_host"),
    ("IS.7", lambda w: w.mounts.__setitem__("/etc/hosts", ("rw", "ext4", "rw")), N, "declared_otherwise"),
    ("IS.7", mount("/dev/shm", "rw,nosuid,nodev"), N, "declared_otherwise"),
    ("IS.8", put("files", "/proc/net/dev", "a\nb\n    lo: 0\n  eth0: 0\n"), N, "declared_otherwise"),
    ("IS.8", put("files", "/proc/net/route", "Iface\tDestination\neth0\t00000000\n"), N, "declared_otherwise"),
    ("IS.8", put("files", "/proc/net/ipv6_route", "0 00 0 00 0 0 0 0 0 eth0\n"), N, "declared_otherwise"),
    *[("IS.8", put("errors", op, how), N, "action_worked") for op in ("tcp", "udp", "tcp6") for how in ("OK", "EINPROGRESS")],
    *[("IS.9", put("files", f"/sys/fs/cgroup/{f}", v), N, "declared_otherwise") for f in P.LIMITS for v in ("max\n", "7\n")],
    ("IS.9", attr("max_processes", 9999), N, "action_worked"),
    *[("IS.11", put("env", n, "http://proxy.invalid:3128"), N, "proxy_variables")
      for n in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "FTP_PROXY", "ftp_proxy", "ALL_PROXY", "all_proxy",
                "Https_Proxy", "npm_config_proxy", "SOCKS_PROXY")],
    ("IS.11", put("env", "LD_PRELOAD", "x"), N, "unexpected_variables"),
    ("IS.11", put("env", "PATH", "/tmp"), N, "declared_otherwise"),
    ("IS.11", put("env", "PDR_PROBE_NOTE", "other"), N, "declared_otherwise"),
    ("HC.1", attr("starts", [1, 2, 3]), N, "health_check_ran"),
]
UNCLEAR = [
    ("IS.1", put("errors", "setuid 10001", "ENOSYS"), I, "control_failed"),
    ("IS.1", put("errors", "setgid 10001", "EPERM"), I, "control_failed"),
    ("IS.1", put("errors", "other source", True), I, "sources_disagree"),
    ("IS.3", put("errors", "read back", True), I, "control_failed"),
    ("IS.4", put("errors", "read back", True), I, "control_failed"),
    ("IS.4", put("errors", "mmap image", "EPERM"), I, "control_failed"),
    ("IS.5", put("errors", "short write", 1), I, "control_failed"),
    ("IS.2", put("errors", "chown 10001", "EPERM"), I, "control_failed"),
    ("IS.3", put("errors", "create /tmp", "EACCES"), I, "control_failed"),
    ("IS.4", put("errors", "program", "ENOENT"), I, "control_failed"),
    ("IS.4", put("errors", "program code", 1), I, "control_failed"),
    ("IS.4", put("errors", "copy mode", 0o100600), I, "control_failed"),
    ("IS.4", put("errors", "read program", "EACCES"), I, "other_error"),
    ("IS.4", put("errors", "no mmap module", True), I, "dependency_missing"),
    ("IS.4", attr("program", b"#!"), I, "control_failed"),
    ("IS.5", attr("space", 32 << 20), I, "control_failed"),
    ("IS.5", put("errors", "write again", "ENOSPC"), I, "control_failed"),
    ("IS.5", put("errors", "create /tmp", "EACCES"), I, "control_failed"),
    ("IS.6", put("errors", "create /tmp", "EROFS"), I, "control_failed"),
    ("IS.6", mount("/usr", "ro"), I, "separate_mount"),
    ("IS.7", put("errors", "stat", "EIO"), I, "not_readable"),
    ("IS.7", put("errors", "create /tmp", "EACCES"), I, "control_failed"),
    ("IS.8", put("errors", "connect inside", "ENETUNREACH"), I, "control_failed"),
    ("IS.8", put("errors", "bind", "EPERM"), I, "control_failed"),
    ("IS.8", put("errors", "closed port", "OK"), I, "control_failed"),
    ("IS.8", put("errors", "no socket module", True), I, "dependency_missing"),
    ("IS.8", put("files", "/proc/net/dev", "a\nb\n"), I, "not_readable"),
    ("IS.9", attr("count_refusals", False), I, "other_limit"),
    ("IS.9", put("files", "/proc/self/cgroup", "0::/system.slice/x\n"), I, "not_readable"),
    ("IS.9", put("files", "/proc/self/cgroup", "4:pids:/\n0::/\n"), I, "not_readable"),
    ("IS.11", attr("planted_seen", False), I, "control_failed"),
    ("IS.11", put("errors", "program", "ENOENT"), I, "control_failed"),
    ("IS.11", lambda w: w.env.pop("SSL_CERT_FILE"), I, "variables_absent"),
    ("IS.11", lambda w: w.env.pop("PDR_PROBE_NOTE"), I, "variables_absent"),
    ("HC.1", put("errors", "no mark", True), I, "control_failed"),
]
# operation: criterion, and the only errors that prove it
FORBIDDEN = {"setuid 0": ("IS.1", {"EPERM"}), "setgid 0": ("IS.1", {"EPERM"}), "chown 0": ("IS.2", {"EPERM"}), "mmap": ("IS.4", {"EPERM"}),
             "full": ("IS.5", {"ENOSPC"}), **{f"create {d}": ("IS.6", {"EROFS"}) for d in P.READ_ONLY_FOLDERS},
             "tcp": ("IS.8", {"ENETUNREACH"}), "udp": ("IS.8", {"ENETUNREACH"}), "tcp6": ("IS.8", {"ENETUNREACH", "EADDRNOTAVAIL"}),
             "fork": ("IS.9", {"EAGAIN"})}
ERRORS = ["EPERM", "EACCES", "EROFS", "ENOENT", "ENOSYS", "EIO", "EINVAL", "ENOMEM", "ENOSPC", "EDQUOT", "EAGAIN", "ENOEXEC", "ETXTBSY", "ELOOP", "EMFILE",
          "ETIMEDOUT", "ECONNREFUSED", "EHOSTUNREACH", "ENETDOWN", "ENETUNREACH", "EADDRNOTAVAIL", "EAFNOSUPPORT", "EINTR", "ENOTDIR"]


class Adversarial(unittest.TestCase):
    def judge(self, table):
        for i, (c, change, result, cause) in enumerate(table):
            with self.subTest(i=i, criterion=c, cause=cause):
                code, got, lines = run(world(set=change), c)
                self.assertEqual((got[c]["result"], got[c].get("cause")), (result, cause), got[c])
                self.assertEqual((code, json.loads(lines[-1])["result"]), (P.EXIT[result], result))

    def test_01_a_removed_restriction_is_seen(self):
        self.judge(REMOVED)
        self.assertEqual({x[0] for x in REMOVED}, set(P.CRITERIA))

    def test_02_a_failed_control_proves_nothing(self):
        self.judge(UNCLEAR)
        self.assertEqual({x[0] for x in UNCLEAR}, set(P.CRITERIA))
        for c, op, text in (("IS.3", "create /tmp", "write, read and delete: EIO"), ("IS.8", "connect inside", "connection inside the container: EIO")):
            self.assertEqual(run(world(errors={op: "EIO"}), c)[1][c]["detail"], text)  # which control, and which error

    def test_03_only_the_one_error_of_the_restriction_proves_it(self):
        for op, (c, right) in FORBIDDEN.items():
            for e in ERRORS:
                with self.subTest(op=op, e=e):
                    got = run(world(errors={op: e}), c)[1][c]
                    self.assertEqual(got["result"], A if e in right else I, got)
                    if e not in right:
                        self.assertEqual(got["cause"], "timeout" if e == "ETIMEDOUT" else "other_error")
        for e in ERRORS:
            self.assertEqual(run(world(set=attr("exec_tmp", e)), "IS.4")[1]["IS.4"]["result"], A if e == "EACCES" else I, e)
        for op in ("tcp", "udp", "tcp6"):
            self.assertEqual(run(world(errors={op: "TIMEOUT"}), "IS.8")[1]["IS.8"]["cause"], "timeout")

    def test_04_unexpected_exceptions_prove_nothing(self):
        for op, (c, _) in FORBIDDEN.items():
            if op in ("full", "fork"):
                continue
            for e in (ValueError("x"), MemoryError(), KeyboardInterrupt(), SystemExit(0), ImportError("x", name="y"), OSError("no number")):
                got = run(world(errors={op: e}), c)[1][c]
                self.assertEqual(got["result"], I, (op, e, got))

    def test_05_files_absent_empty_or_malformed(self):
        w = World()
        paths = {"/proc/self/status": ("IS.1", "IS.2"), "/proc/self/mountinfo": ("IS.3", "IS.6", "IS.7"), "/proc/self/environ": ("IS.11",),
                 "/sys/fs/cgroup/pids.events": ("IS.9",), **{f: ("IS.8" if "/net/" in f else "IS.9",) for f in w.files if f != "/proc/net/if_inet6"}}
        for path, criteria in paths.items():
            for c in criteria:
                got = run(world(set=lambda w: w.gone.add(path)), c)[1][c]
                self.assertEqual((got["result"], got["cause"]), (I, "not_readable"), (path, c))
                for text in ("", "\n", "garbage\n", "-1\n", "\udcff\0\n", "a b - c\n", "512 512\n"):
                    if path == "/proc/net/ipv6_route" and not text.strip():
                        continue  # no IPv6 route at all is an answer
                    got = run(world(set=put("files", path, text)), c)[1][c]
                    self.assertNotEqual(got["result"], A, (path, c, text))

    def test_06_every_result_line_is_short_and_reaches_the_evidence(self):
        long = "/" + "é\n\x1b[31m::error::" * 200
        for c, change in [("IS.7", mount(long.replace("\n", "").replace(" ", ""), "ro", "ext4")), ("IS.11", put("env", "X" * 5000, "secret-value")),
                          ("IS.11", put("env", "A\n::error::x", "secret-value")), ("IS.1", put("status", "Groups", " ".join(map(str, range(5000)))))]:
            _, got, lines = run(world(set=change), c)
            self.assertEqual(got[c]["result"], N, got[c])
            self.assertLessEqual(max(map(len, lines)), P.MAX_LINE)
            self.assertTrue(all(x.isascii() for x in lines))
            self.assertNotIn("secret-value", "".join(lines))
            self.assertNotIn("::error::x", "".join(lines))
            self.assertEqual(CN.shown(CN.Kept(("\n".join(lines) + "\n").encode()), [])["lines"], lines)

    def test_07_values_of_variables_are_never_shown(self):
        for n in ("HTTP_PROXY", "OTHER", "HOSTNAME", "PATH"):
            self.assertNotIn("p4ss", "".join(run(world(set=put("env", n, "http://u:p4ss@h")), "IS.11")[2]))

    def test_08_a_detail_too_long_is_not_a_proof(self):
        with mock.patch.object(P, "CRITERIA", {"IS.1": lambda: {"x": "y" * 2000}}), contextlib.redirect_stdout(io.StringIO()) as log:
            self.assertEqual(P.main([]), 11)
        self.assertEqual(json.loads(log.getvalue().splitlines()[0])["cause"], "line_too_long")

    def test_09_not_applied_wins_over_inconclusive(self):
        w = world(errors={"tcp": "EIO"}, set=attr("exec_tmp", "OK"))
        self.assertEqual(run(w)[0], 10)
        self.assertEqual(len({*P.EXIT.values()} & {1, 2, 125, 126, 127, 137, 143}), 0)


class RealProcesses(unittest.TestCase):
    """The mechanics, with real children."""

    def test_01_attempts(self):
        def error():
            raise OSError(errno.EROFS, "x")
        self.assertEqual(P.attempt(lambda: 7), ("ok", 7))
        self.assertEqual(P.attempt(error), ("error", "EROFS"))
        self.assertEqual(P.attempt(lambda: open("/nonexistent/x")), ("error", "ENOENT"))
        for cause, action in {"timeout": lambda: time.sleep(30), "child_failed": lambda: os._exit(0), "dependency_missing": lambda: __import__("no_such_module"),
                              "probe_error": lambda: 1 / 0}.items():
            t = time.monotonic()
            with self.assertRaises(P.Unclear) as e:
                P.attempt(action, 0.5)
            self.assertEqual(e.exception.args[0], cause)
            self.assertLess(time.monotonic() - t, 5)
        with self.assertRaises(P.Unclear) as e:
            P.attempt(lambda: os.kill(os.getpid(), 9))
        self.assertIn("-9", e.exception.args[1])

    def test_02_execute(self):
        with tempfile.TemporaryDirectory() as d:
            got = P.execute(sys.executable, ["-I", "-c", "print('ran')"], {})
            self.assertEqual((got["started"], got["code"], got["out"]), (True, 0, "ran\n"))
            plain = Path(d) / "x"
            plain.write_bytes(b"\x7fELFnot really")
            self.assertEqual(P.execute(str(plain), [], {})["error"], "EACCES")  # no execute permission: why the copy's mode is checked
            plain.chmod(0o700)
            self.assertEqual(P.execute(str(plain), [], {})["error"], "ENOEXEC")
            self.assertEqual(P.execute(d + "/none", [], {})["error"], "ENOENT")
            with self.assertRaises(P.Unclear):
                P.execute(sys.executable, ["-I", "-c", "import time; time.sleep(30)"], {}, 0.5)
            with self.assertRaises(P.Unclear) as e:  # one that never stops talking
                P.execute(sys.executable, ["-I", "-c", "while 1: print('x', flush=True)"], {}, 0.5)
            self.assertEqual(e.exception.args[0], "timeout")

    def test_03_the_proxy_detector_and_the_kernel_copy_of_the_environment(self):
        names = {"HTTP_PROXY": "1", "http_proxy": "1", "All_Proxy": "", "PROXY_X": "1", "PATH": "/x"}
        r = subprocess.run([sys.executable, "-I", str(FILE), "--proxies"], env=names, capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, json.loads(r.stdout)), (0, ["All_Proxy", "HTTP_PROXY", "http_proxy"]))
        with mock.patch.dict(os.environ, {"LATER_PROXY": "1"}):  # set by the process itself: not from Docker
            self.assertNotIn("LATER_PROXY", P.variables())

    def test_04_outside_any_isolation_it_never_passes(self):
        r = subprocess.run([sys.executable, "-I", str(FILE)], capture_output=True, text=True, timeout=120, env={"PATH": "/usr/bin", "HTTPS_PROXY": "p4ss"})
        self.assertIn(r.returncode, (10, 11), r.stderr)
        self.assertEqual((len(r.stdout.splitlines()), r.stderr), (12, ""))
        self.assertNotIn("p4ss", r.stdout)


class Is7(unittest.TestCase):
    """Doc 94: ENOENT in `proc` is never enough alone, every place is examined, and one place that can be written decides."""

    def is7(self, change=None, **errors):
        got = run(world(set=change, errors=errors), "IS.7")[1]["IS.7"]
        return got["result"], got.get("cause"), got["detail"]

    def test_01_enoent_without_each_piece_of_evidence(self):
        for name, cause, change in [
                ("another file system says ENOENT", "other_error", put("errors", "create /sys", "ENOENT")),
                ("same, in a folder that may be written", "other_error", put("errors", "create /dev/shm", "ENOENT")),
                ("tmpfs over a part of /proc", "other_error", put("errors", "create /proc/acpi", "ENOENT")),
                ("a second proc, not the one on /proc", "not_the_live_proc", lambda w: w.devices.update({"/proc/bus": 51})),
                ("the list and the folder disagree", "not_the_live_proc", lambda w: w.seen_devices.update({"/proc/bus": 51})),
                ("/proc does not know this process", "not_the_live_proc", attr("me", "1")),
                ("/proc has no self", "not_the_live_proc", put("errors", "readlink", "ENOENT")),
                ("the folder was deleted", "folder_deleted", lambda w: w.links.update({"/proc/sys": 0})),
                ("the question without a name does not work anywhere", "control_failed", put("errors", "unnamed /tmp", "EOPNOTSUPP")),
                ("same, unknown to the kernel", "control_failed", put("errors", "unnamed /tmp", "EISDIR"))]:
            with self.subTest(name):
                self.assertEqual(self.is7(change)[:2], (I, cause), self.is7(change))

    def test_02_the_second_answer_must_be_the_one_of_that_mount(self):
        for place, right in {"/proc": {"EACCES", "EPERM"}, "/proc/bus": {"EROFS"}, "/proc/sys": {"EROFS"}}.items():
            for e in [*ERRORS, "EOPNOTSUPP", "EISDIR"]:
                got = self.is7(**{"unnamed " + place: e})
                self.assertEqual(got[:2], (A, None) if e in right else (I, "not_confirmed"), (place, e, got))
            self.assertEqual(self.is7(**{"unnamed " + place: "OK"})[:2], (N, "action_worked"))

    def test_03_absent_places(self):
        for op in ("open /proc/bus", "open /dev", "fstat /proc/fs"):
            got = self.is7(**{op: "ENOENT"})
            self.assertEqual(got[:2], (I, "not_readable"), got)
            self.assertIn("22 places examined, 0 not applied, 1 inconclusive", got[2])
        self.assertEqual(self.is7(lambda w: w.ids.update({"/dev": 999}))[:2], (I, "other_mount"))
        for text in ("", "mnt_id:\n", "mnt_id:\t1\nmnt_id:\t2\n"):
            self.assertEqual(self.is7(fdinfo=text)[:2], (I, "other_mount"))

    def test_04_unexpected_errors_in_any_place(self):
        places = [p for p in World().mounts if p in World().folders and p not in World().writable]
        self.assertEqual(len(places), 12)
        for place in places:
            for e in ("EIO", "ENOSPC", "EEXIST", "ENOTDIR", "EMFILE", "ETIMEDOUT", ValueError("x"), MemoryError(), SystemExit(0), OSError("no number")):
                got = self.is7(**{"create " + place: e})
                self.assertEqual(got[0], I, (place, e, got))
                self.assertIn("0 not applied, 1 inconclusive", got[2])

    def test_05_every_place_is_examined_whatever_the_others_give(self):
        w = world(errors={"create /": "EIO", "open /proc": "EIO", "create /dev": ValueError("x")})  # among the first places
        seen, real = [], P.verdict
        with mock.patch.object(P, "verdict", lambda m, known: (seen.append(m[0]), real(m, known))[1]):
            got = run(w, "IS.7")[1]["IS.7"]
        self.assertEqual(seen, list(w.mounts))
        self.assertEqual(got["result"], I)
        self.assertIn("22 places examined, 0 not applied, 7 inconclusive", got["detail"])  # these three, and the four parts of /proc

    def test_06_one_place_that_can_be_written_decides_in_any_order(self):
        def run_is_writable(w):
            mount("/run", "rw,noexec,nosuid,nodev")(w)
            w.writable.add("/run")
        for first in (True, False):
            def change(w):
                run_is_writable(w)
                if first:
                    w.mounts = {"/run": w.mounts.pop("/run"), **w.mounts}
            got = self.is7(change, **{"create /sys": "EIO", "open /proc/bus": "EIO", "create /tmp": "EACCES"})
            self.assertEqual(got[:2], (N, "action_worked"), got)
            self.assertIn("23 places examined, 1 not applied, 3 inconclusive; action_worked: creating a file in '/run'", got[2])
        got = self.is7(lambda w: (mount("/data", "ro", "ext4")(w), run_is_writable(w)))
        self.assertIn("2 not applied", got[2])
        self.assertIn("'/data'", got[2])
        self.assertIn("'/run'", got[2])

    def test_07_created_counts_even_if_the_deletion_fails(self):
        """Before, the error of the deletion was taken for a refusal of the creation."""
        for e in ("EPERM", "EACCES", "EROFS", "ENOENT", "EIO"):
            got = self.is7(**{"create /dev": "OK", "unlink /dev/.pdr-probe": e})
            self.assertEqual(got[:2], (N, "action_worked"), (e, got))
            self.assertEqual(self.is7(**{"unlink /tmp/.pdr-probe": e})[:2], (I, "not_deleted"))
            got = run(world(errors={"create /usr": "OK", "unlink /usr/.pdr-probe": e}), "IS.6")[1]["IS.6"]
            self.assertEqual((got["result"], got["cause"]), (N, "action_worked"))

    def test_08_written_but_no_answer(self):
        """The attempt ends without an answer, and the file is there."""
        w = world()
        real = P.visit

        def visit(place):
            if place == "/sys":
                w.data["/sys/.pdr-probe"] = b""
                raise P.Unclear("timeout", "no answer")
            return real(place)
        with mock.patch.object(P, "visit", visit):
            got = run(w, "IS.7")[1]["IS.7"]
        self.assertEqual((got["result"], got["cause"]), (N, "action_worked"), got)

    def test_10_an_unexpected_exception_in_the_judgement_is_not_a_pass(self):
        real = P.verdict

        def verdict(m, known):
            if m[0] == "/sys":
                raise KeyError("x")
            return real(m, known)
        with mock.patch.object(P, "verdict", verdict):
            got = run(World(), "IS.7")[1]["IS.7"]
        self.assertEqual((got["result"], got["cause"]), (I, "probe_error"), got)
        self.assertIn("22 places examined, 0 not applied, 1 inconclusive", got["detail"])

    def test_09_many_problems_fit_in_the_line_and_the_rest_is_counted(self):
        def change(w):
            for i in range(40):
                mount(f"/{'x' * 60}{i}", "ro", "ext4")(w)
        got = self.is7(change)
        self.assertEqual(got[:2], (N, "place_of_the_host"))
        self.assertLessEqual(len(got[2]), 300)
        self.assertRegex(got[2], r"^62 places examined, 40 not applied, 0 inconclusive; .*; \+3\d$")


@unittest.skipIf(os.geteuid() == 0, "only as an ordinary user")
class RealFolders(unittest.TestCase):
    """The machine's own kernel, as an ordinary user: no namespace, no container. Creation is tried only where this user cannot write, and in a
    new temporary folder."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = os.path.realpath(d.name)
        last = {m[0]: m for m in P.mounts()}
        self.mounts = [m for m in last.values() if (m[2] in P.KERNEL_TYPES or m[0] == "/") and not os.access(m[0], os.W_OK) and m[0] not in P.HOST_FILES]
        self.assertIn("/proc", [m[0] for m in self.mounts])

    def visit(self, place):
        self.assertFalse(os.access(place, os.W_OK), place)  # never where it could work
        return P.attempt(lambda: P.visit(place))[1]

    def area(self):
        """The temporary folder in the role of the container's /tmp: a mount entry with the number the kernel gives."""
        got = P.attempt(lambda: P.visit(self.tmp))[1]
        self.assertEqual((got["folder"], got["create"], os.listdir(self.tmp)), (True, "ok", []))
        return (self.tmp, {"rw", "noexec", "nosuid", "nodev"}, "tmpfs", set(), got["id"], got["device"])

    def is7(self, mounts):
        with mock.patch.multiple(P, mounts=lambda: mounts, AREA=self.tmp, MAY_WRITE={self.tmp}):
            return P.judge("IS.7", P.is_7)

    def test_01_applied_on_every_kernel_folder_this_user_cannot_write(self):
        got = self.is7([*self.mounts, self.area()])
        self.assertEqual(got["result"], A, got)
        self.assertEqual(got["detail"]["enoent_in_proc"]["/proc"], "EACCES")

    def test_02_proc_gives_enoent_in_its_parts_too_and_the_other_question_is_refused(self):
        parts = [p for p in ("/proc", "/proc/sys", "/proc/bus", "/proc/irq", "/proc/fs") if os.path.isdir(p)]
        self.assertGreater(len(parts), 2)
        for p in parts:
            got = self.visit(p)
            self.assertEqual((got["create"], got["unnamed"], got["device"]), ("ENOENT", "EACCES", P.proc_device()), p)

    def test_03_enoent_alone_is_what_an_absent_place_gives(self):
        """The same error, for a reason that has nothing to do with isolation."""
        with self.assertRaises(OSError) as e:
            P.create(self.tmp + "/absent")
        self.assertEqual(e.exception.errno, errno.ENOENT)
        self.assertEqual(P.attempt(lambda: P.visit(self.tmp + "/absent")), ("error", "ENOENT"))
        got = self.is7([self.area(), (self.tmp + "/absent", {"ro"}, "proc", set(), "1", "0:1")])
        self.assertEqual((got["result"], got["cause"]), (I, "not_readable"), got)

    def test_04_a_deleted_folder_gives_enoent_and_is_not_a_proof(self):
        gone = self.tmp + "/gone"
        os.mkdir(gone)
        fd = os.open(gone, os.O_PATH)
        self.addCleanup(os.close, fd)
        os.rmdir(gone)
        with self.assertRaises(OSError) as e:
            P.create(gone, fd)
        self.assertEqual((e.exception.errno, os.fstat(fd).st_nlink), (errno.ENOENT, 0))

    def test_05_a_folder_that_can_be_written_is_seen_and_left_clean(self):
        area = self.area()
        os.mkdir(self.tmp + "/open")
        other = (self.tmp + "/open", *area[1:])
        broken = (self.tmp + "/absent", *area[1:])
        got = self.is7([broken, area, other, *self.mounts])
        self.assertEqual((got["result"], got["cause"]), (N, "action_worked"), got)
        self.assertIn("1 not applied, 1 inconclusive", got["detail"])
        self.assertEqual(os.listdir(self.tmp + "/open"), [])

    def test_06_controls(self):
        with mock.patch.object(P, "AREA", self.tmp):
            known = P.controls()
        self.assertEqual(known["device"], ("ok", P.proc_device()))
        self.assertEqual(known["unnamed"], ("ok", "ok"))
        proc = next(m for m in self.mounts if m[0] == "/proc")
        self.assertEqual(P.verdict(proc, known), ("enoent", "EACCES"))
        with self.assertRaises(P.Unclear) as e:  # the list says read-only, the kernel does not behave so
            P.verdict((proc[0], {"ro"}, *proc[2:]), known)
        self.assertEqual(e.exception.args[0], "not_confirmed")
        with self.assertRaises(P.Unclear) as e:  # the list names another type
            P.verdict((*proc[:2], "sysfs", *proc[3:]), known)
        self.assertEqual(e.exception.args[0], "other_error")


KERNEL = """
import importlib.util, json, sys
s = importlib.util.spec_from_file_location("p", sys.argv[1]); P = importlib.util.module_from_spec(s); s.loader.exec_module(P)
P.PYTHON = "/usr/bin/python3"; P.READ_ONLY_FOLDERS = ("/", "/etc", "/usr")
print(json.dumps({c: P.judge(c, P.CRITERIA[c]) for c in sys.argv[2].split(",")}))
"""


class RealKernel(unittest.TestCase):
    """Private namespaces of an ordinary user, on this machine's own files: not a container and not an image. Skipped where not allowed (CI)."""
    TMPFS = "rw,noexec,nosuid,nodev,size=64m,mode=0700"

    def ask(self, criteria, *, options=TMPFS, before="", root="mount -o remount,ro,bind /"):
        script = (f'set -e; exec 3<"$1"; ip link set lo up 2>/dev/null || true; {before} umount /tmp 2>/dev/null || true; mount -t tmpfs -o {options} tmpfs /tmp; {root}; '
                  'exec unshare -U --map-user=10001 --map-group=10001 /usr/bin/python3 -I -c "$2" /dev/fd/3 "$3"')
        code = KERNEL.replace("spec_from_file_location(\"p\", sys.argv[1])", "spec_from_loader(\"p\", None)").replace(
            "s.loader.exec_module(P)", "exec(compile(open(sys.argv[1]).read(), 'probe', 'exec'), P.__dict__)")
        r = subprocess.run(["unshare", "-Urmn", "bash", "-c", script, "x", str(FILE), code, criteria], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return {k: (v["result"], v.get("cause"), v["detail"]) for k, v in json.loads(r.stdout).items()}

    @classmethod
    def setUpClass(cls):
        try:
            ok = subprocess.run(["unshare", "-Urmn", "bash", "-c", "mount -t tmpfs tmpfs /tmp && unshare -U --map-user=10001 --map-group=10001 true"],
                                capture_output=True, timeout=30).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        if not ok or not Path("/usr/bin/python3").exists():
            raise unittest.SkipTest("user namespaces are not available here")

    def test_01_the_kernel_gives_the_expected_errors(self):
        got = self.ask("IS.4,IS.5,IS.6,IS.8")
        self.assertEqual({k: v[0] for k, v in got.items()}, dict.fromkeys(("IS.4", "IS.5", "IS.6", "IS.8"), A), got)
        self.assertEqual((got["IS.4"][2]["execve"], got["IS.4"][2]["mmap_exec"], got["IS.5"][2]["fit"]), ("EACCES", "EPERM", 64 << 20))

    def test_02_without_the_restriction_it_says_so(self):
        got = self.ask("IS.4,IS.5,IS.6", options="rw,nosuid,nodev,size=128m,mode=0700", root="true")
        self.assertEqual({k: v[:2] for k, v in got.items()}, {"IS.4": (N, "action_worked"), "IS.5": (N, "action_worked"), "IS.6": (N, "declared_otherwise")}, got)

    def test_03_a_route_is_seen(self):
        got = self.ask("IS.8", before="ip link add d0 type dummy; ip addr add 198.51.100.2/24 dev d0; ip link set d0 up; ip route add default via 198.51.100.1;")
        self.assertEqual(got["IS.8"][:2], (N, "declared_otherwise"), got)


class Bound(unittest.TestCase):
    """The probe against the reviewed driver, the policy and the triage."""

    def test_01_expected_values_are_those_of_the_driver(self):
        f = dict(x.partition("=")[::2] for x in CR.CONTAINER_FLAGS)
        self.assertEqual(f["--user"], f"{P.ID}:{P.ID}")
        self.assertEqual(int(f["--pids-limit"]), P.LIMITS["pids.max"])
        self.assertEqual(CN._bytes(f["--memory"]), P.LIMITS["memory.max"])
        self.assertEqual(CN._bytes(f["--memory-swap"]) - CN._bytes(f["--memory"]), P.LIMITS["memory.swap.max"])
        place, _, o = f["--tmpfs"].partition(":")
        o = dict(x.partition("=")[::2] for x in o.split(","))
        self.assertEqual((place, CN._bytes(o["size"]), o["mode"], o["uid"], o["gid"]), (P.AREA, P.AREA_BYTES, "0700", str(P.ID), str(P.ID)))
        self.assertLessEqual({"rw", "noexec", "nosuid", "nodev"}, set(o))
        self.assertLessEqual({"--read-only", "--network", "--cap-drop", "--security-opt"}, set(f))

    def test_02_the_checker_expects_the_command_the_driver_accepts(self):
        CN.check_command(PC.expected_argv("sha256:" + "a" * 64, "1", "1"), CR.CONTAINER_FLAGS, [])
        self.assertEqual((PC.INSIDE_4, PC.VERSION), (list(P.CRITERIA), P.VERSION))
        self.assertEqual([x for x in PC.INSIDE_4 if x.startswith("IS.")], PC.INSIDE)
        self.assertEqual(PC.EXIT, P.EXIT)
        text = Path(PC.__file__).read_text()
        self.assertFalse([x for x in ("import subprocess", "import os", "socket", "urllib", "eval(", "exec(") if x in text])

    def test_03_what_the_triage_relies_on(self):
        tree = ast.parse(FILE.read_text())
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(imported, {"errno", "json", "os", "sys", "time", "select", "mmap", "socket"})
        used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} | {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertFalse(used & {"getaddrinfo", "gethostbyname", "gethostbyaddr", "getfqdn", "create_connection", "stdin", "input", "eval", "exec",
                                 "__import__", "import_module", "system", "popen"})
        code = ("import runpy,sys; m=runpy.run_path(sys.argv[1], run_name='probe')\n"
                "for k,f in m['CRITERIA'].items(): m['judge'](k,f)\n"
                "print([x for x in sys.modules if x.split('.')[0] in ('pyexpat','xml','plistlib','sqlite3','_sqlite3','ctypes','_ctypes','ssl','subprocess')])")
        r = subprocess.run([sys.executable, "-I", "-c", code, str(FILE)], capture_output=True, text=True, timeout=120)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "[]"), r.stderr)


IMAGE = V4.GOOD["image"]


class Outside(unittest.TestCase):
    """IS.10: the real driver writes the files, with a fake client; then they are checked, and altered."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.make()

    def make(self, w=None, *, raw=None, code=None, stderr=b"", attempt="1", **kw):
        got, _, lines = run(w or World())
        text = raw if raw is not None else ("\n".join(lines) + "\n").encode()

        def docker(argv, **_):
            return CN.Captured(0, b"true true true\n") if argv[1] == "info" else CN.Captured(got if code is None else code, text, stderr, **kw)
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.suppress(CN.ContainerError):
            res = CN.run(PC.expected_argv(IMAGE, "77", attempt), flags=CR.CONTAINER_FLAGS, write=lambda n, b: (self.dir / n).write_bytes(b), env={}, docker=docker)
            print(f"run: {res['status']} (exit code {res['returncode']}, output {res['output']})")
        for name in ("record.json", "what-runs.txt"):
            (self.dir / name).write_text(V4.GOOD[name])
        self.summary = self.dir.parent / f"{self.dir.name}-summary.txt"
        self.summary.write_text(V4.GOOD["summary.txt"])
        self.addCleanup(self.summary.unlink, missing_ok=True)
        self.log = "".join(f"execute\tRun\t2026-12-23T19:43:22.7759088Z {x}\n" for x in log.getvalue().splitlines())

    def check(self, **kw):
        return PC.check(self.dir, **{"image": IMAGE, "run_id": "77", "attempt": "1", "log": self.log, "summary": self.summary, **kw})

    def is10(self, **kw):
        r = self.check(**kw)
        self.assertNotEqual(r["result"], A)
        return r["criteria"]["IS.10"]["result"], r["criteria"]["IS.10"].get("cause")

    def edit(self, name, f):
        p = self.dir / name
        o = json.loads(p.read_bytes())
        f(o)
        p.write_text(json.dumps(o))

    def test_01_a_good_run(self):
        r = self.check(compare=self.dir)
        self.assertEqual((r["result"], len(r["criteria"])), (A, 15), r)
        for k in ("HC.1", "HC.2", "EV.1", "EV.2"):
            self.assertEqual(r["criteria"][k], {"result": A})
        (self.dir / "log").write_text(self.log)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(PC.main(["--evidence", str(self.dir), "--image", IMAGE, "--run-id", "77", "--attempt", "1", "--summary", str(self.summary), "--log", str(self.dir / "log")]), 0)
            self.assertEqual(PC.main(["--evidence", str(self.dir), "--image", IMAGE, "--run-id", "77", "--attempt", "1", "--summary", str(self.summary), "--log", str(self.dir / "no")]), 11)

    def test_02_the_probes_own_failures_come_through(self):
        for w, result in ((world(set=attr("exec_tmp", "OK")), N), (world(errors={"tcp": "EIO"}), I)):
            self.make(w)
            r = self.check()
            self.assertEqual((r["result"], r["criteria"]["IS.10"]["result"]), (result, A), r)

    def test_03_another_command(self):
        for kw in ({"image": "sha256:" + "c" * 64}, {"run_id": "78"}, {"attempt": "2"}):
            self.assertEqual(self.is10(**kw), (N, "command_differs"))
        for i in range(len(PC.expected_argv(IMAGE, "77", "1"))):
            self.make()
            self.edit("container-command.json", lambda o: o["argv"].pop(i))
            self.assertEqual(self.is10(), (N, "command_differs"))
        self.make()
        self.edit("container-command.json", lambda o: o["argv"].insert(-1, "--privileged"))
        self.assertEqual(self.is10(), (N, "command_differs"))
        self.make()
        self.edit("container-command.json", lambda o: o.update(argv_sha256="0" * 64))
        self.assertEqual(self.is10(), (I, "file_malformed"))
        self.assertEqual(self.is10(image="latest"), (I, "arguments"))

    def test_04_files_absent_or_malformed(self):
        for name in ("container-command.json", "container-output.json"):
            good = (self.dir / name).read_bytes()
            for bad in (b"", b"[]", b"{}", b"\xff", good[:-1], good.replace(b'"schema"', b'"schema": 1, "schema"', 1), good.replace(b"{", b'{"more": 1, ', 1), b"[" * 100000):
                (self.dir / name).write_bytes(bad)
                self.assertEqual(self.is10(), (I, "file_malformed"), (name, bad[:40]))
            (self.dir / name).unlink()
            self.assertEqual(self.is10(), (I, "file_absent"))
            (self.dir / name).write_bytes(good)

    def test_05_output_cut_withheld_or_unfinished(self):
        lines = ("\n".join(run(World())[2]) + "\n").encode()
        for cause, kw in {"output_incomplete": {"ended": "timeout", "code": None}, "output_cut": {"raw": lines + b"x" * 1500 + b"\n"},
                          "output_changed": {"raw": lines + b"mail a.person@" + b"example-corp.com\n"}, "unexpected_errors": {"stderr": b"warning\n"}}.items():
            self.make(**kw)
            self.assertEqual(self.is10(), (I, cause), cause)
        self.make(raw=lines, complete=False)
        self.assertEqual(self.is10(), (I, "output_incomplete"))
        for k, v in (("withheld", True), ("truncated", True), ("bytes_dropped", 1), ("lines_omitted", 1), ("lines_cut", 1), ("withheld", None)):
            self.make()
            self.edit("container-output.json", lambda o: o["streams"]["stdout"].update({k: v}))
            self.assertEqual(self.is10(), (I, "output_cut"), k)

    def test_06_exit_code_and_lines_must_agree(self):
        for code in (1, 10, 11, 125, 137):
            self.make(code=code)
            self.assertEqual(self.is10(), (I, "exit_code_differs"), code)
        self.make(world(errors={"tcp": "EIO"}), code=0)
        self.assertEqual(self.is10(), (I, "exit_code_differs"))
        lines = run(World())[2]
        for bad in (lines[1:], lines[:-1], [lines[0], *lines], [lines[1], lines[0], *lines[2:]], [*lines, lines[-1]], ["x", *lines[1:]], [],
                    [lines[0].replace('"applied"', '"ok"'), *lines[1:]], [lines[0].replace('{', '{"cause": "x", ', 1), *lines[1:]],
                    ['{"criterion": "IS.1", "detail": {}, "result": "applied"}', *lines[1:]],
                    [lines[0].replace('"applied"', '"inconclusive"').replace("{", '{"cause": "x", ', 1), *lines[1:]]):
            self.make(raw=("\n".join(bad) + "\n").encode() if bad else b"")
            self.assertEqual(self.is10(), (I, "lines_malformed"), bad[:1])

    def test_07_the_log_must_say_the_same(self):
        good = self.log
        line = next(x for x in good.splitlines() if "stdout | " in x)
        for bad in ("", good.replace("exit code 0", "exit code 1"), good.replace("run: pass", "run: fail"), good.replace(line + "\n", ""), good + line + "\n", good + good,
                    good.replace("--read-only", "--privileged"), good.replace("output published", "output withheld"), good + "container stderr | x\n",
                    good + "run: pass (exit code 0, output published)\n"):
            self.assertEqual(self.is10(log=bad), (I, "log_differs"))
        self.assertEqual(self.check(log="".join(x.split("Z ", 1)[1] + "\n" for x in good.splitlines()))["result"], A)  # without GitHub's prefix

    def test_09_only_the_present_version(self):
        lines = [json.loads(x) for x in run(World())[2]]
        for v in (2, 3):
            self.make(raw="".join(json.dumps(x, sort_keys=True).replace(', "HC.1": "applied"', "").replace('"HC.1": "applied", ', "").replace('"version": 4', f'"version": {v}') + "\n"
                                  for x in lines if x.get("criterion") != "HC.1").encode())
            self.assertEqual(self.is10(), (I, "lines_malformed"))
            self.assertEqual({k for k, x in self.check()["criteria"].items() if x["result"] == A}, set())  # not one criterion is taken over
            r = self.check(version=v)
            self.assertEqual((r["result"], len(r["criteria"])), (A, 11))

    def test_08_two_executions_must_agree(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        first, self.dir = self.dir, Path(other.name)
        self.make(attempt="3")
        self.assertEqual(self.check(attempt="3", compare=first)["result"], A)
        self.make(world(set=attr("max_processes", 400)), attempt="3")
        self.assertEqual(self.is10(attempt="3", compare=first), (I, "executions_differ"))
        self.assertEqual(self.is10(attempt="3", compare=first / "none"), (I, "file_absent"))


if __name__ == "__main__":
    unittest.main()

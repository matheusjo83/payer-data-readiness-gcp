"""Scanner containers of the candidate pipeline (doc 68): user, private directories, read-only mounts, evidence.

What these tests prove: the adapter against `SimScanner`, which performs the file operations of Grype 0.122.1's
`db import` and scan (read from its source, doc 68 §3) on **real directories**, deciding access from their real owner
and mode by the kernel's rule for a process without capabilities. That rule is itself checked against this host's
kernel. They do not prove that the real container works: only a new authorized run shows that.
No docker and no scanner is run; no network.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402

ME = (os.geteuid() or 1000, os.getegid() or 1000)
IMAGE_TMP = (0, 0, 0o755)  # the image's /tmp: `WORKDIR /tmp`; the runtime copies its mode to a tmpfs without one


def allowed(owner: tuple[int, int, int], uid: int, gid: int, want: int) -> bool:
    """Classic permission check for a process with no capability: uid 0 gets no exception."""
    o_uid, o_gid, mode = owner
    return ((mode >> 6 if uid == o_uid else mode >> 3 if gid == o_gid else mode) & want) == want


def owner(p: Path) -> tuple[int, int, int]:
    st = os.stat(p)
    return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)


class SimScanner:
    def __init__(self, doc=None):
        self.doc, self.calls = doc or document(), []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        fail = lambda m: SimpleNamespace(returncode=1, stdout=b"", stderr=f"[0000] ERROR {m}: permission denied\n".encode())  # noqa: E731
        k = next(i for i, a in enumerate(argv) if i > 1 and not a.startswith("--"))
        opts, args = argv[2:k], argv[k + 1:]
        val = lambda n: [a.split("=", 1)[1] for a in opts if a.startswith(n + "=")]  # noqa: E731
        uid, gid = (int(x) for x in (val("--user") or ["0:0"])[0].split(":"))
        vols = {v.split(":")[1]: (Path(v.split(":")[0]), v.endswith(":ro")) for v in val("--volume")}
        env = dict(e.split("=", 1) for e in val("--env"))
        tmp = dict(o.split("=", 1) for o in val("--tmpfs")[0].partition(":")[2].split(",") if "=" in o)
        tmp_owner = (int(tmp.get("uid", 0)), int(tmp.get("gid", 0)), int(tmp["mode"], 8) if "mode" in tmp else IMAGE_TMP[2])
        db, db_ro = vols[env["GRYPE_DB_CACHE_DIR"]]
        src, _ = vols["/in"]
        if not allowed(owner(src), uid, gid, 5):
            return fail("open /in")
        if args[:2] == ["db", "import"]:
            if db_ro or not allowed(owner(db), uid, gid, 3):
                return fail("unable to import vulnerability database: unable to create db import temp dir: mkdir /db/tmp-v6-import1")
            if not allowed(tmp_owner, uid, gid, 3):
                return fail("SQLite temporary file for the indexes")
            t = Path(tempfile.mkdtemp(prefix="tmp-v6-import", dir=db))  # 0700, like os.MkdirTemp
            (t / "vulnerability.db").write_bytes((src / Path(args[2]).name).read_bytes())
            (t / "import.json").write_text("{}")
            t.rename(db / "6")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        if not (db / "6").is_dir() or not allowed(owner(db), uid, gid, 1) or not allowed(owner(db / "6"), uid, gid, 5):
            return fail("failed to access database file")
        if args[0].startswith("docker-archive:") and not allowed(tmp_owner, uid, gid, 3):
            return fail("unable to create layer cache in /tmp")
        name = args[0].partition(":")[2].rsplit("/", 1)[1]
        if not allowed(owner(src / name), uid, gid, 4):
            return fail(f"open /in/{name}")
        if F.is_coverage(args[0]):
            return SimpleNamespace(returncode=0, stdout=F.coverage_answer(src, self.doc["descriptor"]["db"]), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=json.dumps(self.doc).encode(), stderr=b"")


def document(*matches) -> dict:
    """The real output's shape: the source of an imported database is `manual import`, scores are floats."""
    d = F.scan(*matches)
    d["descriptor"]["db"]["status"].update({"from": "manual import", "path": "/db/6/vulnerability.db"})
    d["descriptor"].update(configuration={"check-for-app-update": False}, timestamp="2026-12-23T13:00:00Z")
    return d


def match(severity: str, n: int = 1) -> dict:
    return {"vulnerability": {"id": f"CVE-2026-{n:05d}", "severity": severity, "fix": {"state": "fixed", "versions": ["2"]},
                              "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.5}}], "epss": [{"epss": 0.00123}]},
            "relatedVulnerabilities": [], "matchDetails": [{"type": "exact-direct-match", "matcher": "dpkg-matcher"}],
            "artifact": {"name": "libsynth", "version": "1", "type": "deb"}}


class Case(unittest.TestCase):
    def setUp(self):
        self.dirs = []
        for n in ("in", "db"):
            d = Path(tempfile.mkdtemp(prefix=f"pdr-{n}-"))
            self.addCleanup(lambda d=d: __import__("shutil").rmtree(d, ignore_errors=True))
            self.dirs.append(d)
        self.src, self.db = self.dirs
        for n in ("a.tar.zst", "image.tar", "compiled.cdx.json"):
            (self.src / n).write_bytes(b"synthetic")
        self.sim = SimScanner()

    def tools(self, sim=None, user=ME):
        return BP.Tools(runner=sim or self.sim, env={}, user=user)

    def refused(self, fn, code):
        with self.assertRaises(BP.PipelineError) as cm:
            fn()
        self.assertEqual(cm.exception.code, code)
        return str(cm.exception)


class KernelRule(Case):
    @unittest.skipIf(os.geteuid() == 0, "root bypasses the classic check")
    def test_rule_matches_this_kernel(self):
        """Real access() answers for every owner mode, and for a directory of root (the `other` class)."""
        f = self.src / "image.tar"
        for mode in range(0, 0o1000, 0o11):
            f.chmod(mode)
            for want in (4, 2, 1):
                self.assertEqual(os.access(f, want), allowed(owner(f), os.geteuid(), os.getegid(), want), (oct(mode), want))
        f.chmod(0o600)
        root = owner(Path("/usr"))
        if root[0] == 0 and root[1] not in os.getgroups() + [os.getegid()]:
            self.assertEqual(os.access("/usr", os.W_OK), allowed(root, os.geteuid(), os.getegid(), 2))

    def test_root_without_capabilities_cannot_write_another_users_directory(self):
        self.assertFalse(allowed((1001, 1001, 0o755), 0, 0, 3))  # the second run's database directory
        self.assertTrue(allowed((1001, 1001, 0o700), 1001, 1001, 7))


@unittest.skipIf(os.geteuid() == 0, "the directories must belong to an unprivileged user")
class Permissions(Case):
    OLD = ["docker", "run", "--rm", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp",
           "--network=none"]

    def old(self, *extra, db_ro=False, args=("db", "import", "/in/a.tar.zst")):
        return self.sim([*self.OLD, *extra, f"--volume={self.src}:/in:ro", f"--volume={self.db}:/db" + (":ro" if db_ro else ""),
                         "--env=GRYPE_DB_CACHE_DIR=/db", "grype", *args])

    def test_01_regression_second_run(self):
        """The old command on directories with the second run's modes gives its message."""
        self.src.chmod(0o755), self.db.chmod(0o755)
        r = self.old()
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"unable to create db import temp dir: mkdir /db/tmp-v6-import", r.stderr)

    def test_02_user_alone_is_not_enough(self):
        """The two failures that would have come next: the image's /tmp mode, and scans under another user."""
        user = f"--user={ME[0]}:{ME[1]}"
        self.assertIn(b"SQLite temporary file", self.old(user).stderr)
        self.tools().db_import("grype", self.src / "a.tar.zst", self.db)
        self.src.chmod(0o755), self.db.chmod(0o755)
        self.assertEqual(stat.S_IMODE((self.db / "6").stat().st_mode), 0o700)
        self.assertIn(b"failed to access database file", self.old(db_ro=True, args=("sbom:/in/compiled.cdx.json", "--output=json")).stderr)
        self.assertIn(b"layer cache", self.old(user, db_ro=True, args=("docker-archive:/in/image.tar", "--output=json")).stderr)

    def test_03_import_and_scans_accepted(self):
        t = self.tools()
        t.db_import("grype", self.src / "a.tar.zst", self.db)
        for target in ("docker-archive:/in/image.tar", "sbom:/in/compiled.cdx.json"):
            self.assertEqual(json.loads(t.scan("grype", target, self.src, self.db)), self.sim.doc)
        self.assertEqual({p.stat().st_uid for p in self.db.rglob("*")}, {os.geteuid()})  # the cleanup can remove them

    def test_04_least_privilege_of_every_container(self):
        t = self.tools()
        t.db_import("grype", self.src / "a.tar.zst", self.db)
        t.scan("grype", "docker-archive:/in/image.tar", self.src, self.db)
        for argv in self.sim.calls:
            for flag in ("--rm", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--network=none",
                         f"--user={ME[0]}:{ME[1]}", f"--volume={self.src}:/in:ro", "--env=GRYPE_DB_AUTO_UPDATE=false",
                         "--env=GRYPE_CHECK_FOR_APP_UPDATE=false", "--env=HOME=/tmp",
                         f"--tmpfs=/tmp:noexec,nosuid,nodev,mode=0700,uid={ME[0]},gid={ME[1]}"):
                self.assertEqual(argv.count(flag), 1, (flag, argv))
            self.assertFalse([a for a in argv if "privileged" in a.replace("no-new-privileges", "") or "cap-add" in a or "docker.sock" in a or "777" in a])
        writable = [[a for a in argv if a.startswith("--volume=") and not a.endswith(":ro")] for argv in self.sim.calls]
        self.assertEqual(writable, [[f"--volume={self.db}:/db"], []])  # the import only

    def test_05_never_as_root(self):
        self.refused(lambda: self.tools(user=(0, 0)).db_import("g", self.src / "a.tar.zst", self.db), "scanner_user_privileged")
        self.assertEqual(self.sim.calls, [])

    def test_06_only_private_directories_of_this_user_are_mounted(self):
        link, absent = self.src / "link", self.src / "absent"
        link.symlink_to(self.db)
        cases = [(absent, None), (link, None), (self.src / "image.tar", None)]
        cases += [(self.db, m) for m in (0o755, 0o770, 0o777, 0o500)]
        for d, mode in cases:
            with self.subTest(d=d.name, mode=mode):
                if mode is not None:
                    d.chmod(mode)
                self.refused(lambda: self.tools().scan("g", "sbom:/in/x", self.src, d), "scanner_workspace_invalid")
        self.db.chmod(0o700)
        self.refused(lambda: self.tools(user=(ME[0] + 1, 1)).scan("g", "sbom:/in/x", self.src, self.db), "scanner_workspace_invalid")
        self.assertEqual(self.sim.calls, [])


@unittest.skipIf(os.geteuid() == 0, "the directories must belong to an unprivileged user")
class WholePipeline(ProbePipeline):
    """The probe through the real `db_import` and `scan`, on the directories the pipeline itself creates."""

    class Real(ProbeTools):
        def __init__(self, sim):
            super().__init__()
            self.sim = sim

        def db_import(self, *a):
            BP.Tools(runner=self.sim, env={}).db_import(*a)

        def scan(self, *a):
            return BP.Tools(runner=self.sim, env={}).scan(*a)

    def test_evidence_of_a_real_document_reaches_sg4(self):
        previous = os.umask(0o002)  # directory modes must not depend on it
        try:
            made, _ = self.run_bp(tools=self.Real(SimScanner(document(match("Medium")))))
        finally:
            os.umask(previous)
        rec = json.loads(made["record"])
        self.assertEqual(rec["evidence"]["db"]["source"], "manual import")
        r = self.sg4(made, EA.required_comment(rec["artifact"]["image_id"], self.ctx["run_id"], self.ctx["run_attempt"]))
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_untriaged_high_and_critical_refuse_and_say_how_many(self):
        """The gate is unchanged; the refusal now carries the counts. The probe's base had 28 High IDs on 2026-12-11."""
        for sev, want in (("High", "high_not_evaluated: 28 unique"), ("Critical", "critical_present: 28 unique")):
            with self.subTest(sev=sev), self.assertRaises(BP.PipelineError) as cm:
                self.run_bp(tools=self.Real(SimScanner(document(*(match(sev, n) for n in range(28))))))
            self.assertEqual(cm.exception.code, "stage_refused")
            self.assertIn(want, str(cm.exception))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their own module
    setattr(WholePipeline, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

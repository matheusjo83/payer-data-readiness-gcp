"""SG3 and the five device files of an apko image (doc 76). Offline: every device is a tar header built in memory;
none is created, no image is downloaded, built or scanned."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import gate_fixtures as F  # noqa: E402
import test_phase0_pulls_probe as TP  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402

EXPECTED = {"dev/console": (5, 1, 0o620), "dev/null": (1, 3, 0o666), "dev/random": (1, 8, 0o666),
            "dev/urandom": (1, 9, 0o666), "dev/zero": (1, 5, 0o666)}
DEV = ("dev", "dir", None)


def char(name: str, like: str | None = None, kind: str = "char", **change) -> tuple:
    major, minor, mode = EXPECTED[like or name]
    return (name, kind, {"major": major, "minor": minor, "mode": mode, **change})


NULL = char("dev/null")
ALL = [DEV, *(char(n) for n in sorted(EXPECTED))]


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)

    def check(self, *layers: list[tuple] | bytes, binaries=None) -> dict:
        a = self.dir / "img.tar"
        iid = F.image_archive(a, [x if isinstance(x, bytes) else F.layer(x) for x in layers])
        return SG3.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries=binaries or {})

    def refused(self, *layers, why: str):
        r = self.check(*layers)
        self.assertEqual([x["code"] for x in r["reasons"]], ["archive_invalid"], r["reasons"])
        self.assertIn(why, r["reasons"][0]["detail"])

    def accepted(self, *layers, **kw) -> dict:
        r = self.check(*layers, **kw)
        self.assertEqual((r["status"], r["reasons"]), ("pass", []))
        return r["evidence"]


class Accepted(Case):
    def test_01_the_list_is_exactly_the_five_devices(self):
        self.assertEqual(SG3.DEVICES, EXPECTED)

    def test_02_the_five_devices_pass_and_are_in_the_evidence(self):
        ev = self.accepted([("opt", "dir", None)], ALL)
        self.assertEqual(ev["devices"], [{"path": n, "layer": 1, "major": a, "minor": b, "mode": m} for n, (a, b, m) in sorted(EXPECTED.items())])

    def test_03_an_image_without_devices_reports_none(self):
        self.assertEqual(self.accepted([DEV])["devices"], [])

    def test_04_same_device_repeated_by_a_later_layer(self):
        self.assertEqual([d["layer"] for d in self.accepted([DEV, NULL], [DEV, NULL])["devices"]], [1])

    def test_05_time_and_owner_name_headers_are_harmless(self):
        self.accepted([DEV, char("dev/null", pax_headers={"mtime": "1.5"}, uname="root", gname="root")])

    def test_06_a_symlink_elsewhere_to_a_device_is_only_recorded(self):
        # accepted before this change too: a symlink is never followed
        self.accepted([DEV, NULL, ("etc", "dir", None), ("etc/masked", "symlink", "/dev/null")])

    def test_07_a_whiteout_removes_the_device_from_the_view(self):
        self.assertEqual(self.accepted([DEV, NULL], [("dev/.wh.null", "file", b"")])["devices"], [])


class Refused(Case):
    def test_01_each_field_of_each_device(self):
        for name, (major, minor, mode) in EXPECTED.items():
            for change in ({"major": major + 1}, {"minor": minor + 1}, {"mode": 0}, {"mode": mode | 0o001}, {"mode": mode & 0o600},
                           {"mode": mode | 0o4000}, {"mode": mode | 0o1000}, {"uid": 1}, {"gid": 5}):
                with self.subTest(name=name, change=change):
                    self.refused([DEV, char(name, **change)], why="device differs from the accepted one: '" + name)

    def test_02_numbers_of_another_accepted_device(self):
        self.refused([DEV, char("dev/null", like="dev/zero")], why="device differs")

    def test_03_block_devices_and_fifos_at_the_accepted_paths(self):
        for name in EXPECTED:
            self.refused([DEV, char(name, kind="block")], why="device or fifo in layer")
            self.refused([DEV, (name, "fifo", None)], why="device or fifo in layer")

    def test_04_other_devices(self):
        for name, major, minor in (("dev/mem", 1, 1), ("dev/kmsg", 1, 11), ("dev/full", 1, 7), ("dev/tty", 5, 0), ("dev/ptmx", 5, 2),
                                   ("null", 1, 3), ("opt/null", 1, 3), ("usr/dev/null", 1, 3), ("dev/x/null", 1, 3)):
            with self.subTest(name=name):
                parents = [("/".join(name.split("/")[:i]), "dir", None) for i in range(1, name.count("/") + 1)]
                self.refused([*parents, char(name, like="dev/null", major=major, minor=minor)], why="device or fifo in layer")

    def test_05_aliases_of_an_accepted_path(self):
        for name in ("./dev/null", "dev//null", "dev/./null", "dev\\null", "/dev/null", "dev/null/", "DEV/null", "dev/null ", "dev/NULL",
                     "opt/../dev/null"):
            with self.subTest(name=name):
                r = self.check([DEV, char(name, like="dev/null")])
                self.assertEqual([x["code"] for x in r["reasons"]], ["archive_invalid"])

    def test_06_a_device_named_as_a_whiteout(self):
        for name in ("dev/.wh.null", "dev/.wh..wh..opq", ".wh.dev"):
            self.refused([DEV, char(name, like="dev/null")], why="device or fifo in layer")

    def test_07_overlay_whiteout_device(self):
        self.refused([DEV, char("dev/null", major=0, minor=0)], why="device differs")

    def test_08_links_in_place_of_a_device(self):
        for name in EXPECTED:
            self.refused([DEV, (name, "symlink", "/etc/shadow")], why="link in place of a device")
            self.refused([DEV, ("dev/f", "file", b"x"), (name, "hardlink", "dev/f")], why="link in place of a device")
        self.refused([DEV, ("./dev//null", "symlink", "/etc/shadow")], why="link in place of a device")

    def test_09_hard_link_to_a_device(self):
        self.refused([DEV, NULL, ("opt", "dir", None), ("opt/n", "hardlink", "dev/null")], why="hard link to a device")
        self.refused([DEV, NULL], [("n", "hardlink", "./dev/null")], why="hard link to a device")

    def test_10_parent_absent_link_or_file(self):
        self.refused([NULL], why="device outside a real directory")
        self.refused([("opt", "dir", None), ("dev", "symlink", "opt"), NULL], why="device outside a real directory")
        self.refused([DEV], [("dev", "symlink", "opt"), NULL], why="device outside a real directory")
        self.refused([("dev", "file", b""), NULL], why="device outside a real directory")

    def test_11_device_over_another_entry(self):
        self.refused([DEV, ("dev/null", "file", b"x"), NULL], why="device replaces another entry")
        self.refused([DEV, ("dev/null", "file", b"x")], [NULL], why="device replaces another entry")
        self.refused([DEV, ("dev/null", "dir", None)], [NULL], why="device replaces another entry")
        self.refused([DEV, NULL, NULL], why="device replaces another entry")  # twice in one layer

    def test_12_another_entry_over_or_below_a_device(self):
        self.refused([DEV, NULL], [("dev/null", "file", b"x")], why="entry replaces a device")
        self.refused([DEV, NULL], [("dev/null", "dir", None)], why="entry replaces a device")
        self.refused([DEV, NULL], [("dev/null/x", "file", b"x")], why="entry replaces a device")

    def test_13_link_name_and_extended_headers(self):
        self.refused([DEV, char("dev/null", linkname="etc/shadow")], why="content, link name or extended")
        for pax in ({"SCHILY.xattr.security.capability": "x"}, {"LIBARCHIVE.xattr.user.x": "eA=="}, {"path": "dev/null"}, {"uid": "0"},
                    {"SCHILY.dev": "1"}):
            with self.subTest(pax=pax):
                self.refused([DEV, char("dev/null", pax_headers=pax)], why="content, link name or extended")

    def test_14_a_name_changed_by_an_extended_header(self):
        self.refused([DEV, char("dev/null", like="dev/null", pax_headers={"path": "dev/mem"})], why="device or fifo in layer: 'dev/mem'")

    def test_15_a_device_with_content(self):
        ti = tarfile.TarInfo("dev/null")
        ti.type, ti.devmajor, ti.devminor, ti.mode, ti.size = tarfile.CHRTYPE, 1, 3, 0o666, 512
        d = tarfile.TarInfo("dev")
        d.type = tarfile.DIRTYPE
        self.refused(d.tobuf() + ti.tobuf() + b"\0" * 1024, why="content, link name or extended")

    def test_16_the_message_is_one_ascii_line(self):
        r = self.check([DEV, char("dev/x\n::error::\u2028", like="dev/null")])
        detail = r["reasons"][0]["detail"]
        self.assertTrue(detail.isascii() and "\n" not in detail, detail)
        self.assertIn("character 1:3 mode 0666 owner 0:0 in layer 0", detail)

    def test_17_a_device_hidden_by_a_later_layer_is_still_refused(self):
        self.refused([DEV, char("dev/mem", like="dev/null", minor=1)], [("dev/.wh.mem", "file", b"")], why="device or fifo in layer")


class Inspection(Case):
    def test_01_nothing_is_created_or_extracted(self):
        a = self.dir / "img.tar"
        iid = F.image_archive(a, [F.layer(ALL)])
        boom = mock.Mock(side_effect=AssertionError("the inspection must not create files"))
        with mock.patch.object(os, "mknod", boom), mock.patch.object(os, "mkfifo", boom), mock.patch.object(os, "link", boom), \
                mock.patch.object(os, "symlink", boom), mock.patch.object(os, "mkdir", boom), \
                mock.patch.object(tarfile.TarFile, "extract", boom), mock.patch.object(tarfile.TarFile, "extractall", boom), \
                mock.patch.object(tarfile.TarFile, "makedev", boom):
            r = SG3.check("x", archive=a, pol=F.policy(), expected_image_id=iid, expected_binaries={})
        self.assertEqual(r["status"], "pass")
        self.assertEqual([p.name for p in self.dir.iterdir()], ["img.tar"])

    def test_02_a_device_is_not_a_component(self):
        r = self.check(ALL, binaries={"dev/null": hashlib.sha256(b"").hexdigest()})
        self.assertEqual([x["code"] for x in r["reasons"]], ["binary_not_regular"])

    def test_03_the_evidence_names_the_module(self):
        want = hashlib.sha256((ROOT / "tools/security/gate/sg3_image.py").read_bytes()).hexdigest()
        self.assertEqual(self.accepted(ALL)["module_sha256"], want)

    def test_04_module_outside_the_verifier_bundle(self):
        # doc 76 section 5: the anchor does not pin SG3. If it enters the bundle, that section must change with it.
        self.assertFalse([f for f in V.BUNDLE_FILES if str(f).endswith("sg3_image.py")])


def apko_layers(probe_context: Path, extra_top: list[tuple] = ()) -> list[bytes]:
    """The shape of the base (doc 76 section 6): packages per layer, each with a partial package database, the
    top layer with the files of no package (full database, the devices); then the layer of the Dockerfile's COPY."""
    python, lib = b"\x7fELF synthetic", b"\x7fELF lib"
    owned = lambda folder, name, data: f"F:{folder}\nR:{name}\na:0:0:755\nZ:Q1{base64.b64encode(hashlib.sha1(data).digest()).decode()}\n".encode()  # noqa: E731
    pa, pb = b"P:a\n" + owned("usr/bin", "python3.15", python) + owned("usr/bin", "python3", python), b"P:b\n" + owned("usr/lib", "libx.so.1.0", lib)
    db = "usr/lib/apk/db/installed"
    dirs = [("usr", "dir", None), ("usr/lib", "dir", None), ("usr/lib/apk", "dir", None), ("usr/lib/apk/db", "dir", None)]
    package = [("usr", "dir", None), ("usr/bin", "dir", None), ("usr/bin/python3.15", "file", python),
               ("usr/bin/python", "symlink", "python3.15"), ("usr/bin/python3", "hardlink", "usr/bin/python3.15"), *dirs[1:], (db, "file", pa)]
    libs = [("lib", "symlink", "usr/lib"), *dirs, (db, "file", pb), ("usr/lib/libx.so.1", "symlink", "libx.so.1.0"),
            ("usr/lib/libx.so.1.0", "file", lib)]
    top = [*ALL, ("etc", "dir", None), ("etc/passwd", "file", b"root:x:0:0::/:\n"), *extra_top, *dirs, ("etc/os-release", "file", b"ID=wolfi\n"), (db, "file", pa + b"\n" + pb)]
    probe = [("opt", "dir", None), ("opt/probe", "dir", None),
             *((f"opt/probe/{n}", "file", (probe_context / n).read_bytes()) for n in ("inventory.json", "probe.py"))]
    return [F.layer(x) for x in (package, libs, top, probe)]


class ApkoTools(TP.ProbeTools):
    """The archive BuildKit writes (gzip layers, Docker media types, no image index) around an apko-shaped image."""
    extra_top: list[tuple] = []

    def build(self, argv, epoch):
        self.calls.append(("build", tuple(argv)))
        dest = next(a.split("dest=", 1)[1].split(",", 1)[0] for a in argv if a.startswith("--output="))
        self.ids = F.docker_exporter_archive(Path(dest), apko_layers(Path(argv[-1]), self.extra_top))

    def scan(self, tool, target, mount, db):
        out = json.loads(super().scan(tool, target, mount, db))
        return json.dumps(dict(out, distro={"name": "wolfi"}) if target.startswith("docker-archive:") else out).encode()


class Pipeline(TP.ProbePipeline):
    """The probe through the unchanged pipeline and SG4. The inherited tests run again with this image shape."""

    def run_bp(self, pol=None, tools=None, builds=1):
        return super().run_bp(pol, tools or ApkoTools(), builds)

    def test_50_record_passes_sg4_and_the_scanner_reads_the_whole_archive(self):
        scanned = {}

        class T(ApkoTools):
            def scan(self, tool, target, mount, db):
                if target.startswith("docker-archive:"):
                    scanned["sha256"] = hashlib.sha256((Path(mount) / target.rsplit("/", 1)[1]).read_bytes()).hexdigest()
                return super().scan(tool, target, mount, db)

            def load(self, archive, image):
                scanned["loaded"] = hashlib.sha256(Path(archive).read_bytes()).hexdigest()
                return super().load(archive, image)
        made, _ = self.run_bp(tools=T(), builds=2)
        record = json.loads(made["record"])
        self.assertEqual(self.sg4(made, EA.required_comment(record["artifact"]["image_id"], 1001, 1))["status"], "pass")
        self.assertEqual(scanned["sha256"], scanned["loaded"])  # the same bytes, devices included: nothing filtered
        # the evidence of SG3 is bound: listed devices and module hash -> result hash -> record
        raw = made["evidence"]["stages"]["SG3"][0]
        ev = json.loads(raw)["evidence"]
        self.assertEqual({d["path"] for d in ev["devices"]}, set(EXPECTED))
        self.assertEqual(ev["module_sha256"], SG3.MODULE_SHA256)
        self.assertEqual(record["evidence"]["stages"]["SG3"]["results_sha256"], [hashlib.sha256(raw).hexdigest()])
        self.assertEqual(json.loads(made["evidence"]["provenance"])["commit"], self.ctx["commit"])

    def test_51_altered_sg3_evidence_fails_sg4(self):
        made, _ = self.run_bp()
        image_id = json.loads(made["record"])["artifact"]["image_id"]
        doc = json.loads(made["evidence"]["stages"]["SG3"][0])
        doc["evidence"]["module_sha256"] = "0" * 64
        made["evidence"]["stages"]["SG3"] = [BP.canonical(doc)]
        r = self.sg4(made, EA.required_comment(image_id, 1001, 1))
        self.assertIn("stage_record_mismatch", [x["code"] for x in r["reasons"]])

    def test_52_another_device_stops_before_load_and_scan(self):
        tools = ApkoTools()
        tools.extra_top = [("etc/mem", "char", {"major": 1, "minor": 1, "mode": 0o640})]
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=tools)
        self.assertEqual(cm.exception.code, "archive_invalid")
        self.assertIn("'etc/mem' character 1:1 mode 0640 owner 0:0 in layer 2", str(cm.exception))
        self.assertEqual([c[0] for c in tools.calls], ["pull", "pull", "build"])


if __name__ == "__main__":
    unittest.main()

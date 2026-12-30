"""The inventory against the bytes of the image, and proof of scanner coverage (gate 1.17.0, doc 105). pdr: security-relevant

The first class is the false negative found in doc 104: a module with Brotli 1.1.0 inside (CVE-2026-111497, Critical and exploited), an
inventory that leaves it out and a scanner that therefore says nothing. The gate used to pass it. Offline: no Docker, no scanner, no
network. The images are synthetic archives; no real library is in them, only the short texts the gate looks for.
"""

from __future__ import annotations

import base64
import bz2
import copy
import gzip
import hashlib
import io
import json
import lzma
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import test_security_gate_r0 as R0  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import coverage as COV  # noqa: E402
from tools.security.gate import observe as OBS  # noqa: E402
from tools.security.gate import sg1_inspect as SG1  # noqa: E402

BROTLI = b"\0timedownlifeleftbackcodedatashowonlysitecityopenjust\0_ZN13duckdb_brotli20BrotliDecoderVersionEv\0"
OPENSSL = b"\0OpenSSL 3.6.0 1 Oct 2025\0"
KEV = "CVE-2026-111497"
LIB = "opt/lib/libsynth.so"
LIMITS = F.policy()["policy"]["limits"]


def comp(name, version, identity=None, **more) -> dict:
    cpe = f"cpe:2.3:a:{identity}:{version}:*:*:*:*:*:*:*" if identity else None
    return dict({"name": name, "version": version, "cpe": cpe, "evidence": "synthetic"}, **more)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifact(name: str, data: bytes, *components) -> dict:
    return {"name": name, "sha256": sha(data), "components": list(components)}


class Image(unittest.TestCase):
    """SG1 on the real reading of a synthetic image archive."""

    def tmp(self) -> Path:
        d = tempfile.TemporaryDirectory(prefix="pdr-inventory-")
        self.addCleanup(d.cleanup)
        return Path(d.name)

    def observe(self, files: list[tuple], names=(), layers=None, limits=LIMITS) -> dict:
        path = self.tmp() / "i.tar"
        F.image_archive(path, layers or [F.layer([(n, "file", d) if isinstance(d, bytes) else (n, *d) for n, d in files])])
        return OBS.observe(path, limits, list(names))

    def judge(self, files, *artifacts, matches=(), compiled=(), without=(), conventional=None, change=None, triage=None, **kw) -> dict:
        inv = F.inventory(*artifacts)
        obs = self.observe(files, [a["name"] for a in artifacts], **kw)
        inp = F.sg1_inputs(inv, F.scan(*compiled), conventional or F.scan(*matches))
        inp["results"]["coverage"] = F.covered(COV.sbom(inv), without=without)
        inp["scans"]["coverage"] = SG1.scan_record("coverage", inp["results"]["coverage"], target_sha256=SG1.coverage_sha256(inv),
                                                   scanned_at=inp["scans"]["compiled"]["scanned_at"])
        inp["observation"] = obs
        target = obs["image_config"]
        inp["scans"]["conventional"]["target"]["sha256"] = target
        if change:
            change(inp)
        return SG1.check("t", pol=F.policy(), triage=triage or {}, image_policy={}, conventional_target=target, now=F.NOW, **inp)

    def codes(self, r) -> set:
        return {x["code"] for x in r["reasons"]}

    def refused(self, code, r, says=""):
        self.assertEqual(r["status"], "block")
        self.assertIn(code, self.codes(r), r["reasons"])
        self.assertTrue(any(says in (x.get("detail") or "") for x in r["reasons"] if x["code"] == code), r["reasons"])
        self.assertNotIn("findings_list", r["evidence"])
        return r


# ---------------------------------------------------------------------------------------------- the false negative
class BrotliRegression(Image):
    MODULE = F.ZLIB_BYTES + BROTLI

    def test_01_left_out_of_the_inventory_and_nothing_reported(self):
        """Doc 104: both scans are silent because nobody asked about Brotli."""
        r = self.refused("embedded_component_undeclared", self.judge([(LIB, self.MODULE)], artifact(LIB, self.MODULE, F.zlib())), "brotli")
        self.assertEqual(self.codes(r), {"embedded_component_undeclared"})  # nothing else would have stopped it
        self.assertEqual(r["evidence"]["refusal_list"]["total"], 0)

    def test_02_the_same_module_without_brotli_passes(self):
        r = self.judge([(LIB, F.ZLIB_BYTES)], artifact(LIB, F.ZLIB_BYTES, F.zlib()))
        self.assertEqual((r["status"], r["reasons"]), ("pass", []))

    def test_03_listed_the_exploited_critical_blocks(self):
        x = F.match(KEV, "brotli", "1.1.0", "Critical", kev=True)
        r = self.judge([(LIB, self.MODULE)], artifact(LIB, self.MODULE, F.zlib(), comp("brotli", "1.1.0", "google:brotli")), compiled=[x])
        self.assertLessEqual({"critical_present", "kev_present"}, self.codes(r))
        self.assertEqual([(f["id"], f["exploited"]) for f in r["evidence"]["refusal_list"]["findings"]], [(KEV, True)])

    def test_04_listed_with_no_answer_from_the_scanner(self):
        """The same silence, now about a component that was asked for."""
        r = self.judge([(LIB, self.MODULE)], artifact(LIB, self.MODULE, F.zlib(), comp("brotli", "1.1.0", "google:brotli")))
        self.refused("coverage_contradicted", r, KEV)
        r = self.judge([(LIB, self.MODULE)], artifact(LIB, self.MODULE, F.zlib(), comp("brotli", "1.1.0", "google:brotli")), without=["canary-google-brotli"])
        self.refused("coverage_not_demonstrated", r, KEV)

    def test_05_a_fixed_version_declared_without_proof(self):
        r = self.judge([(LIB, self.MODULE)], artifact(LIB, self.MODULE, F.zlib(), comp("brotli", "1.2.1", "google:brotli")))
        self.refused("component_version_unproven", r, "brotli")

    def test_06_through_the_whole_pipeline(self):
        fx = R0.Pipeline("setUp")
        with mock.patch.object(R0, "PAYLOAD", self.MODULE), mock.patch.object(R0, "PAYLOAD_SHA", sha(self.MODULE)):
            fx.setUp()
            self.addCleanup(fx.doCleanups)
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err), self.assertRaises(BP.PipelineError) as cm:
                fx.run_bp()
        self.assertEqual(cm.exception.code, "stage_refused")
        self.assertIn(f"embedded_component_undeclared: brotli in {LIB}", str(cm.exception))
        self.assertIn(f"sg1-refusal: reason | embedded_component_undeclared | brotli in {LIB}\n", err.getvalue())

    def test_07_the_committed_generator_of_duckdb_is_refused(self):
        """The generator of the R1 recipe names neither Brotli nor Mbed TLS, both seen in the module DuckDB publishes (doc 104)."""
        text = (ROOT / "candidates/duckdb-d/gen_inventory.py").read_text().lower()
        self.assertNotIn("brotli", text)
        self.assertNotIn("mbedtls", text)


# ---------------------------------------------------------------------------------------------- inventory
class Inventory(Image):
    def test_01_omitted_renamed_or_relabelled(self):
        data = F.ZLIB_BYTES + OPENSSL
        ssl = comp("openssl", "3.6.0", "openssl:openssl")
        x = F.match("CVE-2025-15467", "openssl", "3.6.0", "Medium")
        ok = self.judge([(LIB, data)], artifact(LIB, data, F.zlib(), ssl), compiled=[x])
        self.assertEqual(ok["status"], "pass", ok["reasons"])
        for name, components, code in (
                ("omitted", [F.zlib()], "embedded_component_undeclared"),
                ("another name, no CPE", [F.zlib(), comp("crypto-helper", "3.6.0")], "component_not_comparable"),
                ("another name and product", [F.zlib(), comp("crypto-helper", "3.6.0", "x:helper")], "component_not_comparable"),
                ("right name, other vendor", [F.zlib(), comp("openssl", "3.6.0", "acme:openssl")], "component_identity_divergent"),
                ("right name, product of another", [F.zlib(), comp("openssl", "3.6.0", "zlib:zlib")], "component_identity_divergent"),
                ("other version", [F.zlib(), comp("openssl", "3.6.4", "openssl:openssl")], "component_version_divergent"),
                ("CPE of another version", [F.zlib(), dict(ssl, cpe="cpe:2.3:a:openssl:openssl:3.6.4:*:*:*:*:*:*:*")], "component_identity_divergent"),
                ("CPE without version", [F.zlib(), dict(ssl, cpe="cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*")], "component_identity_divergent"),
                ("inferred, with a scanner identity", [F.zlib(), dict(ssl, cpe_status="inferred")], "component_identity_divergent"),
                ("not relevant", [F.zlib(), dict(comp("openssl", None), relevant=False)], "component_version_divergent"),
                ("listed, not there", [F.zlib(), ssl, comp("curl", "8.17.0", "haxx:curl")], "component_not_observed"),
                ("listed twice", [F.zlib(), ssl, ssl], "inventory_inconsistent"),
                ("nothing listed", [], "artifact_without_components")):
            with self.subTest(name):
                self.refused(code, self.judge([(LIB, data)], artifact(LIB, data, *components), compiled=[x]))

    def test_02_two_copies_of_one_library(self):
        data = b"\x7fELF" + OPENSSL + OPENSSL.replace(b"3.6.0", b"3.5.8")
        self.refused("embedded_component_undeclared", self.judge([(LIB, data)], artifact(LIB, data, comp("openssl", "3.5.8", "openssl:openssl"))), "openssl 3.6.0")

    def test_03_every_identity_of_a_library_is_required(self):
        data = b"\x7fELF mbedtls_version"
        r = self.judge([(LIB, data)], artifact(LIB, data, comp("mbedtls", "3.6.7", "arm:mbed_tls")))
        self.refused("component_identity_incomplete", r, "trustedfirmware:mbed_tls")

    def test_04_component_of_one_file_does_not_cover_another(self):
        a, b = F.ZLIB_BYTES, b"\x7fELF" + OPENSSL
        r = self.judge([(LIB, a), ("opt/b.so", b)], artifact(LIB, a, F.zlib(), comp("openssl", "3.6.0", "openssl:openssl")), artifact("opt/b.so", b, F.zlib()))
        self.refused("embedded_component_undeclared", r, "openssl 3.6.0 in opt/b.so")
        self.refused("component_not_observed", r, f"openssl in {LIB}")

    def test_05_files_absent_divergent_or_unlisted(self):
        z, good = F.ZLIB_BYTES, artifact(LIB, F.ZLIB_BYTES, F.zlib())
        self.refused("artifact_not_in_image", self.judge([("opt/other", b"x")], good), LIB)
        self.refused("artifact_hash_divergent", self.judge([(LIB, z + b"changed")], good), LIB)
        self.refused("native_file_undeclared", self.judge([(LIB, z), ("srv/data.bin", b"\x7fELF" + BROTLI)], good), "srv/data.bin: has brotli")
        self.refused("inventory_inconsistent", self.judge([(LIB, z)], good, good))

    def test_06_what_a_later_layer_does_counts(self):
        good = artifact(LIB, F.ZLIB_BYTES, F.zlib())
        low = F.layer([(LIB, "file", F.ZLIB_BYTES), ("opt/x.so", "file", b"\x7fELF" + BROTLI)])
        self.refused("native_file_undeclared", self.judge([], good, layers=[low]))
        self.assertEqual(self.judge([], good, layers=[low, F.layer([("opt/.wh.x.so", "file", b"")])])["status"], "pass")
        self.refused("native_file_undeclared", self.judge([], good, layers=[low, F.layer([("opt/.wh.x.so", "file", b""), ("opt/y", "hardlink", LIB), ("opt/z", "file", b"\x7fELF z")])]), "opt/z")
        self.refused("artifact_hash_divergent", self.judge([], good, layers=[low, F.layer([(LIB, "file", b"\x7fELF" + BROTLI)])]))

    def test_07_inside_archives(self):
        native, good = b"\x7fELF" + BROTLI, artifact(LIB, F.ZLIB_BYTES, F.zlib())

        def zipped(name, data):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr(name, data)
            return b.getvalue()

        def tarred(name, data):
            return F.layer([(name, "file", data)])
        for name, data in {"wheel": zipped("a/_x.so", native), "tar": tarred("x", native), "gzip": gzip.compress(native), "xz": lzma.compress(native),
                           "bzip2": bz2.compress(native), "tar.gz in a wheel": zipped("a.tgz", gzip.compress(tarred("x", native))),
                           "zip after a program": b"#!/bin/sh\n" + zipped("x", native)}.items():
            with self.subTest(name):
                self.refused("native_file_undeclared", self.judge([(LIB, F.ZLIB_BYTES), ("opt/a", data)], good), "brotli")
        deep = native
        for _ in range(OBS.MAX_DEPTH + 1):
            deep = zipped("x", deep)
        encrypted = bytearray(zipped("x", native))
        encrypted[6] |= 1
        encrypted[encrypted.index(b"PK\x01\x02") + 8] |= 1
        for name, data in {"too deep": deep, "zstd": b"\x28\xb5\x2f\xfd" + b"x" * 40, "7z": b"7z\xbc\xaf\x27\x1c" + b"x" * 40, "cut short": gzip.compress(native)[:-9],
                           "second stream": gzip.compress(b"a") + gzip.compress(native), "encrypted": bytes(encrypted), "packed": b"\x7fELF" + b"\0" * 90 + b"UPX!"}.items():
            with self.subTest(name):
                self.refused("content_unreadable", self.judge([(LIB, F.ZLIB_BYTES), ("opt/a", data)], good), "opt/a")
        with mock.patch.object(OBS, "MAX_EXPANDED", 1000):
            self.refused("content_unreadable", self.judge([(LIB, F.ZLIB_BYTES), ("opt/a", gzip.compress(b"\0" * 5000))], good))
        self.refused("content_unreadable", self.judge([(LIB, F.ZLIB_BYTES), ("opt/big", b"x" * 900)], good, limits=dict(LIMITS, max_file_bytes_hashed=500)), "opt/big")

    def test_08_kinds_without_a_comparison(self):
        good = artifact(LIB, F.ZLIB_BYTES, F.zlib())
        for n in ("opt/a.jar", "opt/site/a.JS", "opt/A.class"):
            self.refused("content_not_comparable", self.judge([(LIB, F.ZLIB_BYTES), (n, b"text")], good, artifact(n, b"text")), n)

    def test_08b_components_of_a_file_that_is_not_machine_code(self):
        """Nothing would compare them, so an inventory could say anything about such a file."""
        r = self.judge([(LIB, OPENSSL)], artifact(LIB, OPENSSL, comp("openssl", "3.5.8", "openssl:openssl")))
        self.refused("content_not_comparable", r, "not machine code")
        self.assertEqual(self.judge([("opt/a.py", b"pass")], artifact("opt/a.py", b"pass"))["status"], "pass")  # as the probe: no component to compare

    def test_09_observation_absent_altered_or_of_another_image(self):
        good = artifact(LIB, F.ZLIB_BYTES, F.zlib())
        run = lambda f: self.judge([(LIB, F.ZLIB_BYTES)], good, change=f)  # noqa: E731
        self.refused("observation_missing", run(lambda i: i.pop("observation")))
        self.refused("observation_missing", run(lambda i: i["observation"].update(schema="x")))
        self.refused("observation_of_another_image", run(lambda i: i["observation"].update(image_config="0" * 64)))
        self.refused("observation_of_another_image", run(lambda i: i.update(conventional_target_type="sbom")))
        for key in ("files", "files_read"):
            self.assertEqual(run(lambda i, key=key: i["observation"].pop(key))["status"], "block")
        self.assertEqual(run(lambda i: i["observation"].pop("artifacts"))["status"], "block")

    def test_10_many_differences_are_counted_and_bounded(self):
        r = self.judge([(LIB, F.ZLIB_BYTES), *((f"opt/{i:03}.so", b"\x7fELF" + bytes([i])) for i in range(40))], artifact(LIB, F.ZLIB_BYTES, F.zlib()))
        self.assertEqual([x["detail"] for x in r["reasons"]][-1], "and 30 more")
        self.assertEqual((len(r["reasons"]), r["evidence"]["observed"]["differences"]), (OBS.MAX_DETAILS + 1, 40))


# ---------------------------------------------------------------------------------------------- system packages
class SystemPackages(Image):
    ELF = b"\x7fELF" + OPENSSL
    PATH = "usr/lib/libcrypto.so.3"

    def debian(self, data=None, status="install ok installed", owned=None):
        sums = f"{hashlib.md5(owned or self.ELF, usedforsecurity=False).hexdigest()}  {self.PATH}\n".encode()
        return [(LIB, F.ZLIB_BYTES), (self.PATH, data or self.ELF), ("etc/os-release", b'NAME="x"\nID=debian\n'),
                ("var/lib/dpkg/status", f"Package: libssl3\nStatus: {status}\n\n".encode()), ("var/lib/dpkg/info/libssl3:amd64.md5sums", sums)]

    def run_on(self, files, distro="debian"):
        conv = dict(F.scan(), distro={"name": distro} if distro else {})
        return self.judge(files, artifact(LIB, F.ZLIB_BYTES, F.zlib()), conventional=conv)

    def test_01_a_packaged_file_is_left_to_the_conventional_scan(self):
        r = self.run_on(self.debian())
        self.assertEqual((r["status"], r["evidence"]["observed"]["system_files"]), ("pass", 1), r["reasons"])

    def test_02_changed_after_installation_or_package_not_installed(self):
        for files in (self.debian(data=self.ELF + BROTLI), self.debian(status="deinstall ok config-files")):
            self.refused("native_file_undeclared", self.run_on(files), self.PATH)

    def test_03_the_scan_must_have_recognised_the_distribution(self):
        for d in (None, "wolfi"):
            self.refused("coverage_not_demonstrated", self.run_on(self.debian(), distro=d), "distribution")
        self.refused("coverage_not_demonstrated", self.run_on([x for x in self.debian() if "os-release" not in x[0]]), "distribution")

    def test_04_alpine_format(self):
        z = base64.b64encode(hashlib.sha1(self.ELF, usedforsecurity=False).digest()).decode()
        db = f"P:libcrypto3\nF:usr/lib\nR:libcrypto.so.3\na:0:0:755\nZ:Q1{z}\n".encode()
        files = [(LIB, F.ZLIB_BYTES), (self.PATH, self.ELF), ("etc/os-release", b"ID=wolfi\n"), ("usr/lib/apk/db/installed", db)]
        self.assertEqual(self.run_on(files, "wolfi")["status"], "pass")
        files[1] = (self.PATH, self.ELF + BROTLI)
        self.refused("native_file_undeclared", self.run_on(files, "wolfi"), "brotli")


# ---------------------------------------------------------------------------------------------- coverage
class Coverage(Image):
    def one(self, **kw):
        return self.judge([(LIB, F.ZLIB_BYTES)], artifact(LIB, F.ZLIB_BYTES, F.zlib()), **kw)

    def test_01_the_canary_must_come_back(self):
        self.assertEqual(self.one()["evidence"]["coverage"]["by_canary"], ["zlib:zlib"])
        self.refused("coverage_not_demonstrated", self.one(without=["canary-zlib-zlib"]), "CVE-2026-27171")

    def test_02_another_flaw_or_version_is_not_the_canary(self):
        for m in (F.match("CVE-2026-9", "canary-zlib-zlib", "1.3.1", "High"), F.match("CVE-2026-27171", "zlib", "1.3.1", "High"),
                  F.match("CVE-2026-27171", "canary-zlib-zlib", "1.3.2", "High")):
            def change(i, m=m):
                i["results"]["coverage"]["matches"] = [m]
                i["scans"]["coverage"]["result_sha256"] = SG1.scan_record("coverage", i["results"]["coverage"], target_sha256="0" * 64, scanned_at="x")["result_sha256"]
            self.refused("coverage_not_demonstrated", self.one(change=change))

    def test_03_a_product_without_a_canary(self):
        data = b"\x7fELF grpc_core"
        self.refused("coverage_not_demonstrated", self.judge([(LIB, data)], artifact(LIB, data, comp("grpc", "1.81.1", "grpc:grpc"))), "no known answer")

    def test_04_scan_absent_altered_or_of_another_inventory(self):
        def other_target(i):
            i["scans"]["coverage"]["target"]["sha256"] = "0" * 64
        self.refused("scan_missing", self.one(change=lambda i: (i["scans"].pop("coverage"), i["results"].pop("coverage"))))
        self.refused("scan_result_altered", self.one(change=lambda i: i["results"]["coverage"]["matches"].append({})))
        self.refused("scan_incomplete", self.one(change=other_target))

    def test_05_same_scanner_and_database(self):
        def change(i):
            db = {"status": dict(F.DB["status"], built="2026-12-14T09:00:00Z")}
            i["results"]["coverage"]["descriptor"]["db"] = db
            i["scans"]["coverage"] = SG1.scan_record("coverage", i["results"]["coverage"], target_sha256=SG1.coverage_sha256(i["inventory"]),
                                                     scanned_at=i["scans"]["compiled"]["scanned_at"])
        self.refused("coverage_scan_divergent", self.one(change=change))

    def test_05b_the_pipeline_refuses_a_coverage_scan_with_another_database(self):
        fx = R0.Pipeline("setUp")
        fx.setUp()
        self.addCleanup(fx.doCleanups)

        class Tools(R0.FakeTools):
            def scan(self, tool, target, mount, db):
                if F.is_coverage(target):
                    return F.coverage_answer(mount, {"status": dict(F.DB["status"], built="2026-12-14T08:00:00Z")})
                return super().scan(tool, target, mount, db)
        with self.assertRaises(BP.PipelineError) as cm:
            fx.run_bp(Tools())
        self.assertEqual(cm.exception.code, "db_mismatch")

    def test_06_findings_of_canaries_are_not_of_the_candidate(self):
        r = self.one()
        self.assertEqual((r["status"], r["evidence"]["findings_list"]["total"]), ("pass", 0))

    def test_07_tables_are_consistent_with_the_recorded_answers(self):
        rec = json.loads((ROOT / "docs/evidence/gate-inventory/canaries.json").read_text())["canaries"]
        self.assertEqual({x["identity"]: (x["version"], x["returned"]) for x in rec}, COV.CANARIES)
        self.assertEqual(set(COV.CANARIES), {i for x in OBS.LIBRARIES.values() for i in x.identities})


# ---------------------------------------------------------------------------------------------- what a pass shows
class FindingsShown(Image):
    MS = [F.match("CVE-2026-0003", "a", "1", "High"), F.match("CVE-2026-0005", "d", "1", "Medium")]

    def passing(self, *ms, **kw):
        r = self.judge([(LIB, F.ZLIB_BYTES)], artifact(LIB, F.ZLIB_BYTES, F.zlib()), matches=ms or self.MS, triage={"CVE-2026-0003|a": {}}, **kw)
        self.assertEqual(r["status"], "pass", r["reasons"])
        return r

    def test_01_every_finding_and_why_it_did_not_block(self):
        ls = self.passing()["evidence"]["findings_list"]
        self.assertEqual((ls["schema"], ls["authorizes"], ls["total"]), (SG1.FINDINGS_SCHEMA, False, 2))
        self.assertEqual([(f["id"], f["reasons"]) for f in ls["findings"]], [("CVE-2026-0003", ["high_triaged"]), ("CVE-2026-0005", ["not_blocking"])])
        lines = BP._finding_lines(ls, "sg1-findings: ", BP.TG.sanitizer({}))
        self.assertEqual(lines[1], "sg1-findings: high_triaged | CVE-2026-0003 | a | 1 | High | not listed as exploited")

    def test_02_hostile_text_and_secrets(self):
        secret = "s3cretvalue0123456789"
        r = self.passing(F.match("CVE-2026-1\n::error::x", "::set-output", "$(id)", "Low"), F.match("CVE-2026-2", secret, "1", "Low"))
        err = io.StringIO()
        BP.print_findings(r, {"GH_TOKEN": secret}, err)
        for bad in ("::", "$(", secret):
            self.assertNotIn(bad, err.getvalue())
        self.assertEqual(len(err.getvalue().splitlines()), 3)

    def test_03_a_list_that_cannot_be_made_refuses(self):
        with mock.patch.object(SG1, "_reported_rows", side_effect=RuntimeError("x")):
            r = self.judge([(LIB, F.ZLIB_BYTES)], artifact(LIB, F.ZLIB_BYTES, F.zlib()))
        self.refused("findings_list_unavailable", r)

    def test_04_a_list_that_cannot_be_published_stops_the_run(self):
        r = self.passing()

        class Broken(io.StringIO):
            def write(self, _):
                raise BrokenPipeError
        for res, out in ((r, Broken()), ({"evidence": {}}, io.StringIO()), ({"evidence": {"findings_list": dict(r["evidence"]["findings_list"], authorizes=True)}}, io.StringIO())):
            with self.assertRaises(BP.PipelineError) as cm:
                BP.print_findings(res, {}, out)
            self.assertEqual(cm.exception.code, "findings_not_published")

    def test_05_names_of_files_in_a_refusal_are_sanitized(self):
        bad = "opt/::error::x\u202e.so"
        r = self.judge([(LIB, F.ZLIB_BYTES), (bad, b"\x7fELF x")], artifact(LIB, F.ZLIB_BYTES, F.zlib()))
        lines = "\n".join(BP.refusal_lines(r, {}))
        self.assertIn("native_file_undeclared", lines)
        self.assertNotIn("::", lines)
        self.assertNotIn("\u202e", lines)


if __name__ == "__main__":
    unittest.main()

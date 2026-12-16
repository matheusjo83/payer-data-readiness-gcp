"""A-26 phase 1: archive_inventory refuses duplicate, ambiguous or unsafe entry names.

Synthetic fixtures only, built in a temporary directory. Nothing is extracted or executed.
"""
import contextlib
import io
import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from tools.images import archive_inventory as AI


def _zip(entries) -> bytes:
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns on duplicate names; that is the fixture
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in entries:
                z.writestr(name, data)
    return buf.getvalue()


def _pom(group, artifact, version) -> bytes:
    return f"groupId={group}\nartifactId={artifact}\nversion={version}\n".encode()


class ArchiveIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.inner_ok = _zip([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
                              ("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "1.0")),
                              ("org/example/Lib.class", b"\xca\xfe\xba\xbe")])

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, entries) -> str:
        p = self.dir / name
        p.write_bytes(_zip(entries))
        return str(p)

    def assertRefused(self, archive, *fragments):
        with self.assertRaises(AI.IdentityError) as cm:
            AI.inventory(archive)
        for f in fragments:
            self.assertIn(f, str(cm.exception))

    def test_1_valid_archive_without_duplicates(self):
        a = self._write("ok.war", [("WEB-INF/lib/lib-1.0.jar", self.inner_ok),
                                   ("WEB-INF/web.xml", b"<web-app/>")])
        inv = AI.inventory(a)
        self.assertEqual(inv["archive"]["identity"]["entries_checked"], 2)
        self.assertEqual(inv["archive"]["identity"]["case_only_collisions_total"], 0)
        self.assertEqual(len(inv["nested"]), 1)
        self.assertEqual(inv["nested"][0]["identity"]["entries_checked"], 3)
        self.assertEqual(inv["nested"][0]["pom_properties"][0]["version"], "1.0")

    def test_2_identical_duplicate_entries_refused(self):
        a = self._write("dup-same.war", [("WEB-INF/lib/lib-1.0.jar", self.inner_ok),
                                         ("WEB-INF/lib/lib-1.0.jar", self.inner_ok)])
        self.assertRefused(a, "duplicate entry name", "same recorded crc/size")

    def test_3_divergent_duplicate_entries_refused(self):
        other = _zip([("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "9.9"))])
        a = self._write("dup-diff.war", [("WEB-INF/lib/lib-1.0.jar", self.inner_ok),
                                         ("WEB-INF/lib/lib-1.0.jar", other)])
        self.assertRefused(a, "duplicate entry name", "divergent recorded crc/size")

    def test_3b_duplicates_refused_before_content_is_read(self):
        a = self._write("dup-meta.war", [("META-INF/MANIFEST.MF", b"Implementation-Version: 1\n"),
                                         ("META-INF/MANIFEST.MF", b"Implementation-Version: 2\n")])
        budget = AI.Budget(total=10**6)
        with self.assertRaises(AI.IdentityError):
            AI.inventory(a, budget)
        self.assertEqual(budget.left, 10**6)

    def test_4_inner_jar_with_duplicates_refused(self):
        bad_inner = _zip([("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "1.0")),
                          ("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "2.0"))])
        a = self._write("inner-dup.war", [("WEB-INF/lib/lib-1.0.jar", bad_inner)])
        self.assertRefused(a, "nested archive 'WEB-INF/lib/lib-1.0.jar'", "duplicate entry name")

    def test_5_ambiguous_paths_refused(self):
        cases = {
            "double-slash": [("WEB-INF/lib/a.jar", self.inner_ok), ("WEB-INF//lib/a.jar", self.inner_ok)],
            "dot-segment": [("WEB-INF/web.xml", b"1"), ("./WEB-INF/web.xml", b"2")],
            "leading-slash": [("WEB-INF/web.xml", b"1"), ("/WEB-INF/web.xml", b"2")],
            "backslash": [("WEB-INF/web.xml", b"1"), ("WEB-INF\\web.xml", b"2")],
            "unicode-nfd": [("caf\u00e9.txt", b"1"), ("cafe\u0301.txt", b"2")],
        }
        for label, entries in cases.items():
            with self.subTest(label):
                self.assertRefused(self._write(f"amb-{label}.war", entries), "ambiguous path")

    def test_5b_ambiguous_paths_inside_inner_jar_refused(self):
        bad_inner = _zip([("org/example/Lib.class", b"1"), ("org/example/./Lib.class", b"2")])
        a = self._write("inner-amb.war", [("WEB-INF/lib/lib-1.0.jar", bad_inner)])
        self.assertRefused(a, "nested archive", "ambiguous path")

    def test_6_unsafe_names_refused(self):
        for label, name in {"traversal": "../evil.jar", "drive": "C:/evil.jar"}.items():
            with self.subTest(label):
                a = self._write(f"unsafe-{label}.war", [(name, self.inner_ok)])
                self.assertRefused(a, "without a safe identity")

    def test_7_case_only_collisions_recorded_not_refused(self):
        a = self._write("case.war", [("META-INF/LICENSE", b"1"), ("META-INF/license", b"2")])
        ident = AI.inventory(a)["archive"]["identity"]
        self.assertEqual(ident["case_only_collisions_total"], 1)
        self.assertEqual(ident["case_only_collisions"], [["META-INF/LICENSE", "META-INF/license"]])

    def test_8_cli_rejects_and_writes_nothing(self):
        a = self._write("dup-cli.war", [("x", b"1"), ("x", b"2")])
        out = self.dir / "inv.json"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(AI.main([a, "--out", str(out)]), 2)
        self.assertFalse(out.exists())
        self.assertEqual(json.loads(err.getvalue())["completeness"], "rejected")

    def test_8b_inner_local_header_mismatch_refused(self):
        inner = bytearray(self.inner_ok)
        i = inner.index(b"META-INF/MANIFEST.MF")  # first occurrence: the local header, not the directory
        inner[i:i + 20] = b"META-INF/MANIFEST.MX"
        a = self._write("inner-hdr.war", [("WEB-INF/lib/lib-1.0.jar", bytes(inner))])
        self.assertRefused(a, "nested archive", "inconsistent entry")

    def test_8c_inner_not_a_zip_is_recorded_as_skipped(self):
        a = self._write("inner-nozip.war", [("WEB-INF/lib/lib-1.0.jar", b"not a zip at all")])
        inv = AI.inventory(a)
        self.assertEqual(inv["nested"][0]["skipped"], "not a zip")

    def test_9_limits_unchanged(self):
        self.assertEqual((AI.MAX_ENTRIES, AI.MAX_NESTED, AI.MAX_NESTED_BYTES, AI.MAX_SMALL_BYTES,
                          AI.MAX_TOTAL_BYTES, AI.MAX_DEPTH),
                         (200_000, 2_000, 128 << 20, 1 << 20, 4 << 30, 2))
        a = self._write("ok2.war", [("WEB-INF/lib/lib-1.0.jar", self.inner_ok)])
        json.dumps(AI.inventory(a))  # result stays JSON-serialisable


def _corrupt(data: bytes, needle: bytes, new: bytes) -> bytes:
    b = bytearray(data)
    i = b.index(needle)  # first occurrence: the stored entry data or the local header
    b[i:i + len(new)] = new
    return bytes(b)


def _stored(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


class Completeness(unittest.TestCase):
    """A-26 phase 1.2: completeness indicator, strict mode, CRC coverage (synthetic fixtures)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.jar = _zip([("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "1.0")),
                         ("org/example/Lib.class", b"\xca\xfe\xba\xbe")])

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, name, entries) -> str:
        p = self.dir / name
        p.write_bytes(_zip(entries))
        return str(p)

    def _cli(self, archive, *extra):
        out, so, se = self.dir / "out.json", io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(so), contextlib.redirect_stderr(se):
            rc = AI.main([archive, "--out", str(out), *extra])
        return rc, so.getvalue(), se.getvalue(), out

    def test_c1_valid_archive_is_complete_in_both_modes(self):
        a = self._write("ok.war", [("WEB-INF/lib/lib-1.0.jar", self.jar), ("WEB-INF/web.xml", b"<web-app/>")])
        for strict in (False, True):
            c = AI.inventory(a, strict=strict)["completeness"]
            self.assertEqual((c["status"], c["reasons"]), ("complete", []))
            self.assertIn("CRC checked only for entries read", c["scope"])

    def test_c2_case_collision_of_nested_jars(self):
        other = _zip([("META-INF/maven/org.example/lib/pom.properties", _pom("org.example", "lib", "9.9"))])
        a = self._write("case.war", [("WEB-INF/lib/a-1.jar", self.jar), ("WEB-INF/lib/A-1.jar", other)])
        inv = AI.inventory(a)
        self.assertEqual(inv["completeness"]["status"], "incomplete")
        self.assertEqual(inv["completeness"]["reason_counts"], {"case_only_collision": 1})
        # both jars stay listed: a collision is not turned into one component or none
        self.assertEqual(sorted(j["path"] for j in inv["nested"]), ["WEB-INF/lib/A-1.jar", "WEB-INF/lib/a-1.jar"])
        cov = AI.classify(inv)
        self.assertEqual(cov["case_only_collisions"][0]["component_relevant"], [["WEB-INF/lib/A-1.jar", "WEB-INF/lib/a-1.jar"]])
        rc, so, _, out = self._cli(a)
        self.assertEqual(rc, 0)
        self.assertIn("case-only collisions 1", so)
        self.assertIn("completeness incomplete", so)
        self.assertEqual(json.loads(out.read_text())["completeness"]["status"], "incomplete")
        with self.assertRaises(AI.StrictError):
            AI.inventory(a, strict=True)
        rc, _, se, out2 = self._cli(a, "--strict")
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(se)["completeness"], "rejected")

    def test_c3_case_collision_inside_a_nested_jar(self):
        inner = _zip([("META-INF/MANIFEST.MF", b"Implementation-Version: 1\n"),
                      ("META-INF/manifest.mf", b"Implementation-Version: 2\n")])
        a = self._write("inner-case.war", [("WEB-INF/lib/lib-1.0.jar", inner)])
        r = AI.inventory(a)["completeness"]["reasons"]
        self.assertEqual([(x["code"], x["archive"]) for x in r], [("case_only_collision", "WEB-INF/lib/lib-1.0.jar")])
        with self.assertRaises(AI.StrictError):
            AI.inventory(a, strict=True)

    def test_c4_case_collision_of_plain_classes_is_recorded_not_a_component_gap(self):
        inner = _zip([("META-INF/maven/g/x/pom.properties", _pom("g", "x", "1")),
                      ("p/A.class", b"1"), ("p/a.class", b"2")])
        a = self._write("cls.war", [("WEB-INF/lib/x-1.jar", inner)])
        inv = AI.inventory(a)
        self.assertEqual(inv["completeness"]["status"], "complete")
        self.assertEqual(inv["nested"][0]["identity"]["case_only_collisions_total"], 1)
        self.assertEqual(AI.classify(inv)["case_only_collisions"][0]["component_relevant"], [])
        with self.assertRaises(AI.StrictError):  # strict refuses any case collision
            AI.inventory(a, strict=True)

    def test_c5_invalid_nested_archive_makes_it_incomplete_and_strict_refuses(self):
        a = self._write("nozip.war", [("WEB-INF/lib/lib-1.0.jar", self.jar), ("WEB-INF/lib/bad-2.0.jar", b"junk")])
        inv = AI.inventory(a)
        self.assertEqual(inv["completeness"]["reason_counts"], {"nested_not_a_zip": 1})
        self.assertEqual(AI.classify(inv)["skipped_nested"], [{"jar": "WEB-INF/lib/bad-2.0.jar", "reason": "not a zip"}])
        rc, so, _, _ = self._cli(a)
        self.assertIn("skipped nested 1", so)
        with self.assertRaises(AI.StrictError):
            AI.inventory(a, strict=True)

    def test_c6_data_files_are_not_treated_as_archives(self):
        a = self._write("data.war", [("WEB-INF/lib/lib-1.0.jar", self.jar), ("WEB-INF/data/blob.bin", b"junk"),
                                     ("WEB-INF/data/table.dat", b"PK not really")])
        inv = AI.inventory(a, strict=True)
        self.assertEqual((inv["completeness"]["status"], len(inv["nested"])), ("complete", 1))

    def test_c7_oversized_nested_archive(self):
        a = self._write("big.war", [("WEB-INF/lib/lib-1.0.jar", self.jar)])
        old = AI.MAX_NESTED_BYTES
        AI.MAX_NESTED_BYTES = 4
        try:
            self.assertEqual(AI.inventory(a)["completeness"]["reason_counts"], {"nested_over_size_limit": 1})
            with self.assertRaises(AI.StrictError):
                AI.inventory(a, strict=True)
        finally:
            AI.MAX_NESTED_BYTES = old

    def test_c8_unidentified_component_is_present_not_absent(self):
        anon = _zip([("x/Y.class", b"1")])
        a = self._write("anon.war", [("WEB-INF/lib/anonymous.jar", anon)])
        for strict in (False, True):
            inv = AI.inventory(a, strict=strict)
            self.assertEqual(inv["completeness"]["status"], "incomplete")  # strict: identity gap, not structural
            self.assertEqual(inv["completeness"]["reason_counts"], {"component_identity_unknown": 1})
            self.assertEqual([j["path"] for j in inv["nested"]], ["WEB-INF/lib/anonymous.jar"])

    def test_c9_deeper_archives_are_reported_as_not_opened(self):
        deep = _zip([("META-INF/maven/g/x/pom.properties", _pom("g", "x", "1")), ("lib/inner-1.jar", self.jar)])
        a = self._write("deep.war", [("WEB-INF/lib/x-1.jar", deep)])
        self.assertEqual(AI.inventory(a)["completeness"]["reason_counts"], {"nested_archive_not_opened": 1})
        with self.assertRaises(AI.StrictError):
            AI.inventory(a, strict=True)

    def test_c10_bad_crc_in_an_entry_that_is_read_is_refused(self):
        inner = _corrupt(_stored([("META-INF/maven/g/a/pom.properties", _pom("g", "a", "1"))]),
                         b"version=1", b"version=2")
        a = self._write("crc-read.war", [("WEB-INF/lib/a-1.jar", inner)])
        with self.assertRaises(AI.IdentityError) as cm:
            AI.inventory(a)
        self.assertIn("Bad CRC", str(cm.exception))

    def test_c11_documented_limit_bad_crc_in_an_unread_entry_is_not_detected(self):
        # Class files are never read, so their CRC is not checked (doc 51 §2; module docstring).
        inner = _corrupt(_stored([("META-INF/maven/g/a/pom.properties", _pom("g", "a", "1")),
                                  ("x/Y.class", b"CAFEBABE-original")]), b"CAFEBABE-original", b"CAFEBABE-tampered")
        a = self._write("crc-unread.war", [("WEB-INF/lib/a-1.jar", inner)])
        inv = AI.inventory(a, strict=True)
        self.assertEqual(inv["completeness"]["status"], "complete")
        self.assertIn("not read", inv["completeness"]["scope"])
        self.assertIn("sha256", inv["nested"][0])  # the nested archive hash is still recorded


if __name__ == "__main__":
    unittest.main()

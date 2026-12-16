"""A-26 phase 1: archive_inventory refuses duplicate, ambiguous or unsafe entry names.

Synthetic fixtures only, built in a temporary directory. Nothing is extracted or executed.
"""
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

    def test_8_cli_refuses_and_writes_nothing(self):
        a = self._write("dup-cli.war", [("x", b"1"), ("x", b"2")])
        out = self.dir / "inv.json"
        with self.assertRaises(AI.IdentityError):
            AI.main([a, "--out", str(out)])
        self.assertFalse(out.exists())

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


if __name__ == "__main__":
    unittest.main()

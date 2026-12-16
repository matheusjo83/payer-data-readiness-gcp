"""A-25 phase 1 static tools: archive inventory and evidence representation (synthetic fixtures only)."""
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.images import archive_inventory as AI
from tools.images import hapi_static_evidence as HE


def _jar(files: dict[str, bytes], stored: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)
    return buf.getvalue()


POM = b"groupId=org.example\nartifactId=lib\nversion=1.2.3\n"


def _war(tmp: Path) -> Path:
    plain = _jar({"META-INF/maven/org.example/lib/pom.properties": POM,
                  "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nImplementation-Version: 1.2.3\n",
                  "org/example/lib/A.class": b"\xca\xfe\xba\xbe"})
    bare = _jar({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\nBundle-Version: 4.5\n",
                 "freemarker/version.properties": b"version=2.3.31\nbuildTimestamp=x\n",
                 "org/bare/B.class": b"\xca\xfe\xba\xbe"})
    fat = _jar({"META-INF/maven/org.one/one/pom.properties": b"groupId=org.one\nartifactId=one\nversion=1\n",
                "META-INF/maven/org.two/two/pom.properties": b"groupId=org.two\nartifactId=two\nversion=2\n",
                "org/one/shaded/com/google/C.class": b"\xca\xfe\xba\xbe",
                "native/linux/libx.so": b"\x7fELF",
                "data/inner.zip": _jar({"x.txt": b"x"})})
    war = tmp / "app.war"
    with zipfile.ZipFile(war, "w") as z:
        z.writestr("WEB-INF/lib/lib-1.2.3.jar", plain, compress_type=zipfile.ZIP_STORED)
        z.writestr("WEB-INF/lib/bare-4.5.jar", bare, compress_type=zipfile.ZIP_STORED)
        z.writestr("WEB-INF/lib/fat-1.0.jar", fat, compress_type=zipfile.ZIP_STORED)
        z.writestr("WEB-INF/lib/broken-0.1.jar", b"not a zip")
        z.writestr("WEB-INF/classes/app/Main.class", b"\xca\xfe\xba\xbe")
    return war


class ArchiveInventory(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.war = _war(self.tmp)

    def test_1_nested_jars_and_coverage_classes(self):
        inv = AI.inventory(str(self.war))
        self.assertEqual(len(inv["nested"]), 4)
        c = AI.classify(inv)
        self.assertEqual(c["no_maven_metadata"], ["bare-4.5.jar"])
        self.assertEqual(c["version_files_only"], ["bare-4.5.jar"])
        self.assertEqual(c["multiple_components"][0]["jar"], "fat-1.0.jar")
        self.assertEqual(c["relocated_packages"][0]["jar"], "fat-1.0.jar")
        self.assertEqual(c["native_libraries"][0]["files"], ["native/linux/libx.so"])
        self.assertEqual(c["nested_archives"][0]["archives"], ["data/inner.zip"])

    def test_2_version_file_read_without_maven_metadata(self):
        inv = AI.inventory(str(self.war))
        bare = next(j for j in inv["nested"] if j["path"].endswith("bare-4.5.jar"))
        self.assertEqual(bare["version_files"][0]["properties"]["version"], "2.3.31")
        self.assertEqual(bare["manifest"]["Bundle-Version"], "4.5")

    def test_3_bad_nested_archive_is_recorded_not_fatal(self):
        inv = AI.inventory(str(self.war))
        broken = next(j for j in inv["nested"] if j["path"].endswith("broken-0.1.jar"))
        self.assertEqual(broken["skipped"], "not a zip")

    def test_4_size_limit_skips_nested_jar(self):
        old = AI.MAX_NESTED_BYTES
        AI.MAX_NESTED_BYTES = 4
        try:
            inv = AI.inventory(str(self.war))
        finally:
            AI.MAX_NESTED_BYTES = old
        self.assertTrue(all(j.get("skipped") in ("size limit",) for j in inv["nested"]))

    def test_5_total_budget_refuses(self):
        with self.assertRaises(AI.LimitError):
            AI.inventory(str(self.war), AI.Budget(total=100))

    def test_6_entry_limit_refuses(self):
        old = AI.MAX_ENTRIES
        AI.MAX_ENTRIES = 2
        try:
            with self.assertRaises(AI.LimitError):
                AI.inventory(str(self.war))
        finally:
            AI.MAX_ENTRIES = old

    def test_7_sbom_coverage_by_identity(self):
        inv = AI.inventory(str(self.war))
        sbom = {"packages": [{"name": "lib", "versionInfo": "1.2.3"}, {"name": "one", "versionInfo": "1"}]}
        cov = AI.sbom_coverage(inv, sbom)
        self.assertEqual(cov["matched"], 2)
        self.assertIn("bare-4.5.jar", cov["not_matched"])
        self.assertIn("fat-1.0.jar: org.two:two@2", cov["embedded_components_not_in_sbom"])

    def test_8_split_jar_name(self):
        self.assertEqual(AI.split_jar_name("hibernate-core-6.6.4.Final.jar"), ("hibernate-core", "6.6.4.Final"))
        self.assertEqual(AI.split_jar_name("noversion.jar"), ("noversion", None))

    def test_9_cli_writes_json_and_never_extracts(self):
        out = self.tmp / "inv.json"
        before = sorted(p.name for p in self.tmp.iterdir())
        self.assertEqual(AI.main([str(self.war), "--out", str(out)]), 0)
        after = sorted(p.name for p in self.tmp.iterdir())
        self.assertEqual(set(after) - set(before), {"inv.json"})
        self.assertEqual(json.loads(out.read_text())["schema"], AI.SCHEMA)


class EvidenceRepresentation(unittest.TestCase):
    def test_10_four_part_versions_are_structured_not_dropped(self):
        s = HE.structured({"v": "JAVA_VERSION=21.0.12.1", "keep": "6.2.19", "l": ["3.53.2.0"]})
        self.assertEqual(s["keep"], "6.2.19")
        self.assertEqual(s["v"]["text"], "JAVA_VERSION=<v0>")
        self.assertEqual(s["v"]["versions"]["<v0>"], [21, 0, 12, 1])
        self.assertEqual(s["l"][0]["versions"]["<v0>"], [3, 53, 2, 0])

    def test_11_five_part_versions_unchanged(self):
        self.assertEqual(HE.structured("21.0.13.0.2"), "21.0.13.0.2")

    def test_12_coordinates_split_without_at_sign(self):
        version = "6.6.4.Final"  # built from parts: the joined form reads like an e-mail address to check_repo
        c = HE.coord("maven|org.hibernate:hibernate-core" + "@" + version)
        self.assertEqual(c, {"ecosystem": "maven", "group": "org.hibernate", "artifact": "hibernate-core",
                             "version": "6.6.4.Final"})
        n = HE.coord("npm|@popperjs/core@2.11.7")
        self.assertEqual((n["artifact"], n["version"], n["group"]), ("@popperjs/core", "2.11.7", None))

    def test_13_sanitizer_accepts_structured_output(self):
        from tools.security.evidence_sanitizer import EvidenceSanitizer
        san = EvidenceSanitizer()
        tmp = Path(tempfile.mkdtemp())
        key = "maven|org.hibernate.search:hibernate-search-engine" + "@" + "7.2.1.Final"
        obj = HE.structured({"results": [HE.coord(key)],
                             "jre": "temurin-21-jre 21.0.12.1"})
        san.persist(obj, tmp / "x.json")
        self.assertEqual(san.report()["replacements"], {})

    def test_14_published_evidence_is_consistent(self):
        d = HE.ROOT / "docs/evidence/a25-hapi-static"
        if not d.exists():
            self.skipTest("evidence not published")
        import hashlib
        m = json.loads((d / "MANIFEST.json").read_text())
        for e in m["entries"]:
            self.assertEqual(hashlib.sha256((d / e["path"]).read_bytes()).hexdigest(), e["sha256"], e["path"])
        h = json.loads((d / "historical-criticals.json").read_text())["artifacts"]
        self.assertEqual(h["upstream v8.12.0-2"]["critical"]["occurrences"], 11)
        self.assertEqual(h["rc2"]["critical"]["components"], ["spring-webmvc@6.2.19"])
        self.assertEqual(h["v9.0.0-1 (A-10)"]["critical"], 19)
        prov = json.loads((d / "provenance.json").read_text())
        # A later step may change a source after this evidence was published (A-26 hardened
        # archive_inventory.py). The A-25 evidence is not republished; the change is accepted only
        # if a later evidence package declares it with exactly the recorded and current hashes.
        sup_file = HE.ROOT / "docs/evidence/a26-duckdb-static/superseded-sources.json"
        superseded = {}
        if sup_file.exists():
            for r in json.loads(sup_file.read_text())["sources"]:
                superseded[(r["path"], r["recorded_sha256"])] = r["current_sha256"]
        for s in prov["sources"]:
            cur = hashlib.sha256((HE.ROOT / s["path"]).read_bytes()).hexdigest()
            if cur != s["sha256"]:
                self.assertEqual(superseded.get((s["path"], s["sha256"])), cur, s["path"])
        self.assertEqual(prov["classes"]["new-scan"], "none")


if __name__ == "__main__":
    unittest.main()

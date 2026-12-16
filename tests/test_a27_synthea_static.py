"""A-27 phase 1: static Synthea compatibility evidence builder (synthetic fixtures) and published evidence."""
import hashlib
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.images import synthea_compat_evidence as B

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs/evidence/a27-synthea-compat"


def _classfile(methods):
    """Minimal class file: constant pool with a Long (two slots) and Utf8 names; public methods, no code."""
    cp = [b"\x01" + struct.pack(">H", 3) + b"Foo", b"\x07" + struct.pack(">H", 1),
          b"\x01" + struct.pack(">H", 16) + b"java/lang/Object", b"\x07" + struct.pack(">H", 3),
          b"\x05" + struct.pack(">q", 7)]  # Long: occupies indexes 5 and 6
    idx = 7
    mt = []
    for name, desc in methods:
        cp.append(b"\x01" + struct.pack(">H", len(name)) + name.encode())
        cp.append(b"\x01" + struct.pack(">H", len(desc)) + desc.encode())
        mt.append(struct.pack(">HHHH", 1, idx, idx + 1, 0))
        idx += 2
    return (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 61, idx) + b"".join(cp)
            + struct.pack(">HHHH", 0x21, 2, 4, 0) + struct.pack(">H", 0) + struct.pack(">H", len(mt)) + b"".join(mt)
            + struct.pack(">H", 0))


class Builder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_1_gradle_dependencies(self):
        bg = ("buildscript {\n  dependencies {\n    classpath 'x:plugin:1'\n  }\n}\ndependencies {\n"
              "  implementation 'ca.uhn.hapi.fhir:hapi-fhir-base:6.1.0'\n  implementation \"org.freemarker:freemarker:2.3.31\"\n"
              "  implementation files('lib/x.jar')\n}\n")
        deps = B.gradle_dependencies(bg)
        self.assertIn({"group": "ca.uhn.hapi.fhir", "artifact": "hapi-fhir-base", "version": "6.1.0"}, deps)
        self.assertIn("lib/x.jar", [d.get("file") for d in deps])
        self.assertNotIn("plugin", [d.get("artifact") for d in deps])  # buildscript classpath is not a runtime dependency

    def test_2_method_table_reads_bytes_and_handles_two_slot_constants(self):
        ms = B.method_table(_classfile([("parse", "(Ljava/lang/String;)V"), ("<init>", "()V")]))
        self.assertEqual([(n, d) for n, d, _ in ms], [("parse", "(Ljava/lang/String;)V"), ("<init>", "()V")])

    def test_3_openjdk_rows_split_openjfx_and_java21_column(self):
        page = ("<tr><th>CVE ID</th><th>Component</th><th>CVSS</th><th>17</th><th>21</th></tr>"
                "<tr><td>CVE-2026-1</td><td>security-libs</td><td>9.1<br/>V</td><td>&#8226;</td><td>&#8226;</td></tr>"
                "<tr><td>CVE-2026-2</td><td>core-libs</td><td>5.0<br/>V</td><td>&#8226;</td><td></td></tr>"
                "OpenJFX Risk matrix <tr><td>CVE-2026-3</td></tr> Advice to users")
        rows, jfx = B.openjdk_rows(page)
        self.assertEqual([(r["cve"], r["cvss"], r["affects_21"]) for r in rows],
                         [("CVE-2026-1", 9.1, True), ("CVE-2026-2", 5.0, False)])
        self.assertEqual(jfx, ["CVE-2026-3"])

    def _jre_inputs(self):
        i = self.d / "in"
        (i / "reused").mkdir(parents=True)
        adv = ("<tr><th>CVE ID</th><th>C</th><th>V</th><th>21</th></tr>"
               "<tr><td>CVE-2026-10</td><td>a</td><td>9.1</td><td>&#8226;</td></tr>"
               "<tr><td>CVE-2026-11</td><td>a</td><td>9.1</td><td>&#8226;</td></tr>"
               "<tr><td>CVE-2026-12</td><td>a</td><td>7.0</td><td></td></tr>"
               "<tr><td>CVE-2026-13</td><td>a</td><td>7.0</td><td>&#8226;</td></tr>")
        for d in B.ADVISORIES:
            (i / f"reused/openjdk-advisory-{d}.html").write_text(adv if d == B.ADVISORIES[0] else "")
        (i / "debian-openjdk-21-changelog.txt").write_text("openjdk-21 (x) trixie-security\n  + CVE-2026-10\n")
        (i / "debian-tracker-openjdk-21.html").write_text("Resolved issues CVE-2026-10 CVE-2026-11 CVE-2026-13")
        (i / "debian-tracker-CVE-2026-11.html").write_text(
            f"<td>openjdk-21</td><td>trixie (security)</td><td>{B.INSTALLED_JRE}</td><td>fixed</td>")
        (i / "debian-madison-openjdk-21.txt").write_text(" openjdk-21 | v | trixie | source\n")
        (i / "reused/adoptium-21.0.13.1.json").write_text("{}")
        return i

    def test_4_jre_patch_evidence_is_tied_to_the_exact_build(self):
        r = {x["cve"]: x["status"] for x in B.runtime_java(self._jre_inputs())["cves"]}
        self.assertTrue(r["CVE-2026-10"].startswith("fix named in the Debian changelog"))
        self.assertTrue(r["CVE-2026-11"].startswith("Debian tracker names the installed version"))
        self.assertTrue(r["CVE-2026-12"].startswith("not applicable"))
        self.assertTrue(r["CVE-2026-13"].startswith("not proven"))  # resolved somewhere, but not for this build

    def test_5_fhir_lines_first_sufficient_hapi(self):
        i = self.d / "fl"
        (i / "reused").mkdir(parents=True)
        for v, core in (("6.1.0", "5.6.36"), ("8.10.0", "6.9.4.1"), ("8.10.1", "6.9.12")):
            (i / f"hapi-{v}.pom").write_text(f"<fhir_core_version>{core}</fhir_core_version><maven.compiler.release>17</maven.compiler.release>")
        (i / "core-6.9.12.pom").write_text("<hapi_fhir_version>8.10.0</hapi_fhir_version><maven.compiler.release>17</maven.compiler.release>")
        (i / "core-r4-6.9.12.pom").write_text("<artifactId>hapi-fhir-base</artifactId>")
        (i / "hapi-maven-metadata.xml").write_text("<version>6.1.0</version><version>8.10.1</version>")
        f = B.fhir_lines(i)
        self.assertEqual(f["first_hapi_with_sufficient_core"], "8.10.1")  # 8.10.0's 6.9.4.1 < 6.9.10
        self.assertEqual(f["core_releases"]["6.9.12"]["built_against_hapi_fhir_base"], "8.10.0")

    def test_6_api_matrix_moved_present_scope_and_path(self):
        src = self.d / "src"
        main = src / "src/main/java/org/mitre/synthea/export"
        test = src / "src/test/java/x"
        main.mkdir(parents=True)
        test.mkdir(parents=True)
        (main / "FhirR4.java").write_text("import org.hl7.fhir.r4.model.Patient;\n")
        (main / "Other.java").write_text("import org.hl7.fhir.r4.utils.FHIRPathEngine;\nclass A { Object o = Class.forName(\"x\"); }\n")
        (test / "T.java").write_text("import org.hl7.fhir.r4.model.Bundle;\n")
        jars = self.d / "jars"
        jars.mkdir()
        for name, entries in (("org.hl7.fhir.r4-5.6.36.jar", ["org/hl7/fhir/r4/model/Patient", "org/hl7/fhir/r4/model/Bundle", "org/hl7/fhir/r4/utils/FHIRPathEngine"]),
                              ("org.hl7.fhir.r4-6.9.12.jar", ["org/hl7/fhir/r4/model/Patient", "org/hl7/fhir/r4/model/Bundle", "org/hl7/fhir/r4/fhirpath/FHIRPathEngine"])):
            with zipfile.ZipFile(jars / name, "w") as z:
                for e in entries:
                    ret = "org/hl7/fhir/r4/model" if "/utils/" in e else "org/hl7/fhir/r4/fhirpath"
                    body = _classfile([("parse", f"(Ljava/lang/String;)L{ret}/ExpressionNode;")]) if e.endswith("FHIRPathEngine") else b""
                    z.writestr(e + ".class", body)
        m = {r["api"]: r for r in B.api_matrix(src, jars)["rows"]}
        self.assertEqual(m["org.hl7.fhir.r4.model.Patient"]["classification"], "potentially compatible")
        self.assertTrue(m["org.hl7.fhir.r4.model.Patient"]["on_generation_path"])
        self.assertEqual(m["org.hl7.fhir.r4.utils.FHIRPathEngine"]["classification"], "incompatible")
        self.assertEqual(m["org.hl7.fhir.r4.utils.FHIRPathEngine"]["moved_to"], ["org.hl7.fhir.r4.fhirpath.FHIRPathEngine"])
        self.assertEqual(m["org.hl7.fhir.r4.model.Bundle"]["scope"], "test only")
        sig = m["org.hl7.fhir.r4.utils.FHIRPathEngine"]["signature_check"]
        self.assertEqual(sig["removed_descriptors"], {"parse": ["(Ljava/lang/String;)Lorg/hl7/fhir/r4/model/ExpressionNode;"]})

    def test_7_candidate_version_lines(self):
        self.assertEqual(B._candidate_version("org.hl7.fhir.utilities"), "6.9.12")
        self.assertEqual(B._candidate_version("freemarker"), "2.3.35")
        self.assertIsNone(B._candidate_version("snakeyaml"))
        self.assertLess(B._vt("6.9.10"), B._vt("6.9.12"))

    def test_8_builder_never_executes(self):
        s = (ROOT / "tools/images/synthea_compat_evidence.py").read_text()
        for bad in ("subprocess", "os.system", "Popen", "exec(", "extractall"):
            self.assertNotIn(bad, s)


class Published(unittest.TestCase):
    def load(self, n):
        return json.loads((EV / n).read_text())

    def test_1_manifest_and_sanitization(self):
        m = self.load("MANIFEST.json")
        names = sorted(p.name for p in EV.iterdir() if p.name != "MANIFEST.json")
        self.assertEqual(sorted(e["path"] for e in m["entries"]), names)
        for e in m["entries"]:
            self.assertEqual(hashlib.sha256((EV / e["path"]).read_bytes()).hexdigest(), e["sha256"], e["path"])
        self.assertEqual(self.load("SANITIZATION-REPORT.json")["sanitization"]["replacements"], {})

    def test_2_no_scan_no_execution(self):
        p = self.load("provenance.json")
        self.assertEqual(p["classes"]["new-scan"], "none")
        self.assertTrue(p["classes"]["execution"].startswith("none"))
        self.assertEqual(self.load("decision.json")["regression_plan"]["status"], "not executed; no equivalence declared")
        self.assertIn("no build, scan or execution authorized", self.load("decision.json")["recommendation"]["status"])

    def test_3_baseline_identity(self):
        b = self.load("baseline.json")["synthea"]
        self.assertEqual(b["commit"], "0185c09ea9d10a822c6f5f3ef9bdcbcbe960c813")
        self.assertEqual(b["release_jar"]["sha256"], "ed43c20ad40ba5c3bc724503a5af032715fe3c491620b766148e7c2361e6ecc1")
        dock = (ROOT / "runtime/images/generator/Dockerfile").read_text()
        self.assertIn(b["release_jar"]["sha256"], dock)

    def test_4_api_matrix_incompatibilities_are_off_the_generation_path(self):
        a = self.load("api-matrix.json")
        bad = [r for r in a["rows"] if r["classification"] in ("incompatible", "unknown")]
        self.assertEqual(sorted(r["api"] for r in bad), ["org.hl7.fhir.r4.model.ExpressionNode",
                                                        "org.hl7.fhir.r4.model.ExpressionNode.Kind",
                                                        "org.hl7.fhir.r4.utils.FHIRPathEngine"])
        self.assertFalse(any(r["on_generation_path"] for r in bad))
        self.assertGreater(sum(a["counts_on_generation_path"].values()), 100)

    def test_5_known_criticals_all_addressed_on_paper_highs_reported(self):
        v = self.load("vulnerabilities.json")
        self.assertEqual((v["units"]["critical_pairs"], v["units"]["critical_advisories"]), (18, 6))
        crit = [s for s in v["candidate_summary"] if s["severity"] == "Critical"]
        self.assertEqual(crit, [{"severity": "Critical", "action": "addressed by the candidate version line", "pairs": 18}])
        self.assertTrue(any(s["severity"] == "High" and s["action"].startswith("needs") for s in v["candidate_summary"]))

    def test_6_jre_every_applicable_cve_has_build_evidence(self):
        j = self.load("runtime-java.json")
        self.assertFalse([c for c in j["cves"] if c["status"].startswith("not proven")])
        self.assertTrue(j["temurin_alternative"]["patch_evidence"].startswith("not proven"))

    def test_7_inventory_is_never_complete_with_gaps(self):
        i = self.load("jar-inventory.json")
        self.assertEqual(i["completeness_default"]["status"], "incomplete")
        self.assertNotEqual(i["completeness_strict"]["status"], "complete")

    def test_8_adr_numbering(self):
        adr = ROOT / "docs/adr"
        self.assertTrue((adr / "0017-hapi-9-remediation-candidate.md").exists())
        t = " ".join((adr / "0018-duckdb-rebuilt-package-candidate.md").read_text().split())
        self.assertIn("does **not** authorize a build, a scan, an execution", t)
        self.assertFalse(list(adr.glob("0016-*")))  # reserved for the preserved A-24a proposal


if __name__ == "__main__":
    unittest.main()

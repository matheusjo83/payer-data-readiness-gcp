"""Execution-path inventory and entry-point wiring of the preventive security gate (A-24a-R3 §11, §12;
doc 45 §7). Static checks of the repository and recording fakes only: nothing here starts a container,
builds an image, loads an extension or downloads anything."""

import ast
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security.gate import exec_paths  # noqa: E402
from tools.workflows import image_inputs  # noqa: E402

INVENTORY = json.loads(exec_paths.INVENTORY.read_text())


class Inventory(unittest.TestCase):
    def test_every_execution_path_of_the_tree_is_classified_and_guarded(self):
        self.assertEqual(exec_paths.check(exec_paths.load_tree(), INVENTORY), [])

    def test_inventory_is_versioned_and_states_its_limit(self):
        self.assertEqual(INVENTORY["schema"], "pdr.exec-path-inventory/1.0")
        self.assertTrue(INVENTORY["version"])
        self.assertIn("not proof of coverage", INVENTORY["about"])
        self.assertTrue(any(e["treatment"] == "not-covered" for e in INVENTORY["declared_without_pattern"]))

    def test_patterns_are_shared_with_the_classifier(self):
        self.assertIs(exec_paths.EXEC_PATTERNS, image_inputs.EXEC_PATTERNS)


class BlockedEntryPoints(unittest.TestCase):
    """Blocked scripts refuse as the first statement of main(), before anything else runs."""

    def test_python_scripts_refuse_first(self):
        for e in INVENTORY["paths"]:
            if e["treatment"] != "blocked" or not e["file"].endswith(".py"):
                continue
            tree = ast.parse((ROOT / e["file"]).read_text())
            main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
            first = ast.unparse(main.body[0])
            self.assertTrue(first.startswith("_security_gate().refuse("), e["file"])

    def test_shell_scripts_refuse_before_any_command(self):
        for e in INVENTORY["paths"]:
            if e["treatment"] != "blocked" or not e["file"].endswith(".sh"):
                continue
            lines = [ln for ln in (ROOT / e["file"]).read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            self.assertEqual(lines[0], "set -euo pipefail", e["file"])
            self.assertIn("tools.security.gate.guard refuse", lines[1], e["file"])
            self.assertIn("|| exit 3", lines[1], e["file"])

    def test_gated_container_starts_use_the_approved_id(self):
        for f in ("tools/equivalence/execute.py", "tools/equivalence/pipeline.py", "tools/equivalence/reference_env.py", "tools/s02/cases.py"):
            src = (ROOT / f).read_text()
            for line in src.splitlines():
                if '"run", "--rm"' in line or '"run", "-d"' in line:
                    self.fail(f"{f}: docker run without --pull=never: {line.strip()[:80]}")

    def test_reference_env_functional_paths_go_through_the_guard(self):
        src = (ROOT / "tools/equivalence/reference_env.py").read_text()
        self.assertLess(src.index("guard.require_build(IMAGE"), src.index('[docker, "build"'))
        self.assertLess(src.index('guard.require_image(IMAGE, "reference-functional-verify")'), src.index('[docker, "run", "--pull=never"'))
        self.assertLess(src.index('guard.refuse("reference-env-extensions-install"'), src.index("c.execute('INSTALL '+e)"))

    def test_host_loader_checks_before_import(self):
        src = (ROOT / "tools/s01/client.py").read_text()
        self.assertLess(src.index("security_gate.require_host_load("), src.index("import duckdb"))


class ClassifierContent(unittest.TestCase):
    def test_categories(self):
        c = image_inputs.category
        self.assertEqual(c("runtime/images/pipeline/Dockerfile", None), "image_content")
        self.assertEqual(c("somewhere/else/app.Dockerfile", None), "image_content")
        self.assertEqual(c("docs/notes.txt", "# comment\nFROM python:3\nRUN true\n"), "image_content")
        self.assertEqual(c("tools/security/gate/policy.json", None), "security")
        self.assertEqual(c("anywhere/x.txt", "pdr: security-relevant\n"), "security")
        self.assertEqual(c("misc/run.py", "subprocess.run(['docker', 'run', 'x'])"), "security")
        self.assertEqual(c("misc/requirements-extra.txt", ""), "security")
        self.assertEqual(c("docs/guide.md", "docker run x"), "other")  # prose; a moved script still counts by its old path
        self.assertEqual(c("docs/guide.md", "# Title\n"), "other")

    def test_every_gate_module_carries_the_marker(self):
        for f in (ROOT / "tools/security/gate").glob("*.py"):
            self.assertIn(image_inputs.MARKER, f.read_text(), f.name)


class EvidencePublication(unittest.TestCase):
    """A-24a-R3 §16: gate evidence goes through safe_publish, with classes kept apart."""

    def test_publish_to_a_temporary_destination(self):
        import tempfile
        from tools.security.gate import evidence
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "pub"
            res = evidence.publish(out, staging_root=Path(d))
            names = sorted(p.name for p in out.iterdir())
            self.assertIn("MANIFEST.json", names)
            self.assertNotIn("reference-static-verify.json", names)  # static verify only when given
            self.assertEqual(res["files"], len(names))
            for n in names:
                if n not in ("MANIFEST.json", "SANITIZATION-REPORT.json", "provenance.json"):
                    self.assertIn(json.loads((out / n).read_text())["evidence_class"], ("simulated", "static"), n)
            prov = json.loads((out / "provenance.json").read_text())
            self.assertIn("nothing was executed", prov["classes"]["functional"])

    def test_committed_evidence_matches_its_manifest(self):
        import hashlib
        d = ROOT / "docs/evidence/a24a-r3"
        man = json.loads((d / "MANIFEST.json").read_text())
        listed = {e["path"]: e for e in man["entries"]}
        self.assertEqual(set(listed), {p.name for p in d.iterdir()} - {"MANIFEST.json"})
        for n, e in listed.items():
            data = (d / n).read_bytes()
            self.assertEqual((e["bytes"], e["sha256"]), (len(data), hashlib.sha256(data).hexdigest()), n)
        sv = json.loads((d / "reference-static-verify.json").read_text())
        self.assertEqual((sv["static"], sv["functional"], sv["evidence_class"]), ("passed", "blocked", "static"))


class CiWorkflow(unittest.TestCase):
    def test_python_job_runs_the_gate_checks(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("tools/security/gate/exec_paths.py", text)
        self.assertIn("from tools.security.gate import policy", text)

    def test_required_check_names_unchanged(self):
        import yaml
        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        im = yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text())
        self.assertEqual(set(ci["jobs"]), {"python", "terraform", "checkov"})
        self.assertEqual(set(im["jobs"]), {"images"})


if __name__ == "__main__":
    unittest.main()

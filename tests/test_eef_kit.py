"""EEF transfer kit, conformance suite, CLI and generated documentation (ADR 0015; A-14 §16-17)."""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.conformance import run as conformance  # noqa: E402
from eef.core import dictionary  # noqa: E402


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Conformance(unittest.TestCase):
    def test_suite_passes_on_synthetic_and_retrospective_documents(self):
        with redirect_stdout(io.StringIO()):
            rc = conformance.main([str(ROOT / "eef" / "fixtures" / "synthetic" / "valid"), str(ROOT / "docs" / "evidence" / "eef" / "retro")])
        self.assertEqual(rc, 0)

    def test_suite_fails_on_a_bad_document(self):
        doc = json.loads((ROOT / "eef" / "fixtures" / "synthetic" / "invalid" / "missing-zero-pending.json").read_text())
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "bad.json").write_text(json.dumps(doc))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = conformance.main([t])
        self.assertEqual(rc, 1)
        self.assertIn("K8 FAIL", buf.getvalue())

    def test_suite_fails_when_no_document_found(self):
        with tempfile.TemporaryDirectory() as t, redirect_stdout(io.StringIO()):
            self.assertEqual(conformance.main([t]), 1)

    def test_core_has_no_provider_dependency(self):
        self.assertEqual(conformance.k4(), [])
        for f in (ROOT / "eef" / "core").glob("*.py"):
            self.assertNotIn("from eef.providers", f.read_text(), f.name)
            self.assertNotIn("google", f.read_text().lower(), f.name)


class TransferKit(unittest.TestCase):
    def test_kit_rebuilds_identically_and_matches_committed_manifest(self):
        pkg = _load("eef_package", ROOT / "tools" / "eef" / "package.py")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(pkg.main(check=True), 0)

    def test_kit_is_self_contained_and_excludes_the_gcp_provider(self):
        pkg = _load("eef_package2", ROOT / "tools" / "eef" / "package.py")
        with tempfile.TemporaryDirectory() as t:
            m = pkg.build(Path(t))
            names = [e["path"] for e in m["files"]]
            self.assertFalse(any("/providers/gcp/" in n or "fixtures/gcp" in n for n in names))
            self.assertIn("eef/providers/_template/ADOPTION.md", names)
            self.assertIn("eef/conformance/run.py", names)
            with tarfile.open(Path(t) / m["tar"]["name"]) as tf:
                for ti in tf.getmembers():
                    self.assertEqual((ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname), (0, 0, 0, "", ""))
                    self.assertFalse(ti.name.startswith("/") or ".." in ti.name)
                tf.extractall(Path(t) / "x", filter="data")
            r = subprocess.run([sys.executable, "-I", "eef/conformance/run.py", "eef/fixtures/synthetic/valid"], cwd=Path(t) / "x",
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class GeneratedDocs(unittest.TestCase):
    def test_field_dictionary_up_to_date(self):
        self.assertEqual((ROOT / "eef" / "contracts" / "field-dictionary.md").read_text(), dictionary.render())

    def test_collectors_table_in_doc34(self):
        from eef.providers.gcp import catalog
        self.assertIn(catalog.markdown_table(), (ROOT / "docs" / "34-experimental-evidence-framework.md").read_text())


class Cli(unittest.TestCase):
    def setUp(self):
        self.cli = _load("eef_cli_t", ROOT / "tools" / "eef" / "eef.py")

    def test_validate_and_report(self):
        with tempfile.TemporaryDirectory() as t, redirect_stdout(io.StringIO()):
            self.assertEqual(self.cli.main(["validate", str(ROOT / "eef" / "fixtures" / "synthetic" / "valid" / "full.json")]), 0)
            self.assertEqual(self.cli.main(["validate", str(ROOT / "eef" / "fixtures" / "synthetic" / "invalid" / "bad-unit.json")]), 1)
            self.assertEqual(self.cli.main(["report", str(ROOT / "eef" / "fixtures" / "synthetic" / "valid" / "full.json"), t]), 0)
            man = json.loads((Path(t) / "MANIFEST.json").read_text())
            self.assertTrue(all(e["role"] == "derived" and e["sanitization"]["status"] == "clean" for e in man["entries"]))

    def test_report_refuses_unsanitized_input(self):
        doc = json.loads((ROOT / "eef" / "fixtures" / "synthetic" / "valid" / "full.json").read_text())
        doc["limitations"].append("contact ops" + "@" + "corp-mail.io")
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "d.json").write_text(json.dumps(doc))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(self.cli.main(["report", str(Path(t) / "d.json"), str(Path(t) / "out")]), 1)

    def test_scan_flags_formula_csv(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "x.csv").write_text("a\n=1+1\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(self.cli.main(["scan", t]), 1)


class ImagesWorkflowConclusive(unittest.TestCase):
    """A-14 §16: the images check must report on every pull request, docs-only included."""

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "images.yml").read_text()

    def test_no_paths_filter_and_change_detection_present(self):
        on_block = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertNotIn("paths", on_block)
        self.assertIn("pull_request:", on_block)
        self.assertIn("id: changes", self.text)
        self.assertIn("git diff --name-only HEAD^1 HEAD", self.text)

    def test_every_build_step_is_gated_on_the_change_detection(self):
        steps = self.text.split("    steps:\n", 1)[1].split("\n      - ")[1:]
        for st in steps:
            if "id: changes" in st or st.startswith("uses: actions/checkout"):
                continue
            self.assertIn("steps.changes.outputs.build == 'true'", st, st.splitlines()[0])

    def test_documented_inputs_match_the_detection_regex(self):
        import re
        rx = re.search(r"grep -Eq '([^']+)'", self.text).group(1)
        for path, build in (("runtime/images/x", True), ("runtime/pdr_step/x", True), ("runtime/bin/x", True), ("tools/images/x", True),
                            ("upstream.lock", True), (".github/workflows/images.yml", True), ("docs/34.md", False), ("eef/core/x.py", False),
                            (".github/workflows/ci.yml", False)):
            self.assertEqual(bool(re.search(rx, path)), build, path)


class ExistingComponentsUntouched(unittest.TestCase):
    def test_existing_sanitizer_and_guard_still_importable(self):
        from tools.security import credential_guard, sanitize  # noqa: F401
        from tools.security.patterns import DETECT, REPLACE
        self.assertTrue(DETECT and REPLACE)


if __name__ == "__main__":
    unittest.main()

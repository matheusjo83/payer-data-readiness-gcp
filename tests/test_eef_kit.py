"""EEF transfer kit, conformance suite, CLI and generated documentation (ADR 0015; A-14 §16-17)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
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
            self.assertIn("eef/GOVERNANCE.md", names)
            self.assertIn("eef/LICENSE", names)
            self.assertEqual((ROOT / "eef" / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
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
    """A-14 §16: the images check must report on every pull request, docs-only included. A-24a-R3 (doc 45 §9):
    the decision is the preventive security gate's state; build steps run only in `build_authorized`."""

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "images.yml").read_text()

    def test_no_paths_filter_and_change_detection_present(self):
        on_block = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertNotIn("paths", on_block)
        self.assertIn("pull_request:", on_block)
        self.assertIn("id: gate", self.text)
        self.assertIn("tools/security/gate/ci_images.py", self.text)
        self.assertIn("git archive 'HEAD^1'", self.text)  # the judge comes from the base commit when present

    def test_every_build_step_is_gated_on_the_change_detection(self):
        steps = self.text.split("    steps:\n", 1)[1].split("\n      - ")[1:]
        for st in steps:
            if "id: gate" in st or st.startswith("uses: actions/checkout"):
                continue
            self.assertIn("steps.gate.outputs.state == 'build_authorized'", st, st.splitlines()[0])

    def test_fail_safe_paths_in_the_step(self):
        step = self.text.split("id: gate", 1)[1].split("\n      - ", 1)[0]
        self.assertIn("HEAD^2", step)                      # not a merge commit -> this tree's copy, which fails closed
        self.assertNotIn("|| true", step)                  # a gate error fails the step (never green)
        self.assertNotIn("continue-on-error", self.text)
        self.assertIn("fetch-depth: 2", self.text)
        from tools.security.gate import ci_images
        self.assertEqual(ci_images.decide("workflow_dispatch", "HEAD^1", "HEAD")["state"], "build_not_authorized")


class ImageInputClassifier(unittest.TestCase):
    """A-15 §8: docs-only classification cannot hide a security-relevant change."""

    def setUp(self):
        from tools.workflows import image_inputs
        self.m = image_inputs

    def test_inputs(self):
        for path, build in (("runtime/images/hapi-derived/Dockerfile.rc2", True), ("runtime/pdr_step/shim.py", True),
                            ("runtime/bin/entry.sh", True), ("tools/images/build_and_scan.py", True),
                            ("tools/images/policy.json", True), ("tools/requirements/dev.txt", True), ("upstream.lock", True),
                            (".github/workflows/images.yml", True), (".github/workflows/ci.yml", True), (".github/dependabot.yml", True),
                            ("tools/workflows/image_inputs.py", True),
                            ("docs/34.md", False), ("eef/core/x.py", False), ("README.md", False), ("runtime/README.md", False),
                            ("tools/images-notes.md", False), ("upstream.lock.bak", False)):
            self.assertEqual(self.m.is_input(path), build, path)

    def test_docs_mixed_with_an_input_builds(self):
        self.assertTrue(self.m.decide(["docs/a.md", "docs/b.md", "runtime/images/x/Dockerfile"])[0])
        self.assertTrue(self.m.decide(["README.md", "tools/requirements/dev.txt"])[0])

    def test_docs_only_does_not_build(self):
        build, reason = self.m.decide(["docs/a.md", "eef/core/report.py", "README.md"])
        self.assertFalse(build)
        self.assertIn("conclusive", reason)

    def test_fail_safe(self):
        self.assertTrue(self.m.decide(None)[0])
        self.assertTrue(self.m.decide([])[0])
        self.assertTrue(self.m.decide(["", "  "])[0])

    def test_real_git_rename_out_of_an_input_dir_builds(self):
        import shutil
        import subprocess
        import tempfile
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.com", *a],
                                      check=True, capture_output=True, text=True).stdout
            git("init", "-q")
            (Path(d) / "runtime" / "images").mkdir(parents=True)
            (Path(d) / "docs").mkdir()
            (Path(d) / "runtime" / "images" / "Dockerfile").write_text("FROM scratch\n" * 20)
            git("add", "-A")
            git("commit", "-qm", "base")
            git("mv", "runtime/images/Dockerfile", "docs/Dockerfile.md")
            git("commit", "-qm", "rename looks docs-only")
            cwd = os.getcwd()
            try:
                os.chdir(d)
                paths = self.m.changed("HEAD^1", "HEAD")
                bad = self.m.changed("HEAD~5", "HEAD")
            finally:
                os.chdir(cwd)
            self.assertIn("runtime/images/Dockerfile", paths)   # old path visible (--no-renames)
            self.assertTrue(self.m.decide(paths)[0])
            self.assertIsNone(bad)                              # unknown revision -> None -> build
            self.assertTrue(self.m.decide(bad)[0])


class MulticloudFixtures(unittest.TestCase):
    """A-15 §1: AWS and Azure documents use the same core without provider code."""

    FIX = ROOT / "eef" / "fixtures" / "synthetic"

    def test_aws_and_azure_validate_and_render_without_gcp_traces(self):
        from eef.core import contract, report
        for name, style in (("aws-minimal", "aws-example"), ("azure-minimal", "azure-example")):
            doc = json.loads((self.FIX / "valid" / f"{name}.json").read_text())
            self.assertEqual(contract.validate(doc), [], name)
            self.assertEqual(doc["provider"]["name"], name.split("-")[0])
            st = json.loads((self.FIX / "styles" / f"{style}.json").read_text())
            with tempfile.TemporaryDirectory() as d:
                report.generate(doc, Path(d), provider_style=st)
                text = "".join(p.read_text() for p in Path(d).iterdir() if p.suffix in (".html", ".md", ".svg", ".csv", ".json"))
                for gcp in ("Google", "googleapis", "gcloud", "Cloud SQL", "BigQuery", "GCP"):
                    self.assertNotIn(gcp, text, (name, gcp))
                self.assertIn("example style", text)

    def test_azure_costs_keep_their_currency(self):
        from eef.core import report
        doc = json.loads((self.FIX / "valid" / "azure-minimal.json").read_text())
        with tempfile.TemporaryDirectory() as d:
            report.generate(doc, Path(d))
            svg = (Path(d) / "chart-costs.svg").read_text() if (Path(d) / "chart-costs.svg").exists() else ""
            if svg:
                self.assertIn("EUR", svg)
                self.assertNotIn("USD", svg)

    def test_conformance_document_checks_pass_on_all_valid_fixtures(self):
        res, n = conformance.k5_to_k8([str(self.FIX / "valid")])
        self.assertEqual(n, 4)
        self.assertTrue(all(v == [] for v in res.values()), res)

    def test_core_and_shared_parts_have_no_provider_specific_names(self):
        import re
        rx = re.compile(r"\b(?:gcloud|googleapis|bigquery|cloud sql|firestore|boto3|azure-identity)\b", re.I)
        for d in ("core", "contracts", "templates", "conformance"):
            for f in (ROOT / "eef" / d).rglob("*"):
                if "platform" in f.parts:  # per-provider namespaces (platform.gcp/aws/azure) by design
                    continue
                if f.is_file() and f.suffix in (".py", ".json", ".css") and "__pycache__" not in f.parts:
                    self.assertIsNone(rx.search(f.read_text()), f)


class SharedPartIntegrity(unittest.TestCase):
    """A-15 §3: a provider cannot silently evolve the common core (conformance K9)."""

    def test_k9_clean_on_the_source_tree(self):
        self.assertEqual(conformance.k9(), [])

    def test_k9_detects_edit_addition_and_lock_mismatch(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            pkg = _load("eef_package3", ROOT / "tools" / "eef" / "package.py")
            m = pkg.build(Path(d) / "dist")
            with tarfile.open(Path(d) / "dist" / m["tar"]["name"]) as tf:
                tf.extractall(Path(d) / "x", filter="data")
            kit = Path(d) / "x"
            run = [sys.executable, "-I", str(kit / "eef" / "conformance" / "run.py")]
            self.assertEqual(subprocess.run(run, capture_output=True, cwd=d).returncode, 0)
            core = kit / "eef" / "core" / "status.py"
            core.write_text(core.read_text() + "\n# local tweak\n")
            r = subprocess.run(run, capture_output=True, text=True, cwd=d)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("shared file modified: eef/core/status.py", r.stdout)
            shutil.copy(kit / "KIT-MANIFEST.json", kit / "eef" / "core" / "extra.py")
            r = subprocess.run(run, capture_output=True, text=True, cwd=d)
            self.assertIn("file added to a shared part: eef/core/extra.py", r.stdout)
            (kit / "eef.lock").write_text(json.dumps({"kit_manifest_sha256": "0" * 64}))
            r = subprocess.run(run, capture_output=True, text=True, cwd=d)
            self.assertIn("eef.lock kit_manifest_sha256", r.stdout)


class ExistingComponentsUntouched(unittest.TestCase):
    def test_existing_sanitizer_and_guard_still_importable(self):
        from tools.security import credential_guard, sanitize  # noqa: F401
        from tools.security.patterns import DETECT, REPLACE
        self.assertTrue(DETECT and REPLACE)


if __name__ == "__main__":
    unittest.main()

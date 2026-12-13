"""EEF-17 remediation, option A (doc 37 section 2; A-18 decision, A-19 authorization).

Synthetic values only; no exposed value appears here. Comparisons with the originals use Git
objects and are skipped in a shallow clone (the record and residual checks still run).
"""

import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("sanitize_eef17", ROOT / "tools" / "evidence" / "sanitize_eef17.py")
s17 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s17)

from eef.providers.gcp import ADAPTER_VERSION, retro  # noqa: E402

UUID = "00000000-0000-4000-8000-000000000000"


def _original(commit: str, rel: str) -> bytes | None:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:{rel}"], check=True, capture_output=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def _scalars(o, path=""):
    """Every non-string leaf of a JSON value, with its path (measured fields are numbers, booleans or null)."""
    if isinstance(o, dict):
        for k in sorted(o):
            yield from _scalars(o[k], f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _scalars(v, f"{path}/{i}")
    elif not isinstance(o, str):
        yield path, o


def _keys(o, path=""):
    if isinstance(o, dict):
        for k in sorted(o):
            yield f"{path}/{k}"
            yield from _keys(o[k], f"{path}/{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _keys(v, f"{path}/{i}")


class Rules(unittest.TestCase):
    def test_uuid_and_operations(self):
        cases = {
            f"Deleted budget [{UUID}].": "Deleted budget [<resource-uuid>].",
            "Waiting for [operations/create_project.global.1234567890123456789]": "Waiting for [operations/create_project.global.<operation-id>]",
            f"operations/acat.p2-<project-number>-{UUID}": "operations/acat.p2-<project-number>-<operation-id>",
            "databases/x/operations/ABCDEFGHIJKLMNOPQRSTUVWXyz0123456789_abcdef": "databases/x/operations/<operation-id>",
            f"projects/<p>/operations/{UUID}\\nstartTime": "projects/<p>/operations/<operation-id>\\nstartTime",
            f"kind: sql#operation\\nname: {UUID}\\n": "kind: sql#operation\\nname: <operation-id>\\n",
        }
        for src, want in cases.items():
            self.assertEqual(s17.sanitize_text(src)[0], want, src)

    def test_ip_rule_only_global(self):
        out, n = s17.sanitize_text('"callerIp": "8.8.8.8", "a": "10.0.0.1", "b": "192.0.2.7", "c": "127.0.0.1"')
        self.assertEqual(out, '"callerIp": "<caller-ip>", "a": "10.0.0.1", "b": "192.0.2.7", "c": "127.0.0.1"')
        self.assertEqual(dict(n), {"caller ip": 1})

    def test_short_ids_and_placeholders_kept(self):
        for keep in ("operations/<operation-id>", "operations/short", "pdr-g08-leases", "sha 0123abcd", "<resource-uuid>"):
            self.assertEqual(s17.sanitize_text(keep), (keep, {}), keep)

    def test_idempotent(self):
        once = s17.sanitize_text(f"x {UUID} operations/create_project.global.42 8.8.8.8")[0]
        self.assertEqual(s17.sanitize_text(once), (once, {}))


class Tree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = s17.load_records()
        cls.entries = [e for r in cls.records.values() for e in r["files"]]

    def test_check_passes(self):
        self.assertEqual(s17.check(), [])

    def test_records_cover_the_five_files(self):
        self.assertEqual(sorted(self.records), sorted(s17.FILES))
        want = sorted(f"docs/evidence/{d}/{n}" for d, ns in s17.FILES.items() for n in ns)
        self.assertEqual(sorted(e["path"] for e in self.entries), want)
        for r in self.records.values():
            self.assertEqual((r["schema"], r["item"], r["authorization"]), ("pdr.sanitization/1.0", "EEF-17", "A-19"))
            self.assertIn("history is not rewritten", r["scope"])
        for e in self.entries:
            self.assertRegex(e["original_commit"], r"^[0-9a-f]{40}$")
            self.assertNotEqual(e["original_sha256"], e["sanitized_sha256"])
            self.assertEqual(hashlib.sha256((ROOT / e["path"]).read_bytes()).hexdigest(), e["sanitized_sha256"])
            self.assertGreater(sum(e["replacements"].values()), 0)

    def test_no_residual_values(self):
        for e in self.entries:
            self.assertEqual(s17.residual_findings((ROOT / e["path"]).read_text()), {}, e["path"])

    def test_files_still_parse_and_keep_line_count(self):
        for e in self.entries:
            text = (ROOT / e["path"]).read_text()
            self.assertEqual(len(text.splitlines()), e["lines_total"], e["path"])
            if e["path"].endswith(".json"):
                json.loads(text)
            elif e["path"].endswith(".jsonl"):
                for line in text.splitlines():
                    if line.strip():
                        json.loads(line)

    def test_only_redacted_lines_changed_and_measured_fields_identical(self):
        for e in self.entries:
            orig = _original(e["original_commit"], e["path"])
            if orig is None:
                self.skipTest("original Git object not available (shallow clone)")
            old, new = orig.decode().splitlines(), (ROOT / e["path"]).read_text().splitlines()
            self.assertEqual(len(old), len(new))
            diff = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
            self.assertEqual(len(diff), e["lines_changed"], e["path"])
            for i in diff:
                self.assertTrue(any(p in new[i] for p in ("<resource-uuid>", "<operation-id>", "<caller-ip>")), (e["path"], i))
            docs = []
            if e["path"].endswith(".jsonl"):
                docs = [(json.loads(a), json.loads(b)) for a, b in zip(old, new) if a.strip()]
            elif e["path"].endswith(".json"):
                docs = [(json.loads(orig), json.loads("\n".join(new)))]
            for a, b in docs:
                self.assertEqual(list(_scalars(a)), list(_scalars(b)), e["path"])
                self.assertEqual(list(_keys(a)), list(_keys(b)), e["path"])


class Builder(unittest.TestCase):
    def test_redacted_sources_are_derived_with_original_digest(self):
        records = s17.load_records()
        orig = {e["path"]: e for r in records.values() for e in r["files"]}
        for k in ("g08", "s02"):
            d = retro.BUILDERS[k]()
            src = {s["path"]: s for s in d["provenance"]["sources"]}
            for path, e in orig.items():
                if f"/{k}/" not in path:
                    continue
                self.assertEqual(src[path]["role"], "derived", path)
                self.assertEqual(src[path]["sha256"], e["sanitized_sha256"], path)
                self.assertIn(e["original_sha256"], src[path]["note"], path)
            rec = [p for p in src if p.endswith("/SANITIZATION.json")]
            self.assertEqual(len(rec), 1, k)
            self.assertEqual(src[rec[0]]["role"], "derived")
            self.assertTrue(any("EEF-17" in t for t in d["provenance"]["transformations"]), k)
            self.assertEqual(d["provenance"]["generator"]["version"], ADAPTER_VERSION)

    def test_unredacted_sources_stay_original(self):
        d = retro.BUILDERS["s01"]()
        roles = {s["path"]: s["role"] for s in d["provenance"]["sources"]}
        self.assertTrue(all(r == "original" for p, r in roles.items() if "/evidence/" in p))


if __name__ == "__main__":
    unittest.main()

"""EEF extension with the conditions of a baseline (doc 109). Synthetic values only."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from eef.core import contract  # noqa: E402
from eef.core.status import V  # noqa: E402
from tools.eef import baseline as B  # noqa: E402

SHA = "a" * 64
MINIMAL = json.loads((ROOT / "eef/fixtures/synthetic/valid/minimal.json").read_text())


def filled(ext: dict) -> dict:
    for path, v in list(B._values(ext)):
        name = path.rsplit(".", 1)[-1]
        value = SHA if "sha256" in name or name == "digest" else "2026-12-29" if name in ("published", "reference_date") else "UTC" if name == "timezone" else 2
        v.clear()
        v.update(V(value, "observed", unit={"phases": "s", "unit_cost": "USD"}.get(path.split(".")[0]) or ("count" if path == "rounding.rows" else None)))
    ext["rounding"]["cases"] = [{"experiment": "SYN-01", "field": "t.c", "rows": 2, "cause": "x", "decision": "accepted", "approval": "doc 05"}]
    ext["provisional"] = False
    return ext


def doc(provider="gcp") -> dict:
    d = copy.deepcopy(MINIMAL)
    d["provider"]["name"] = provider
    d["experiment"]["collection_mode"] = "live"
    d["extensions"] = {B.KEY: filled(B.empty(environment="cloud"))}
    return d


def put(d: dict, path: str, **change) -> dict:
    d = copy.deepcopy(d)
    o = d["extensions"][B.KEY]
    for k in path.split("."):
        o = o[k]
    o.update(change)
    return d


class OldDocuments(unittest.TestCase):
    def test_every_document_of_the_repository_stays_valid(self):
        docs = sorted((ROOT / "eef/fixtures/synthetic/valid").glob("*.json")) + sorted((ROOT / "docs/evidence/eef").rglob("cec.json"))
        self.assertGreaterEqual(len(docs), 7)
        for p in docs:
            d = json.loads(p.read_text())
            self.assertEqual(contract.validate(d) + B.errors(d), [], p)

    def test_history_is_not_a_side_of_a_comparison(self):
        old = json.loads((ROOT / "docs/evidence/eef/retro/s01/cec.json").read_text())
        for q in B.SAME:
            self.assertEqual(len(B.compare(old, doc("aws"), q)), 1)


class Rules(unittest.TestCase):
    def test_empty_and_filled_are_valid_for_the_unchanged_core(self):
        for d in (doc(), doc() | {"extensions": {B.KEY: B.empty(environment="local")}}):
            self.assertEqual(contract.validate(d) + B.errors(d), [])

    def test_nothing_in_empty_is_a_number(self):
        self.assertEqual({v["value"] for _, v in B._values(B.empty(environment="cloud"))}, {None})

    def test_every_field_is_required(self):
        full = doc()["extensions"][B.KEY]
        for k in full:
            with self.subTest(k=k):
                self.assertTrue(B.errors(doc() | {"extensions": {B.KEY: {a: b for a, b in full.items() if a != k}}}))
            if isinstance(full[k], dict) and "status" not in full[k]:
                for n in full[k]:
                    with self.subTest(k=k, n=n):
                        less = copy.deepcopy(full)
                        del less[k][n]
                        self.assertTrue(B.errors(doc() | {"extensions": {B.KEY: less}}))

    def test_refused(self):
        for path, change in (("phases.publish", {"value": 0}), ("phases.publish", {"value": -1}), ("phases.publish", {"unit": "USD"}), ("phases.publish", {"value": "2"}),
                             ("phases.publish", {"value": float("nan")}), ("phases.publish", {"value": None}), ("phases.publish", {"status": "pending"}),
                             ("ndc.sha256", {"value": "abc"}), ("cloud_package.digest", {"value": SHA + "0"}), ("ndc.published", {"value": "week 53"}),
                             ("generator.reference_date", {"value": 20260928}), ("rounding.rows", {"value": 1}), ("rounding.rows", {"value": None, "status": "pending"}),
                             ("scale", {"value": "1x"}), ("unit_cost.per_run", {"value": -0.1}), ("contract", {"value": None, "status": "pending"})):
            with self.subTest(path=path, change=change):
                self.assertTrue(B.errors(put(doc(), path, **change)))

    def test_phases_have_no_total(self):
        self.assertTrue(B.errors(put(doc(), "phases", total=V(8, "observed", unit="s"))))

    def test_rounding_cases_do_not_travel(self):
        for change in ({"experiment": "S-99"}, {"approval": None}, {"rows": 0}):
            d = doc()
            d["extensions"][B.KEY]["rounding"]["cases"][0].update(change)
            self.assertTrue(B.errors(d), change)
        d = doc()
        d["extensions"][B.KEY]["rounding"]["cases"][0].update({"decision": "open", "approval": None})
        self.assertEqual(B.errors(d), [])

    def test_a_final_baseline_has_a_tag(self):
        d = doc()
        d["application"]["upstream"].pop("tag", None)
        self.assertTrue(B.errors(d))
        d["extensions"][B.KEY]["provisional"] = True
        self.assertEqual(B.errors(d), [])


class Compare(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(B.compare(doc("gcp"), put(doc("aws"), "cloud_package.digest", value="b" * 64), "provider"), [])
        self.assertEqual(B.compare(doc(), put(doc(), "engine.duckdb", value="2.0.1"), "version"), [])

    def test_the_list_of_conditions(self):
        data = {"scale", "ndc.sha256", "rounding.score_tolerance"} | {f"generator.{n}" for n in doc()["extensions"][B.KEY]["generator"]}
        self.assertEqual(set(B.SAME["version"]), data)
        self.assertEqual(set(B.SAME["provider"]), data | {"contract"} | {f"engine.{n}" for n in doc()["extensions"][B.KEY]["engine"]})

    def test_each_condition_counts(self):
        for q, other in (("provider", "aws"), ("version", "gcp")):
            for path in B.SAME[q]:
                old = doc()["extensions"][B.KEY]
                for k in path.split("."):
                    old = old[k]
                new = "b" * 64 if old["value"] == SHA else "2026-01-01" if old["value"] == "2026-12-29" else "-06:00" if old["value"] == "UTC" else 3
                with self.subTest(q=q, path=path):
                    self.assertEqual(B.compare(doc(), put(doc(other), path, value=new), q), [f"different: {path}"])
                    self.assertEqual(B.compare(put(doc(), path, status="hypothesis"), doc(other), q), [f"not known on both sides: {path}"])

    def test_provider_refuses(self):
        a = doc("gcp")
        moved = doc("aws")
        moved["application"]["upstream"]["commit"] = "1111111"
        simulated = doc("aws")
        simulated["experiment"]["collection_mode"] = "simulated"
        for name, b in {"same provider": doc("gcp"), "commit": moved, "simulated": simulated, "package": put(doc("aws"), "cloud_package.digest", value=None, status="pending"),
                        "provisional": self.top("aws", provisional=True), "arm": self.top("aws", arm="control"),
                        "environment": self.top("aws", environment="local")}.items():
            with self.subTest(name):
                self.assertEqual(len(B.compare(a, b, "provider")), 1, B.compare(a, b, "provider"))
        self.assertTrue(B.compare(self.top("gcp", environment="local"), self.top("aws", environment="local"), "provider"))
        self.assertTrue(B.compare(doc("gcp"), doc("local"), "provider"))

    @staticmethod
    def top(provider, **change):
        d = doc(provider)
        d["extensions"][B.KEY].update(change)
        return d

    def test_version_refuses_two_providers(self):
        self.assertEqual(B.compare(doc("gcp"), doc("aws"), "version"), ["different: provider"])

    def test_invalid_and_unknown_question(self):
        self.assertEqual(B.compare(doc(), put(doc("aws"), "ndc.sha256", value="x"), "provider"), ["invalid: ndc.sha256: not a SHA-256"])
        with self.assertRaises(ValueError):
            B.compare(doc(), doc(), "ranking")


class CommandLine(unittest.TestCase):
    def test_validate_and_compare(self):
        d = Path(tempfile.mkdtemp())
        (d / "a.json").write_text(json.dumps(doc("gcp")))
        (d / "b.json").write_text(json.dumps(doc("aws")))
        (d / "bad.json").write_text(json.dumps(put(doc(), "phases.process", value=0)))

        def run(*a):
            return subprocess.run([sys.executable, str(ROOT / "tools/eef/eef.py"), *a], capture_output=True, text=True).returncode
        self.assertEqual([run("validate", str(d / "a.json")), run("validate", str(d / "bad.json")), run("compare", "provider", str(d / "a.json"), str(d / "b.json")),
                          run("compare", "version", str(d / "a.json"), str(d / "b.json"))], [0, 1, 0, 1])


if __name__ == "__main__":
    unittest.main()

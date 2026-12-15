"""Tests of the 0.5-01 functional-equivalence harness (tools/equivalence; doc 41).

Offline: no docker, no network, no cloud. Docker is replaced by a recording fake; the reference
side runs a tiny local script. An opt-in integration test runs the real harness only when
PDR_EQ_REFERENCE_COPY, PDR_EQ_REFERENCE_PYTHON, PDR_EQ_CANDIDATE_IMAGE and PDR_EQ_SOF_SUITE are set.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.equivalence import adversarial as A  # noqa: E402
from tools.equivalence import compare as C  # noqa: E402
from tools.equivalence import contract as K  # noqa: E402
from tools.equivalence import execute as X  # noqa: E402
from tools.equivalence import normalize as N  # noqa: E402
from tools.equivalence import provenance as P  # noqa: E402
from tools.equivalence import run as R  # noqa: E402
from tools.equivalence import states as S  # noqa: E402


def case(cid, state, dim="C", evidence="measured", **kw):
    c = {"id": cid, "title": cid, "dimension": dim, "comparator": "x", "criterion": "y", "state": state, "evidence": evidence}
    if state in (S.NOT_APPLICABLE, S.INCONCLUSIVE, S.NOT_EXECUTED):
        c.setdefault("reason", "r")
    if state == S.BLOCKED:
        c.setdefault("gate", "G")
    c.update(kw)
    return c


class States(unittest.TestCase):
    def test_all_equivalent_measured_is_equivalent(self):
        self.assertEqual(S.aggregate([case("a", S.EQUIVALENT), case("b", S.EQUIVALENT)])["state"], S.EQUIVALENT)

    def test_any_divergent_wins_and_keeps_blocks(self):
        v = S.aggregate([case("a", S.EQUIVALENT), case("b", S.DIVERGENT), case("c", S.BLOCKED, gate="HAPI")])
        self.assertEqual(v["state"], S.DIVERGENT)
        self.assertEqual(v["blocked"], [{"id": "c", "gate": "HAPI"}])

    def test_missing_evidence_is_never_equivalent(self):
        for other in (S.NOT_EXECUTED, S.BLOCKED, S.INCONCLUSIVE):
            self.assertEqual(S.aggregate([case("a", S.EQUIVALENT), case("b", other)])["state"], S.INCONCLUSIVE)
        self.assertEqual(S.aggregate([])["state"], S.INCONCLUSIVE)
        self.assertEqual(S.aggregate([case("n", S.NOT_APPLICABLE)])["state"], S.INCONCLUSIVE)

    def test_simulated_pass_never_makes_global_equivalent(self):
        v = S.aggregate([case("a", S.EQUIVALENT, evidence="simulated")])
        self.assertEqual(v["state"], S.INCONCLUSIVE)
        self.assertEqual(v["simulated"], ["a"])
        self.assertEqual(S.aggregate([case("r", S.EQUIVALENT, evidence="retrospective")])["retrospective"], ["r"])
        self.assertEqual(S.cec_pair(S.EQUIVALENT, "simulated"), ("passed", "simulated"))

    def test_not_applicable_does_not_block_equivalence(self):
        self.assertEqual(S.aggregate([case("a", S.EQUIVALENT), case("x12", S.NOT_APPLICABLE)])["state"], S.EQUIVALENT)

    def test_cec_pairs_are_valid_for_the_kit(self):
        from eef.core.contract import TEST_STATUS
        for st in S.STATES:
            for ev in ("measured", "simulated", "retrospective", "none"):
                o, s = S.cec_pair(st, ev)
                self.assertIn(s, TEST_STATUS[o], (st, ev))


class Normalization(unittest.TestCase):
    def test_every_rule_is_documented(self):
        for r in N.RULES.values():
            self.assertTrue(r.justification and r.risk and r.affects, r.id)
            self.assertIn(r.scope, ("text", "json", "tree", "rows"))

    def test_unknown_rule_refused(self):
        with self.assertRaises(N.RuleError):
            N.text("x", ["nope"])

    def test_protected_business_field_refused(self):
        bad = N.Rule("bad", "json", "j", ("status",), "high", paths=("**.status",))
        N.RULES["bad"] = bad
        try:
            with self.assertRaises(N.RuleError):
                N.document({"status": "active"}, ["bad"])
        finally:
            del N.RULES["bad"]

    def test_tmp_paths_positive_and_negative(self):
        s, n = N.text("wrote /tmp/tmpab12cd34/x\n", ["tmp-paths"])
        self.assertEqual((s, n["tmp-paths"]), ("wrote <tmpdir>/x\n", 1))
        s, n = N.text("wrote /tmp/data/x\n", ["tmp-paths"])
        self.assertEqual(n["tmp-paths"], 0)

    def test_no_implicit_normalization(self):
        self.assertEqual(N.text("a\n\n", ["tmp-paths"])[0], "a\n\n")
        self.assertEqual(N.text("a  \n\n", ["trailing-whitespace"])[0], "a\n")

    def test_unittest_timing_keeps_test_count(self):
        a = N.text("Ran 4 tests in 0.4s\n", ["unittest-timing"])[0]
        b = N.text("Ran 5 tests in 0.4s\n", ["unittest-timing"])[0]
        self.assertIn("Ran 4 tests", a)
        self.assertNotEqual(a, b)

    def test_workdir_prefix_only(self):
        s, n = N.text("/w/ref/u/fhir/x.py and /opt/upstream/fhir/x.py\n", ["workdir-paths"], ["/w/ref/u", "/opt/upstream"])
        self.assertEqual(s, "<checkout>/fhir/x.py and <checkout>/fhir/x.py\n")
        self.assertEqual(n["workdir-paths"], 2)

    def test_fhir_meta_operational_positive_and_negative(self):
        a = {"resourceType": "Patient", "id": "p", "meta": {"versionId": "1", "lastUpdated": "t1", "profile": ["P"]}}
        b = {"resourceType": "Patient", "id": "p", "meta": {"versionId": "9", "lastUpdated": "t2", "profile": ["P"]}}
        na, nb = (N.document(x, ["fhir-meta-operational"])[0] for x in (a, b))
        self.assertEqual(na, nb)
        self.assertEqual(na["meta"], {"profile": ["P"]})
        c = {**b, "meta": {"versionId": "9", "lastUpdated": "t2", "profile": ["Q"]}}
        self.assertNotEqual(na, N.document(c, ["fhir-meta-operational"])[0])

    def test_generated_at_any_depth_only_that_key(self):
        d, n = N.document({"generated_at": 1, "x": {"generated_at": 2, "passed": 3}}, ["generated-at"])
        self.assertEqual(d, {"x": {"passed": 3}})
        self.assertEqual(n["generated-at"], 2)

    def test_tree_rule_removes_only_its_path(self):
        out, n = N.tree({"missing": [".dockerignore", "fhir/x.py"], "extra": [], "changed": []}, ["build-context-metadata"])
        self.assertEqual(out["missing"], ["fhir/x.py"])
        self.assertEqual(n["build-context-metadata"], 1)
        out, _ = N.tree({"missing": ["sub/.dockerignore"], "extra": [], "changed": []}, ["build-context-metadata"])
        self.assertEqual(out["missing"], ["sub/.dockerignore"])

    def test_normalization_does_not_mutate_input(self):
        src = {"meta": {"versionId": "1"}}
        N.document(src, ["fhir-meta-operational"])
        self.assertEqual(src, {"meta": {"versionId": "1"}})


class Comparators(unittest.TestCase):
    def test_binary_vs_semantic(self):
        self.assertFalse(C.binary(b'{"a":1,"b":2}', b'{"b":2,"a":1}')["equal"])
        self.assertTrue(C.json_semantic({"a": 1, "b": 2}, {"b": 2, "a": 1})["equal"])

    def test_json_semantic_types_and_order(self):
        self.assertFalse(C.json_semantic({"a": 1}, {"a": 1.0})["equal"])
        self.assertFalse(C.json_semantic({"a": [1, 2]}, {"a": [2, 1]})["equal"])
        self.assertFalse(C.json_semantic({"a": None}, {})["equal"])

    def test_multiset_counts_duplicates(self):
        r = C.records_multiset([b'{"a":1}', b'{"a":1}'], [b'{"a":1}'])
        self.assertFalse(r["equal"])
        self.assertEqual(r["details"]["duplicates_reference"], 1)

    def test_multiset_unreadable(self):
        with self.assertRaises(C.Unreadable):
            C.records_multiset([b"{bad"], [b"{}"])

    def test_tables_schema_details(self):
        ref = {"columns": [{"name": "a", "type": "INT", "nullable": False}, {"name": "b", "type": "INT"}], "rows": []}
        cand = {"columns": [{"name": "a", "type": "BIGINT", "nullable": True}], "rows": []}
        d = C.tables(ref, cand)["details"]["schema"]
        self.assertEqual(d["missing_columns"], ["b"])
        self.assertEqual(d["type_changes"], ["a"])
        self.assertEqual(d["nullability_changes"], ["a"])

    def test_tables_key_duplicates(self):
        ref = {"columns": [{"name": "k", "type": "INT"}, {"name": "v", "type": "INT"}], "rows": [{"k": 1, "v": 1}, {"k": 2, "v": 2}]}
        cand = {"columns": ref["columns"], "rows": [{"k": 1, "v": 1}, {"k": 1, "v": 2}]}
        r = C.tables(ref, cand, key=["k"])
        self.assertFalse(r["equal"])
        self.assertEqual(r["details"]["key"]["duplicate_keys_candidate"], 1)

    def test_referential(self):
        self.assertTrue(C.referential([{"p": 1}], "p", [{"id": 1}], "id")["equal"])
        self.assertEqual(C.referential([{"p": 2}], "p", [{"id": 1}], "id")["details"]["orphans"], 1)

    def test_aggregates_exact_by_default(self):
        self.assertFalse(C.aggregates({"x": 1.0}, {"x": 1.0000001})["equal"])
        self.assertTrue(C.aggregates({"x": 1.0}, {"x": 1.05}, tolerance={"x": {"abs": 0.1, "why": "documented"}})["equal"])

    def test_dbt_results_ignore_timing_but_not_status(self):
        a = {"results": [{"unique_id": "t", "status": "pass", "failures": 0, "execution_time": 1}]}
        b = {"results": [{"unique_id": "t", "status": "pass", "failures": 0, "execution_time": 9}]}
        self.assertTrue(C.dbt_results(a, b)["equal"])
        b["results"][0]["failures"] = 1
        self.assertFalse(C.dbt_results(a, b)["equal"])
        with self.assertRaises(C.Unreadable):
            C.dbt_results({"x": 1}, b)

    def test_fhir_requires_resource_type(self):
        with self.assertRaises(C.Unreadable):
            C.fhir_resources([b'{"id":"x"}'], [b'{"id":"x"}'])

    def test_validation_summary(self):
        self.assertFalse(C.validation_summary({"carin": {"errors": 0}}, {"carin": {"errors": 1}})["equal"])

    def test_api_checks_status_kind(self):
        r = C.api_checks([{"check": "c", "status": 200, "outcome": "ok"}], [{"check": "c", "status": 401, "outcome": "ok"}])
        self.assertEqual(r["details"]["differences"][0]["kind"], "http_status")

    def test_authorization_widening_flagged(self):
        r = C.authorization({"k": "deny"}, {"k": "allow"})
        self.assertEqual(r["details"]["widened"], ["k"])

    def test_logs_outcomes(self):
        log = "ok   one\nok   two\n"
        self.assertTrue(C.logs_outcomes(log, log, 0, 0)["equal"])
        self.assertFalse(C.logs_outcomes(log, "ok   one\n", 0, 0)["equal"])
        with self.assertRaises(C.Unreadable):
            C.logs_outcomes("nothing\n", "nothing\n", 0, 0)

    def test_unittest_verbose_outcomes_by_name(self):
        log = "test_a (__main__.T.test_a) ... ok\ntest_b (__main__.T.test_b) ... ok\n\nRan 2 tests in 0.1s\n\nOK\n"
        o = C.check_outcomes(log)
        self.assertEqual(o["outcomes"][("ok", "__main__.T.test_b")], 1)
        self.assertFalse(C.logs_outcomes(log, log.replace("test_b (__main__.T.test_b) ... ok", "test_b (__main__.T.test_b) ... FAIL"), 0, 0)["equal"])
        renamed = log.replace("test_b (__main__.T.test_b)", "test_c (__main__.T.test_c)")
        self.assertFalse(C.logs_outcomes(log, renamed, 0, 0)["equal"])

    def test_normalized_text(self):
        self.assertTrue(C.normalized_text("a\nb\n", "a\nb\n", 0, 0)["equal"])
        self.assertFalse(C.normalized_text("a\nb\n", "a\nc\n", 0, 0)["equal"])
        with self.assertRaises(C.Unreadable):
            C.normalized_text("", "", 0, 0)


class Contract(unittest.TestCase):
    def rec(self, cases):
        return {"schema": K.SCHEMA, "run": {}, "baseline": {}, "candidate": {}, "seeds": {}, "dataset": {"class": "synthetic_fixture"},
                "configuration": {}, "versions": {}, "cases": cases, "verdict": S.aggregate(cases), "provenance": {}, "limitations": []}

    def test_valid(self):
        self.assertEqual(K.validate(self.rec([case("a", S.EQUIVALENT), case("b", S.BLOCKED, gate="HAPI")])), [])

    def test_rules(self):
        errs = K.validate(self.rec([case("a", S.EQUIVALENT, evidence="none")]))
        self.assertTrue(any("without evidence" in e for e in errs))
        c = case("b", S.BLOCKED)
        del c["gate"]
        self.assertTrue(any("without a gate" in e for e in K.validate(self.rec([c]))))
        self.assertTrue(any("performance" in e for e in K.validate(self.rec([case("p", S.EQUIVALENT, dim="E")]))))
        self.assertTrue(any("duplicate" in e for e in K.validate(self.rec([case("a", S.EQUIVALENT), case("a", S.EQUIVALENT)]))))

    def test_verdict_must_match(self):
        r = self.rec([case("a", S.DIVERGENT)])
        r["verdict"] = S.aggregate([case("a", S.EQUIVALENT)])
        self.assertIn("verdict does not match the cases", K.validate(r))

    def test_missing_fields(self):
        self.assertTrue(K.validate({"schema": K.SCHEMA}))


class Provenance(unittest.TestCase):
    def test_pin_matches_lock(self):
        p = P.pinned()
        self.assertEqual((p["version"], p["commit"]), ("v3.10.0", "659ffa0de138ac3d9293a1387317a6646c96acaa"))

    def test_wrong_baseline_refused(self):
        p = P.pinned()
        with self.assertRaises(P.BaselineMismatch):
            P.check_baseline({**p, "commit": "0" * 40})
        with self.assertRaises(P.BaselineMismatch):
            P.check_baseline({**p, "version": "main"})
        self.assertEqual(P.check_baseline(p)["commit"], p["commit"])

    def test_artifact_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.json"
            f.write_text("{}")
            good = P.sha256_file(f)
            self.assertEqual(P.verify_artifact(f, good), good)
            with self.assertRaises(P.IntegrityError):
                P.verify_artifact(f, "0" * 64)

    def test_tree_listing_excludes_generated_data(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            (r / "fhir").mkdir()
            (r / "fhir" / "x.py").write_text("x")
            (r / "data").mkdir()
            (r / "data" / "out.json").write_text("{}")
            (r / ".upstream-sha").write_text("abc")
            self.assertEqual(list(P.tree_listing(r)), ["fhir/x.py"])

    def test_in_image_listing_code_matches_host(self):
        with tempfile.TemporaryDirectory() as d:
            r = Path(d)
            (r / "a").mkdir()
            (r / "a" / "f.txt").write_text("1")
            (r / "g.txt").write_text("2")
            out = subprocess.run([sys.executable, "-c", P.TREE_LISTING_PY, d], capture_output=True, text=True, check=True).stdout
            self.assertEqual(json.loads(out), P.tree_listing(r))


class FakeCli:
    """Records docker commands; simulates `docker ps` with the containers it ran."""

    def __init__(self, rc=0, stdout="", stderr="", raise_timeout=False):
        self.calls, self.rc, self.stdout, self.stderr, self.raise_timeout = [], rc, stdout, stderr, raise_timeout
        self.alive = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "\n".join(self.alive), "")
        if cmd[:3] == ["docker", "rm", "-f"]:
            self.alive = [n for n in self.alive if n != cmd[3]]
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["docker", "run"]:
            if self.raise_timeout:
                raise subprocess.TimeoutExpired(cmd, 1)
            return subprocess.CompletedProcess(cmd, self.rc, self.stdout, self.stderr)
        return subprocess.CompletedProcess(cmd, 0, "sha256:x", "")


from tools.security.gate.sg5_preexec import ApprovedImage  # noqa: E402

APPROVED = ApprovedImage("sha256:" + "0" * 64, "linux/amd64", "sha256:" + "1" * 64, "auth-" + "0" * 32)


def fake_gate(image, purpose):
    """Test double for the SG5 gate (A-24a-R3, A24A-SIGN.1): returns an approved ID and platform; the real gate blocks today."""
    return APPROVED


class Isolation(unittest.TestCase):
    def test_container_flags(self):
        cli = FakeCli(stdout="ok   x\n")
        d = X.Docker("eqtest", cli=cli, gate=fake_gate)
        r = d.run("pdrgcp/pipeline:0.3.0-local", "c-one", ["fhir/x.py"], Path("/w/data"), 10)
        cmd = cli.calls[0]
        self.assertEqual(r["kind"], "completed")
        for flag in (["--network", "none"], ["--cap-drop", "ALL"], ["--label", "pdr.equivalence.run=eqtest"], ["--name", "pdreq-eqtest-c-one"]):
            i = cmd.index(flag[0])
            self.assertEqual(cmd[i:i + 2], flag)
        self.assertIn("--rm", cmd)
        self.assertIn("--pull=never", cmd)  # A-24a-R3: the approved ID, never a pull or a tag
        self.assertIn(APPROVED, cmd)
        self.assertEqual(cmd[cmd.index("--platform"):cmd.index("--platform") + 2], ["--platform", "linux/amd64"])  # R2
        self.assertNotIn("pdrgcp/pipeline:0.3.0-local", cmd)
        env = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-e"]
        self.assertEqual(env, ["PYTHONHASHSEED=0"])
        self.assertFalse(any("GOOGLE" in x or "gcloud" in x or ".config" in x for x in cmd))
        vols = [cmd[i + 1] for i, x in enumerate(cmd) if x == "-v"]
        self.assertEqual(vols, ["/w/data:/opt/upstream/data"])

    def test_blocked_images_refused(self):
        d = X.Docker("eqtest", cli=FakeCli(), gate=fake_gate)
        for img in ("pdrgcp/generator:0.3.0-local", "pdrgcp/hapi-derived:rc2", "hapiproject/hapi:v8.12.0-2"):
            with self.assertRaises(X.Refused):
                d.run(img, "c", ["x"], Path("/w"), 1)

    def test_default_gate_blocks_without_approval(self):
        cli = FakeCli()
        d = X.Docker("eqtest", cli=cli)  # the real gate: approvals are disabled, nothing starts
        with self.assertRaises(RuntimeError):
            d.run("pdrgcp/pipeline:0.3.0-local", "c", ["x"], Path("/w"), 1)
        self.assertFalse([c for c in cli.calls if c[:2] == ["docker", "run"]])

    def test_bad_run_id_refused(self):
        with self.assertRaises(X.Refused):
            X.Docker("Bad Name;rm")

    def test_infrastructure_failures_are_not_completed(self):
        d = X.Docker("eqtest", cli=FakeCli(rc=125, stderr="Unable to find image"), gate=fake_gate)
        self.assertEqual(d.run("img", "c", ["x"], Path("/w"), 1)["kind"], "infrastructure")
        d = X.Docker("eqtest", cli=FakeCli(raise_timeout=True), gate=fake_gate)
        self.assertEqual(d.run("img", "c", ["x"], Path("/w"), 1)["kind"], "infrastructure")

    def test_cleanup_only_own_containers(self):
        cli = FakeCli()
        cli.alive = ["pdreq-eqtest-c1", "someone-else", "pdreq-other-c1"]
        d = X.Docker("eqtest", cli=cli, gate=fake_gate)
        out = d.cleanup()
        self.assertEqual(out["removed"], ["pdreq-eqtest-c1"])
        removed = [c[3] for c in cli.calls if c[:3] == ["docker", "rm", "-f"]]
        self.assertEqual(removed, ["pdreq-eqtest-c1"])
        self.assertFalse(any("prune" in c for call in cli.calls for c in call))

    def test_no_prune_or_global_cleanup_in_code(self):
        src = (ROOT / "tools/equivalence/execute.py").read_text() + (ROOT / "tools/equivalence/run.py").read_text()
        for bad in ('"prune"', '"system"', '"volume"', '"network"', '"rmi"', '"image", "rm"'):
            self.assertNotIn(bad, src)

    def test_reference_runs_without_cloud_environment(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = "/nonexistent"
            try:
                r = X.run_reference(Path(d), sys.executable, ["-c", "import os,json;print(json.dumps(sorted(os.environ)))"], 30)
            finally:
                del os.environ["GOOGLE_APPLICATION_CREDENTIALS"]
            self.assertEqual(r["kind"], "completed")
            self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", json.loads(r["stdout"]))

    def test_reference_timeout_is_infrastructure(self):
        with tempfile.TemporaryDirectory() as d:
            r = X.run_reference(Path(d), sys.executable, ["-c", "import time;time.sleep(5)"], 0.5)
            self.assertEqual(r["kind"], "infrastructure")

    def test_local_cleanup_of_read_only_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src"
            (src / "s").mkdir(parents=True)
            (src / "s" / "t.json").write_text("{}")
            for p in (src / "s" / "t.json", src / "s", src):
                os.chmod(p, 0o555 if p.is_dir() else 0o444)
            dst = X.owned_dir(Path(d), "c", seed_from=src)
            self.assertTrue((dst / "src" / "s" / "t.json").is_file())
            os.chmod(dst, 0o555)
            X.remove_owned(dst)
            self.assertFalse(dst.exists())
            for p in (src, src / "s"):
                os.chmod(p, 0o755)


class Judge(unittest.TestCase):
    base = {"id": "C-X", "title": "x", "dimension": "C"}

    def test_infrastructure_failure_is_inconclusive_not_divergent(self):
        c = R.judge({"kind": "completed", "exit": 0}, {"kind": "infrastructure", "error": "timeout"},
                    lambda: {"equal": False}, self.base, "c", "k", [])
        self.assertEqual(c["state"], S.INCONCLUSIVE)

    def test_unreadable_is_inconclusive(self):
        def bad():
            raise C.Unreadable("x")
        c = R.judge({"kind": "completed"}, {"kind": "completed"}, bad, self.base, "c", "k", [])
        self.assertEqual(c["state"], S.INCONCLUSIVE)

    def test_divergent_and_equivalent(self):
        done = {"kind": "completed"}
        self.assertEqual(R.judge(done, done, lambda: {"equal": False}, self.base, "c", "k", [])["state"], S.DIVERGENT)
        self.assertEqual(R.judge(done, done, lambda: {"equal": True}, self.base, "c", "k", [])["state"], S.EQUIVALENT)

    def test_tree_compare_reports_raw_difference(self):
        r = R.tree_compare({"a": "1", ".dockerignore": "2"}, {"a": "1"}, R.TREE_RULES)
        self.assertTrue(r["equal"])
        self.assertFalse(r["details"]["binary_equal"])
        self.assertEqual(r["details"]["raw_difference"]["missing"], [".dockerignore"])
        self.assertFalse(R.tree_compare({"a": "1"}, {"a": "2"}, R.TREE_RULES)["equal"])

    def test_inventory_cases_keep_every_unmeasured_row(self):
        inv = json.loads(R.INVENTORY.read_text())
        cases = R.inventory_cases()
        self.assertEqual(len(cases), sum(1 for r in inv["rows"] if r["state"] != "measured_in_0.5-01"))
        self.assertTrue(all(c["state"] != S.EQUIVALENT for c in cases))
        x12 = [c for c in cases if c["inventory"] == "INV-29"][0]
        self.assertEqual(x12["state"], S.NOT_APPLICABLE)

    def test_measured_specs_reference_inventory_rows(self):
        rows = {r["id"]: r for r in json.loads(R.INVENTORY.read_text())["rows"]}
        for spec in R.MEASURED:
            self.assertEqual(rows[spec["inv"]]["state"], "measured_in_0.5-01", spec["id"])

    def test_synthea_retro_is_retrospective_and_scoped(self):
        c = R.synthea_retro_case()
        self.assertEqual(c["evidence"], "retrospective")
        self.assertIn("NOT a new run", c["scope"])


class Inventory(unittest.TestCase):
    def test_rows_complete(self):
        inv = json.loads(R.INVENTORY.read_text())
        need = ("id", "area", "functionality", "reference", "candidate", "comparator", "criterion", "dimension", "dependency", "reuse", "state")
        ids = set()
        for r in inv["rows"]:
            for k in need:
                self.assertIn(k, r, r["id"])
            self.assertIn(r["reuse"], inv["reuse_classes"])
            self.assertIn(r["dimension"], S.DIMENSIONS)
            self.assertNotIn(r["id"], ids)
            ids.add(r["id"])
            if r["state"] == "blocked":
                self.assertTrue(r.get("gate"), r["id"])
            if r["state"] in ("not_executed", "not_applicable"):
                self.assertTrue(r.get("reason"), r["id"])
        self.assertEqual(inv["baseline"]["commit"], P.pinned()["commit"])

    def test_brief_areas_covered(self):
        areas = " ".join(r["area"] + " " + r["functionality"] for r in json.loads(R.INVENTORY.read_text())["rows"]).lower()
        for k in ("wal2json", "cdc", "ducklake", "dbt", "splink", "synthea", "hapi", "sql on fhir", "carin", "pdex", "provider access",
                  "payer-to-payer", "crd", "dtr", "pas", "smart", "security", "validation", "incremental", "dedup", "recovery",
                  "idempoten", "x12 278"):
            self.assertIn(k, areas, k)

    def test_no_row_claims_equivalence(self):
        for r in json.loads(R.INVENTORY.read_text())["rows"]:
            self.assertNotIn(r["state"], ("equivalent", "EQUIVALENT"))


class Adversarial(unittest.TestCase):
    def test_every_scenario_reaches_expected_state(self):
        res = A.run_all()
        bad = [(r["id"], r["expected"], r["state"]) for r in res["results"] if not r["ok"]]
        self.assertEqual(bad, [])
        self.assertTrue(all(r["evidence"] == "simulated" for r in res["results"]))

    def test_brief_scenarios_present(self):
        titles = " ".join(s["title"] for s in A.scenarios()).lower()
        for k in ("missing record", "extra record", "duplicate", "changed value", "changed type", "required field", "schema",
                  "aggregate", "fhir", "authorization", "incomplete", "corrupted", "provenance", "baseline", "excessive normalization",
                  "false equivalence", "execution failure", "order", "metadata"):
            self.assertIn(k, titles, k)

    def test_legitimate_differences_stay_equivalent(self):
        for r in A.run_all()["results"]:
            if r["legitimate_difference"]:
                self.assertEqual(r["state"], S.EQUIVALENT, r["id"])

    def test_excessive_rule_removed_after_scenario(self):
        A.run_all()
        self.assertNotIn("hide-amounts", N.RULES)


class Determinism(unittest.TestCase):
    def test_adversarial_digest_stable(self):
        self.assertEqual(A.run_all()["digest"], A.run_all()["digest"])

    def test_record_and_cec_deterministic_and_valid(self):
        from eef.core import contract
        cases = [R.synthea_retro_case(), *R.inventory_cases()]
        meta = {"run": {"id": "eqdet", "harness_version": R.VERSION, "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T00:10:00Z"},
                        "cleanup": {"left_after": []}},
                "baseline": P.pinned(), "candidate": {}, "configuration": {}, "versions": {}, "dependencies": {}, "provenance": {}, "limitations": ["l"]}
        r1, r2 = R.build_record(cases, meta), R.build_record(cases, meta)
        self.assertEqual(json.dumps(r1, sort_keys=True), json.dumps(r2, sort_keys=True))
        cec = R.to_cec(r1, "abcdef1")
        self.assertEqual(contract.validate(cec), [])
        self.assertEqual(r1["verdict"]["state"], S.INCONCLUSIVE)


class Published(unittest.TestCase):
    """The committed evidence of the local run (docs/evidence/equivalence-0.5-01)."""
    D = ROOT / "docs/evidence/equivalence-0.5-01"

    def setUp(self):
        if not self.D.is_dir():
            self.skipTest("no published run")

    def test_record_valid_and_verdict_consistent(self):
        rec = json.loads((self.D / "run-record.json").read_text())
        self.assertEqual(K.validate(rec), [])
        self.assertEqual(rec["baseline"]["commit"], P.pinned()["commit"])
        self.assertNotEqual(rec["verdict"]["state"], S.EQUIVALENT)  # blocks are kept

    def test_cec_valid(self):
        from eef.core import contract
        self.assertEqual(contract.validate(json.loads((self.D / "cec.json").read_text())), [])

    def test_manifest_lists_report(self):
        man = json.loads((self.D / "report" / "MANIFEST.json").read_text())
        names = {e["path"] for e in man["entries"]}
        self.assertIn("cec.json", names)


@unittest.skipUnless(os.environ.get("PDR_EQ_INTEGRATION") == "1" and shutil.which("docker"), "opt-in local integration run")
class Integration(unittest.TestCase):
    """Needs `python3 tools/equivalence/reference_env.py all` (root: $PDR_EQ_ROOT or ~/.cache/pdr-equivalence) and the
    candidate image; PDR_EQ_REFERENCE_PYTHON adds the host-venv control run."""

    def _run(self, extra):
        with tempfile.TemporaryDirectory() as d:
            rc = R.main(["--candidate-image", os.environ.get("PDR_EQ_CANDIDATE_IMAGE", "pdrgcp/pipeline:0.3.0-local"),
                         "--work", d, "--out", str(Path(d) / "out"), "--run-id", "eqintegration", *extra])
            self.assertEqual(rc, 0)
            rec = json.loads((Path(d) / "out" / "run-record.json").read_text())
            self.assertEqual(rec["verdict"]["counts"]["divergent"], 0)
            return rec

    def test_reference_image_run(self):
        rec = self._run([])
        self.assertEqual(rec["versions"]["reference_python"], rec["versions"]["candidate_python"])

    @unittest.skipUnless(os.environ.get("PDR_EQ_REFERENCE_PYTHON"), "no host venv control")
    def test_host_venv_control_run(self):
        self._run(["--reference-python", os.environ["PDR_EQ_REFERENCE_PYTHON"]])


if __name__ == "__main__":
    unittest.main()

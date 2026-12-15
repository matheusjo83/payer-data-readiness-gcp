"""0.5-02: reference environment, row normalization, extractor, pipeline campaign, matrix and
CDC/lakehouse adversarial controls (doc 42). Offline: Docker is replaced by a fake client;
the opt-in integration tests need a prepared reference environment and Docker."""

from __future__ import annotations

import datetime as dt
import decimal
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.equivalence import adversarial_cdc as AC  # noqa: E402
from tools.equivalence import compare as C  # noqa: E402
from tools.equivalence import execute as X  # noqa: E402
from tools.equivalence import extract as E  # noqa: E402
from tools.equivalence import matrix as M  # noqa: E402
from tools.equivalence import normalize as N  # noqa: E402
from tools.equivalence import pipeline as PL  # noqa: E402
from tools.equivalence import reference_env as RE  # noqa: E402
from tools.equivalence import states as S  # noqa: E402

FIELDS = ["id", "component", "functionality", "dimension", "baseline", "candidate", "execution_environment", "dataset", "reference_artifact",
          "candidate_artifact", "comparator", "criterion", "state", "evidence", "provenance", "limitation", "dependency", "unblock_gate"]



def FAKE_GATE(image, purpose):
    """Test double for SG5 (A-24a-R3, A24A-SIGN.1): an approved ID with its platform; the real gate blocks today."""
    from tools.security.gate.sg5_preexec import ApprovedImage
    return ApprovedImage("sha256:" + "0" * 64, "linux/amd64", "sha256:" + "1" * 64, "auth-" + "0" * 32)

class FakeCli:
    """Records docker calls; answers listing commands from a fixed world."""

    def __init__(self, containers=(), networks=(), fail=()):
        self.calls, self.containers, self.networks, self.fail = [], list(containers), list(networks), set(fail)

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        sub = argv[1]
        out, rc = "", 0
        if sub in self.fail:
            rc = 1
        elif sub == "ps":
            lab = next((a.split("=", 2)[1:] for a in argv if a.startswith("label=")), None)
            out = "\n".join(n for n, l in self.containers if lab is None or l == "=".join(lab))
        elif sub == "network" and argv[2] == "ls":
            lab = next((a.split("=", 2)[1:] for a in argv if a.startswith("label=")), None)
            out = "\n".join(n for n, l in self.networks if lab is None or l == "=".join(lab))
        elif sub == "rm":
            self.containers = [(n, l) for n, l in self.containers if n != argv[-1]]
        elif sub == "network" and argv[2] == "rm":
            self.networks = [(n, l) for n, l in self.networks if n != argv[-1]]
        return subprocess.CompletedProcess(argv, rc, out, "")


class ReferenceEnv(unittest.TestCase):
    def test_root_resolution(self):
        old = {k: os.environ.get(k) for k in ("PDR_EQ_ROOT", "XDG_CACHE_HOME")}
        try:
            os.environ["PDR_EQ_ROOT"] = "/x/root"
            self.assertEqual(RE.default_root(), Path("/x/root"))
            del os.environ["PDR_EQ_ROOT"]
            os.environ["XDG_CACHE_HOME"] = "/x/cache"
            self.assertEqual(RE.default_root(), Path("/x/cache/pdr-equivalence"))
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    def test_lock_is_hashed_and_matches_upstream_pins(self):
        text = RE.LOCK.read_text()
        pkgs = RE.lock_packages()
        self.assertEqual(len(pkgs), 68)
        self.assertEqual(text.count("--hash=sha256:"), 68)
        self.assertEqual(pkgs["duckdb"], "1.5.6")
        self.assertEqual(pkgs["splink"], "5.0.0")

    def test_freeze_parsing_normalizes_names(self):
        self.assertEqual(RE.freeze_packages("Foo_Bar==1.0\n# c\nbaz.qux==2\n"), {"foo-bar": "1.0", "baz-qux": "2"})

    def test_clone_url_accepts_slug_or_url(self):
        self.assertEqual(RE._clone_url("owner/repo"), "https://github.com/owner/repo.git")
        self.assertEqual(RE._clone_url("https://github.com/owner/repo"), "https://github.com/owner/repo.git")

    def test_dockerfile_pins_upstream_base_and_hashes(self):
        df = RE.DOCKERFILE.read_text()
        lock = json.loads((ROOT / "upstream.lock").read_text())
        self.assertIn("--require-hashes", df)
        self.assertIn("USER 10001", df)
        self.assertIn("python:3.12-slim@sha256:5b5fe805", df)
        self.assertIn("5b5fe805", json.dumps(lock))

    def test_extension_digest_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            ext = Path(d) / "duckdb-extensions" / RE.DUCKDB_VERSION / "linux_amd64"
            ext.mkdir(parents=True)
            for n in RE.EXTENSIONS:
                (ext / n).write_bytes(b"not the extension")
            with self.assertRaises(RE.EnvError):
                RE.verify_extensions(Path(d))

    def test_missing_upstream_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Exception):
            RE.verify_upstream(Path(d) / "absent")


class RowRules(unittest.TestCase):
    T = {"columns": [{"name": "mbr_id", "type": "VARCHAR"}, {"name": "_op", "type": "VARCHAR"}, {"name": "_seq", "type": "INTEGER"},
                     {"name": "_lsn", "type": "BIGINT"}, {"name": "_loaded_at", "type": "TIMESTAMP"}, {"name": "_run_id", "type": "VARCHAR"},
                     {"name": "_commit_ts", "type": "TIMESTAMP"}],
         "rows": [{"mbr_id": "M1", "_op": "S", "_seq": 0, "_lsn": 500, "_loaded_at": "a", "_run_id": "r", "_commit_ts": "t"},
                  {"mbr_id": "M1", "_op": "U", "_seq": 0, "_lsn": 900, "_loaded_at": "b", "_run_id": "r", "_commit_ts": "u"}]}
    ALL = ["load-operational-columns", "lsn-ordinal", "operational-tables"]

    def test_rules_are_declared_and_never_touch_protected_fields(self):
        rules = {r.id: r for r in N.check_rules(self.ALL)}
        self.assertEqual(set(rules), set(self.ALL))
        for r in rules.values():
            self.assertEqual(r.scope, "rows")
            self.assertTrue(r.justification and r.risk)
            self.assertFalse({p for p in r.paths} & N.PROTECTED)

    def test_operational_columns_dropped_business_and_order_columns_kept(self):
        t, n = N.table_rows("bronze.legacy_mbr_mstr_changes", self.T, self.ALL, N.lsn_ranks({"x": self.T}))
        names = [c["name"] for c in t["columns"]]
        self.assertEqual(names, ["mbr_id", "_op", "_seq", "_lsn"])
        self.assertEqual([r["_lsn"] for r in t["rows"]], [0, 1])
        self.assertEqual(n["load-operational-columns"], 6)

    def test_lsn_ranking_is_global_across_tables(self):
        other = {"columns": [{"name": "_snapshot_lsn", "type": "BIGINT"}], "rows": [{"_snapshot_lsn": 700}]}
        ranks = N.lsn_ranks({"a": self.T, "b": other})
        self.assertEqual(ranks, {500: 0, 700: 1, 900: 2})

    def test_lsn_beyond_2_53_is_ranked_numerically(self):
        big = {"columns": [{"name": "_lsn", "type": "BIGINT"}], "rows": [{"_lsn": {"int": str(2**60)}}, {"_lsn": 3}]}
        ranks = N.lsn_ranks({"a": big})
        self.assertEqual(ranks, {3: 0, 2**60: 1})
        t, _ = N.table_rows("bronze.x", big, ["lsn-ordinal"], ranks)
        self.assertEqual([r["_lsn"] for r in t["rows"]], [1, 0])

    def test_lsn_ordinal_needs_the_side_ranking(self):
        with self.assertRaises(N.RuleError):
            N.table_rows("bronze.x", self.T, ["lsn-ordinal"], None)

    def test_operational_table_is_count_only(self):
        t, n = N.table_rows("bronze._load_log", self.T, self.ALL, {})
        self.assertEqual(t["rows"], [])
        self.assertEqual(t["row_count_only"], 2)
        t2, _ = N.table_rows("silver.stg_legacy__members", {"columns": [{"name": "a", "type": "INT"}], "rows": [{"a": 1}]}, self.ALL, {})
        self.assertNotIn("row_count_only", t2)

    def test_rule_absent_means_not_applied(self):
        t, _ = N.table_rows("bronze.x", self.T, [], None)
        self.assertEqual(t["rows"], self.T["rows"])


class Extractor(unittest.TestCase):
    def test_render_is_lossless_and_typed(self):
        self.assertEqual(E.render(0.1), {"float": "0.1"})
        self.assertEqual(E.render(decimal.Decimal("10.50")), {"decimal": "10.50"})
        self.assertNotEqual(E.render(decimal.Decimal("10.5")), E.render(decimal.Decimal("10.50")))
        self.assertEqual(E.render(dt.date(2026, 9, 28)), {"date": "2026-09-28"})
        self.assertNotEqual(E.render(dt.date(2026, 9, 28)), E.render("2026-09-28"))
        self.assertEqual(E.render(2**60), {"int": str(2**60)})
        self.assertEqual(E.render(b"\x00\xff"), {"bytes": "00ff"})
        self.assertEqual(E.render(uuid.UUID(int=1)), {"uuid": str(uuid.UUID(int=1))})
        self.assertIsNone(E.render(None))

    def test_write_table_header_counts_rows_and_sorts(self):
        with tempfile.TemporaryDirectory() as d:
            cols = [{"name": "a", "type": "INTEGER", "nullable": False}]
            E.write_table(Path(d), "legacy.t", cols, ["a"], [(2,), (1,)])
            lines = (Path(d) / "legacy.t.jsonl").read_text().splitlines()
            self.assertEqual(json.loads(lines[0])["rows"], 2)
            self.assertEqual([json.loads(x)["a"] for x in lines[1:]], [1, 2])
            self.assertEqual(M.read_jsonl(Path(d) / "legacy.t.jsonl")["primary_key"], ["a"])


class Campaign(unittest.TestCase):
    def test_steps_are_upstream_commands_with_fixed_parameters(self):
        argv = {n: " ".join(a) for n, a in PL.STEPS}
        self.assertIn("generate_legacy_data.py", argv["seed"])
        self.assertIn("--seed 42", argv["changes"])
        self.assertIn("--as-of 2026-09-28", argv["changes"])
        self.assertIn("--exclude source:fhir+ source:terminology+", argv["dbt_full"])
        self.assertIn("assert_cdc_current_state_matches_full", argv["dbt_incremental"])
        self.assertEqual([n for n, _ in PL.STEPS].index("replay") - 1, [n for n, _ in PL.STEPS].index("extract_synced"))
        self.assertFalse(any("load_fhir" in a or "load_terminology" in a for a in argv.values()))

    def test_run_id_and_names_are_constrained(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(X.Refused):
                PL.Campaign("Bad Id!", Path(d), Path(d), cli=FakeCli())
            c = PL.Campaign("eqt1", Path(d), Path(d), cli=FakeCli(), gate=FAKE_GATE)
            self.assertEqual(c.name("reference", "legacy"), "pdrm-eqt1-reference-legacy")

    def test_blocked_images_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            c = PL.Campaign("eqt1", Path(d), Path(d), cli=FakeCli(), gate=FAKE_GATE)
            for img in ("pdrgcp/generator:0.3.0-local", "hapiproject/hapi:v8.12.0-2", "pdrgcp/hapi-derived:rc2"):
                with self.assertRaises(X.Refused):
                    c.step("candidate", img, [], "seed", ["python", "x"], Path(d))
            with self.assertRaises(X.Refused):
                c.release_files("hapiproject/hapi:x", Path(d), "candidate")

    def test_step_isolation_flags_and_no_secret_in_log_tail(self):
        with tempfile.TemporaryDirectory() as d:
            cli = FakeCli()
            c = PL.Campaign("eqt1", Path(d), Path(d), cli=cli, gate=FAKE_GATE)
            rec = c.step("candidate", PL.CANDIDATE_IMAGE, ["-v", "/a:/b"], "seed", ["python", "x.py"], Path(d))
            argv = cli.calls[-1]
            for flag in ("--rm", "--cap-drop", "ALL", "no-new-privileges", "pdr.equivalence.run=eqt1", "pdrm-eqt1-candidate"):
                self.assertIn(flag, " ".join(argv))
            self.assertNotIn("host", argv[argv.index("--network") + 1])
            self.assertIn("--pull=never", argv)  # A-24a-R3: approved image ID only
            self.assertIn("sha256:" + "0" * 64, argv)
            self.assertNotIn(PL.CANDIDATE_IMAGE, argv)
            self.assertEqual(rec["kind"], "completed")

    def test_cleanup_removes_only_own_resources(self):
        with tempfile.TemporaryDirectory() as d:
            lab = "pdr.equivalence.run=eqt1"
            cli = FakeCli(containers=[("pdrm-eqt1-reference-legacy", lab), ("other-project-db", "x=y"), ("pdrm-eqt2-x", "pdr.equivalence.run=eqt2")],
                          networks=[("pdrm-eqt1-reference", lab), ("bridge", ""), ("pdrm-eqt2", "pdr.equivalence.run=eqt2")])
            c = PL.Campaign("eqt1", Path(d), Path(d), cli=cli, gate=FAKE_GATE)
            res = c.cleanup()
            self.assertEqual(res["removed"]["containers"], ["pdrm-eqt1-reference-legacy"])
            self.assertEqual(res["removed"]["networks"], ["pdrm-eqt1-reference"])
            self.assertEqual({n for n, _ in cli.containers}, {"other-project-db", "pdrm-eqt2-x"})
            self.assertEqual({n for n, _ in cli.networks}, {"bridge", "pdrm-eqt2"})
            self.assertFalse(any("prune" in " ".join(a) for a in cli.calls))

    def test_networks_are_internal(self):
        with tempfile.TemporaryDirectory() as d:
            cli = FakeCli(fail={"exec"})
            c = PL.Campaign("eqt1", Path(d), Path(d), cli=cli, gate=FAKE_GATE)
            with mock.patch.object(PL.time, "sleep", lambda s: None), self.assertRaises(RuntimeError):
                c.start_side("reference", Path(d))  # pg_isready never answers: the side fails, cleanup still finds its resources
            create = [a for a in cli.calls if a[1:3] == ["network", "create"]][0]
            self.assertIn("--internal", create)
            self.assertEqual(c.cleanup()["left"], {"containers": [], "networks": []})

    def test_harness_release_refuses_blocked_images(self):
        docker = X.Docker("eqt1", cli=FakeCli(), gate=FAKE_GATE)
        with self.assertRaises(X.Refused):
            docker.release("pdrgcp/generator:x", "rel", Path("/tmp"))


def _side(root: Path, tables: dict, phase="synced") -> M.Side:
    d = root / "extract" / phase
    d.mkdir(parents=True, exist_ok=True)
    for name, (cols, rows, pk) in tables.items():
        with open(d / f"{name}.jsonl", "w") as fh:
            fh.write(json.dumps({"table": name, "columns": cols, "primary_key": pk, "rows": len(rows)}) + "\n")
            for r in rows:
                fh.write(json.dumps(r) + "\n")
    return M.Side(root)


class Matrix(unittest.TestCase):
    COLS = [{"name": "k", "type": "INTEGER", "nullable": False}, {"name": "v", "type": "VARCHAR", "nullable": True}]

    def test_legacy_tables_compared_by_primary_key_without_rules(self):
        with tempfile.TemporaryDirectory() as d:
            a = _side(Path(d) / "a", {"legacy.t": (self.COLS, [{"k": 1, "v": "x"}], ["k"])})
            b = _side(Path(d) / "b", {"legacy.t": (self.COLS, [{"k": 1, "v": "y"}], ["k"])})
            r = M.compare_table("legacy.t", a, b, "synced")
            self.assertFalse(r["equal"])
            self.assertEqual(r["normalization"]["rules"], [])
            self.assertIn("key", r)

    def test_missing_table_on_one_side_diverges_and_on_both_is_unreadable(self):
        with tempfile.TemporaryDirectory() as d:
            a = _side(Path(d) / "a", {"gold.t": (self.COLS, [], [])})
            b = _side(Path(d) / "b", {})
            self.assertEqual(M.compare_table("gold.t", a, b, "synced")["missing_on"], "candidate")
            with self.assertRaises(C.Unreadable):
                M.compare_table("gold.none", a, b, "synced")

    def test_empty_tables_are_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            a = _side(Path(d) / "a", {"gold.t": (self.COLS, [], [])})
            b = _side(Path(d) / "b", {"gold.t": (self.COLS, [], [])})
            self.assertTrue(M.compare_table("gold.t", a, b, "synced")["empty_both"])

    def test_row_state_precedence(self):
        st = lambda *s: M.row_state([{"state": x} for x in s])
        self.assertEqual(st(S.EQUIVALENT, S.BLOCKED), S.BLOCKED)
        self.assertEqual(st(S.EQUIVALENT, S.DIVERGENT, S.BLOCKED), S.DIVERGENT)
        self.assertEqual(st(S.EQUIVALENT, S.NOT_APPLICABLE), S.EQUIVALENT)
        self.assertEqual(st(S.NOT_APPLICABLE), S.NOT_APPLICABLE)
        self.assertEqual(st(S.EQUIVALENT, S.INCONCLUSIVE), S.INCONCLUSIVE)
        self.assertEqual(st(), S.NOT_EXECUTED)

    def test_steps_case(self):
        ok = {"steps": [{"side": s, "step": "seed", "kind": "completed", "exit": 0} for s in ("reference", "candidate")]}
        self.assertEqual(M.steps_case(ok)["state"], S.EQUIVALENT)
        bad = {"steps": [{"side": "reference", "step": "seed", "kind": "completed", "exit": 0},
                         {"side": "candidate", "step": "seed", "kind": "completed", "exit": 1}]}
        self.assertEqual(M.steps_case(bad)["state"], S.DIVERGENT)
        self.assertEqual(M.steps_case({"steps": [], "interrupted": {"signal": 15}})["state"], S.INCONCLUSIVE)

    def test_spec_has_30_rows_and_18_fields(self):
        spec = json.loads(M.SPEC.read_text())
        self.assertEqual(spec["fields"], FIELDS)
        self.assertEqual(len(spec["rows"]), 30)
        inv = [r["id"] for r in json.loads((ROOT / "tools/equivalence/inventory.json").read_text())["rows"]]
        self.assertEqual([r["id"] for r in spec["rows"]], inv)
        for r in spec["rows"]:
            self.assertTrue(set(FIELDS) - {"state", "evidence"} <= set(r), r["id"])
            for s in r["subresults"]:
                self.assertIn("scope", s)
                self.assertTrue(s.get("cases") or s.get("state") in S.STATES, (r["id"], s))
                if s.get("state") == S.BLOCKED:
                    self.assertTrue(s.get("gate"), (r["id"], s))

    def test_matrix_without_runs_has_no_equivalent_cloud_bound_row(self):
        rows = M.build_matrix(json.loads(M.SPEC.read_text()), {})
        self.assertEqual(len(rows), 30)
        by = {r["id"]: r for r in rows}
        self.assertEqual(by["INV-29"]["state"], S.NOT_APPLICABLE)
        self.assertEqual(by["INV-16"]["state"], S.NOT_APPLICABLE)
        self.assertEqual(by["INV-01"]["state"], S.BLOCKED)
        self.assertNotEqual(M.matrix_verdict(rows)["state"], S.EQUIVALENT)
        for r in rows:
            self.assertTrue(set(FIELDS) <= set(r), r["id"])

    def test_matrix_with_all_cases_equivalent_still_not_globally_equivalent(self):
        spec = json.loads(M.SPEC.read_text())
        ids = {c for r in spec["rows"] for s in r["subresults"] for c in s.get("cases", [])}
        rows = M.build_matrix(spec, {i: [{"id": i, "state": S.EQUIVALENT, "evidence": "measured"}] for i in ids})
        by = {r["id"]: r for r in rows}
        self.assertEqual(by["INV-26"]["state"], S.EQUIVALENT)
        self.assertEqual(by["INV-02"]["state"], S.BLOCKED)             # cloud subresult blocked
        self.assertEqual([s["state"] for s in by["INV-02"]["subresults"]], [S.EQUIVALENT, S.BLOCKED])
        v = M.matrix_verdict(rows)
        self.assertEqual(v["state"], S.INCONCLUSIVE)
        self.assertTrue(v["blocked"])

    def test_one_divergent_round_makes_the_row_divergent(self):
        spec = json.loads(M.SPEC.read_text())
        cases = {"A-CODE-TREE": [{"id": "A-CODE-TREE", "state": S.EQUIVALENT, "evidence": "measured"},
                                 {"id": "A-CODE-TREE", "state": S.DIVERGENT, "evidence": "measured"}]}
        by = {r["id"]: r for r in M.build_matrix(spec, cases)}
        self.assertEqual(by["INV-26"]["state"], S.DIVERGENT)


class AdversarialCdc(unittest.TestCase):
    def test_all_scenarios_as_expected(self):
        out = AC.run_all()
        self.assertTrue(out["all_as_expected"], [r for r in out["results"] if not r["ok"]])
        self.assertEqual(out["scenarios"], 14)
        kinds = {r["expected"] for r in out["results"]}
        self.assertEqual(kinds, {S.DIVERGENT, S.EQUIVALENT, S.INCONCLUSIVE})

    def test_digest_is_stable(self):
        self.assertEqual(AC.run_all()["digest"], AC.run_all()["digest"])


class Published(unittest.TestCase):
    """The committed evidence of the 0.5-02 matrix (docs/evidence/equivalence-0.5-02)."""
    D = ROOT / "docs/evidence/equivalence-0.5-02"

    def setUp(self):
        if not self.D.is_dir():
            self.skipTest("no published matrix")

    def test_matrix_rows_and_verdict(self):
        m = json.loads((self.D / "matrix.json").read_text())
        self.assertEqual(len(m["rows"]), 30)
        self.assertNotEqual(m["verdict"]["state"], S.EQUIVALENT)
        self.assertEqual({r["id"]: r["state"] for r in m["rows"]}["INV-29"], S.NOT_APPLICABLE)
        for r in m["rows"]:
            self.assertTrue(set(FIELDS) <= set(r), r["id"])

    def test_two_rounds_and_repetition(self):
        rep = json.loads((self.D / "repetition.json").read_text())
        self.assertEqual(len(rep["rounds_case_states"]), 2)
        self.assertEqual(rep["rounds_case_states"][0], rep["rounds_case_states"][1])

    def test_cec_valid_and_manifest(self):
        from eef.core import contract
        self.assertEqual(contract.validate(json.loads((self.D / "cec.json").read_text())), [])
        man = json.loads((self.D / "report" / "MANIFEST.json").read_text())
        self.assertIn("cec.json", {e["path"] for e in man["entries"]})

    def test_adversarial_published_as_expected(self):
        self.assertTrue(json.loads((self.D / "adversarial-cdc-simulated.json").read_text())["all_as_expected"])


def _env_ready() -> bool:
    try:
        root = RE.default_root()
        RE.verify_upstream(root / "upstream-v3.10.0")
        RE.verify_image()
        RE.verify_extensions(root)
        return True
    except Exception:
        return False


@unittest.skipUnless(os.environ.get("PDR_EQ_PIPELINE") == "1" and shutil.which("docker"), "opt-in local campaign (about 4 min)")
class PipelineIntegration(unittest.TestCase):
    def test_campaign_round(self):
        self.assertTrue(_env_ready(), "run tools/equivalence/reference_env.py all first")
        with tempfile.TemporaryDirectory(dir=RE.default_root()) as d:
            res = PL.run_campaign("eqintpipe", Path(d), RE.default_root())
            self.assertEqual(res["cleanup"]["left"], {"containers": [], "networks": []})
            cases, _ = M.round_cases(Path(d) / "eqintpipe")
            self.assertTrue(all(c["state"] == S.EQUIVALENT for c in cases), [(c["id"], c["state"]) for c in cases])


if __name__ == "__main__":
    unittest.main()

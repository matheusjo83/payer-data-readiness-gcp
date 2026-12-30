"""Contract 1.3 (doc 59): build inputs apart from final components, built components, build-produced inventory,
supplementary advisory query for inferred identities. Synthetic data, fake network, temporary git repositories:
no Docker, no OSV call, no GitHub call, no workflow run.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from test_security_gate_b2 import entry, env_anchor  # noqa: E402
from test_security_gate_sign3gh import Base, context, git  # noqa: E402
from test_security_gate_r0 import EPOCH, IMAGE, FakeTools, Pipeline, db_locator, r0_policy  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import coverage as COV  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import observe as OBS  # noqa: E402
from tools.security.gate import sg1_inspect as SG1  # noqa: E402
from tools.security.gate import sg4_approval as SG4  # noqa: E402
from tools.security.gate import supplementary as SUP  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

REPO = "https://github.com/example/croaring"
COMMIT = "f2b1a55bcfa49ec986539b05b603e26a3adcc95c"  # shape only; synthetic repository
CONTROL = "95de500c8dcbf2ba01c2677fe9097ce7db2f4f70"
SOURCE = {"repo": REPO, "tag": "v5.2.3", "commit": COMMIT, "input": "inputs/src.tar.gz",
          "control": {"commit": CONTROL, "expect": ["OSV-2023-155"]}}


def source_archive(commit=COMMIT) -> bytes:
    """A synthetic GitHub-style source archive: gzip tar with the commit in the pax global header."""
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": commit}) as t:
        data = b"synthetic source (data, never executed)\n"
        info = tarfile.TarInfo("croaring-5.2.3/README")
        info.size, info.mtime = len(data), 0
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()
KEY = "opt/pdr/_mod.so::roaring"


def codes(r) -> set:
    return {x["code"] for x in r["reasons"]}


class FakeOSV:
    """POST /v1/query {"commit": c[, "page_token"]} -> canned answers; records every query."""

    def __init__(self, answers=None, fail=False, pages=None):
        self.answers = answers if answers is not None else {CONTROL: [{"id": "OSV-2023-155"}], COMMIT: []}
        self.fail, self.pages, self.queries = fail, pages, []

    def __call__(self, req, timeout=None):
        assert req.full_url == SUP.ENDPOINT
        body = json.loads(req.data)
        self.queries.append(body)
        if self.fail:
            raise OSError("network down")
        out = {"vulns": self.answers.get(body["commit"], [])}
        if self.pages and body["commit"] in self.pages:
            out["next_page_token"] = "more"
        data = json.dumps(out).encode()

        class R(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return R(data)


# ---------------------------------------------------------------------------------------------- supplementary
class Supplementary(unittest.TestCase):
    pol = F.policy()["policy"]

    def test_01_clean_record_identifies(self):
        rec = SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV())
        ok, reasons = SUP.evaluate(rec, component_key=KEY, src=SOURCE, p=self.pol, now=F.NOW)
        self.assertTrue(ok)
        self.assertEqual(reasons, [])
        self.assertEqual(json.loads(rec)["control"]["returned"], ["OSV-2023-155"])

    def test_02_coverage_not_demonstrated_is_inconclusive(self):
        for answers in ({CONTROL: [], COMMIT: []}, {CONTROL: [{"id": "OTHER-1"}], COMMIT: []}):
            with self.subTest(answers), self.assertRaises(SUP.Inconclusive):
                SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV(answers))

    def test_03_network_error_and_page_limit_inconclusive(self):
        with self.assertRaises(SUP.Inconclusive):
            SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV(fail=True))
        with self.assertRaises(SUP.Inconclusive):
            SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV(pages={COMMIT}))

    def test_04_identity_must_be_verifiable(self):
        bad = [dict(SOURCE, commit="v5.2.3"), dict(SOURCE, repo="http://example.invalid/x"), dict(SOURCE, extra=1),
               dict(SOURCE, control={"commit": COMMIT, "expect": ["OSV-2023-155"]}),  # control = target
               dict(SOURCE, control={"commit": CONTROL, "expect": []}), {k: v for k, v in SOURCE.items() if k != "control"}]
        for s in bad:
            with self.subTest(s), self.assertRaises(SUP.Inconclusive):
                SUP.scan(KEY, s, now=F.NOW, opener=FakeOSV())

    def test_05_record_for_another_identity_or_component_or_outdated_refused(self):
        rec = SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV())
        other = dict(SOURCE, commit="1" * 40)
        self.assertFalse(SUP.evaluate(rec, component_key=KEY, src=other, p=self.pol, now=F.NOW)[0])
        self.assertFalse(SUP.evaluate(rec, component_key="x::y", src=SOURCE, p=self.pol, now=F.NOW)[0])
        late = F.NOW + dt.timedelta(hours=self.pol["vulnerability_db"]["max_age_hours_at_approval"] + 1)
        ok, rs = SUP.evaluate(rec, component_key=KEY, src=SOURCE, p=self.pol, now=late)
        self.assertFalse(ok)
        self.assertEqual(rs[0][0], "supplementary_outdated")
        tampered = json.loads(rec)
        tampered["complete"] = False
        self.assertFalse(SUP.evaluate(json.dumps(tampered).encode(), component_key=KEY, src=SOURCE, p=self.pol, now=F.NOW)[0])
        self.assertEqual(SUP.evaluate(None, component_key=KEY, src=SOURCE, p=self.pol, now=F.NOW), (False, []))

    def test_06_findings_are_judged(self):
        vulns = [{"id": "OSV-1", "database_specific": {"severity": "CRITICAL"}},
                 {"id": "OSV-2", "database_specific": {"severity": "HIGH"}},
                 {"id": "OSV-3"},  # no severity: inconclusive, blocks
                 {"id": "OSV-4", "database_specific": {"severity": "LOW"}}]
        rec = SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV({CONTROL: [{"id": "OSV-2023-155"}], COMMIT: vulns}))
        ok, rs = SUP.evaluate(rec, component_key=KEY, src=SOURCE, p=self.pol, now=F.NOW)
        self.assertTrue(ok)
        self.assertEqual(sorted(c for c, _ in rs), ["critical_present", "high_present_supplementary", "supplementary_inconclusive"])
        _, rs = SUP.evaluate(rec, component_key=KEY, src=SOURCE, p=self.pol, now=F.NOW, triage={"OSV-2": {}})
        self.assertNotIn("high_present_supplementary", [c for c, _ in rs])


# ---------------------------------------------------------------------------------------------- SG1
class SG1Inferred(unittest.TestCase):
    def inventory(self, relevant=True):
        inv = F.inventory(F.art("opt/pdr/_mod.so"))
        c = {"name": "roaring", "version": "5.2.3", "cpe": "cpe:2.3:a:roaringbitmap:croaring:5.2.3:*:*:*:*:*:*:*",
             "evidence": "synthetic", "cpe_status": "inferred", "source": SOURCE}
        if not relevant:
            c["relevant"] = False
        inv["artifacts"][0]["components"] += [F.zlib(), c]
        return inv

    def check(self, inv, supplementary=None):
        cdx = SG1.sbom_sha256(inv)
        res = F.scan()
        scans = {"compiled": SG1.scan_record("compiled", res, target_sha256=cdx, scanned_at=A.fmt_utc(F.NOW)),
                 "conventional": SG1.scan_record("conventional", res, target_sha256="c" * 64, scanned_at=A.fmt_utc(F.NOW))}
        cover = F.covered(COV.sbom(inv))
        scans["coverage"] = SG1.scan_record("coverage", cover, target_sha256=SG1.coverage_sha256(inv), scanned_at=A.fmt_utc(F.NOW))
        seen = F.observation(inv, "c" * 64, OBS.libraries_in(F.ZLIB_BYTES + b"roaring_bitmap_add"))
        return SG1.check("t", inventory=inv, scans=scans, results={"compiled": res, "conventional": res, "coverage": cover}, pol=F.policy(), observation=seen,
                         triage={}, image_policy={}, conventional_target="c" * 64, conventional_target_type="image_config",
                         now=F.NOW, supplementary=supplementary)

    def test_01_inferred_without_record_is_partial_and_blocks(self):
        r = self.check(self.inventory())
        self.assertIn("component_unidentified", codes(r))
        self.assertIn(KEY, r["evidence"]["unidentified"])

    def test_02_relevant_false_cannot_waive_an_inferred_identity(self):
        self.assertIn("component_unidentified", codes(self.check(self.inventory(relevant=False))))

    def test_03_valid_record_identifies_and_is_bound(self):
        rec = SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV())
        r = self.check(self.inventory(), {KEY: rec})
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(r["evidence"]["subject"]["supplementary"], [hashlib.sha256(rec).hexdigest()])

    def test_04_unexpected_or_unknown_status_refused(self):
        rec = SUP.scan(KEY, SOURCE, now=F.NOW, opener=FakeOSV())
        self.assertIn("supplementary_unexpected", codes(self.check(self.inventory(), {KEY: rec, "x::y": rec})))
        inv = self.inventory()
        inv["artifacts"][0]["components"][-1]["cpe_status"] = "confirmed"
        self.assertIn("component_unidentified", codes(self.check(inv, {KEY: rec})))


# ---------------------------------------------------------------------------------------------- authorization record
class Record(unittest.TestCase):
    def test_01_contract_is_1_3_and_older_refused(self):
        self.assertEqual(A.CONTRACT, "pdr.signed-authorization/1.3")
        self.assertIn("pdr.signed-authorization/1.2", A.OLD_CONTRACTS)

    def test_02_artifact_fields(self):
        pol = S.enabled_policy()
        rec = json.loads(S.record(pol, S.evidence(pol)))
        rec["artifact"]["inputs"] = {"inputs/src.tar.gz": "a" * 64}
        A.parse(A.canonical(rec))  # inputs accepted
        for mutate, why in ((lambda a: a.update(built=["not/a/component"]), "built outside components"),
                            (lambda a: a.update(built=["usr/bin/app", "usr/bin/app"]), "duplicate"),
                            (lambda a: a.update(built=["usr/bin/app"], build=None), "built without a build"),
                            (lambda a: a.update(inputs={"/abs": "a" * 64}), "input path"),
                            (lambda a: a.update(inputs={"x": "nothex"}), "input hash"),
                            (lambda a: a.pop("inputs"), "inputs missing")):
            r = copy.deepcopy(rec)
            mutate(r["artifact"])
            with self.subTest(why), self.assertRaises(A.AuthorizationError):
                A.parse(A.canonical(r))
        r = copy.deepcopy(rec)
        r["evidence"]["supplementary_sha256"] = ["b" * 64, "a" * 64]
        with self.assertRaises(A.AuthorizationError):
            A.parse(A.canonical(r))


# ---------------------------------------------------------------------------------------------- pipeline (spec 1.1)
SRC = source_archive()
SRC_SHA = hashlib.sha256(SRC).hexdigest()
SRC_URL = REPO + "/archive/v5.2.3.tar.gz"
MODULE = "opt/pdr/_mod.so"
MODULE_TEXTS = F.ZLIB_BYTES + b"roaring_bitmap_add\0"
INV_PATH = "opt/pdr/inventory.json"
DOCKERFILE13 = b"FROM scratch@sha256:" + b"0" * 64 + b"\nCOPY inputs/ /opt/build/\nUSER 10001\n"


def spec13(**changes) -> dict:
    s = {"schema": BP.SPEC_SCHEMA, "id": "synthetic", "purpose": "contract 1.3 synthetic candidate", "entry_point": "t",
         "platform": {"os": "linux", "architecture": "amd64", "variant": None},
         "build": {"image": IMAGE, "dockerfile": "candidates/synthetic/Dockerfile", "context": "candidates/synthetic",
                   "source_date_epoch": EPOCH},
         "acquisitions": [{"name": "src", "type": "native-library", "url": SRC_URL, "version": "1.0", "platform": "linux_amd64",
                           "sha256": SRC_SHA, "size": len(SRC), "license": "synthetic",
                           "provenance": {"source": SRC_URL, "hash_source": "official-origin-https"},
                           "context_path": "inputs/src.tar.gz", "image_path": None}],
         "built": [MODULE], "inventory": {"source": "image", "path": INV_PATH}, "triage": None}
    s.update(changes)
    return s


class BuildTools(FakeTools):
    """'Compiles' the input into a module and writes the inventory the build produced (synthetic, deterministic)."""

    def __init__(self, *, inv_hash=None, no_inventory=False, osv=None, src=SRC, source=None, **kw):
        super().__init__(**kw)
        self.inv_hash, self.no_inventory, self.src, self.source = inv_hash, no_inventory, src, source or SOURCE
        self.opener = osv or FakeOSV()

    def fetch(self, url, dest):
        self.calls.append(("fetch", url))
        Path(dest).write_bytes(self.src if url == SRC_URL else b"other")

    def build(self, argv, epoch):
        self.calls.append(("build", tuple(argv)))
        self.builds += 1
        ctx = Path(argv[-1])
        module = MODULE_TEXTS + b"module built from " + hashlib.sha256((ctx / "inputs" / "src.tar.gz").read_bytes()).hexdigest().encode()
        inv = F.inventory(F.art(MODULE))
        inv["artifacts"][0]["sha256"] = self.inv_hash or hashlib.sha256(module).hexdigest()
        inv["artifacts"][0]["components"].append(F.zlib())
        inv["artifacts"][0]["components"].append({"name": "roaring", "version": "5.2.3", "evidence": "synthetic",
                                                  "cpe": "cpe:2.3:a:roaringbitmap:croaring:5.2.3:*:*:*:*:*:*:*",
                                                  "cpe_status": "inferred", "source": self.source})
        files = [(MODULE, "file", module)]
        if not self.no_inventory:
            files.append((INV_PATH, "file", json.dumps(inv).encode()))
        dest = next(a.split("dest=", 1)[1].split(",", 1)[0] for a in argv if a.startswith("--output="))
        self.ids = F.oci_archive(Path(dest), [F.layer(files)])

    def supplementary(self, key, source, now):
        self.calls.append(("advisory-query", key))
        return super().supplementary(key, source, now)


def policy13(advisory=True) -> dict:
    pol = r0_policy()
    p = copy.deepcopy(pol["policy"])
    p["build_authorizations"] = [{"image": IMAGE, "dockerfile_sha256": hashlib.sha256(DOCKERFILE13).hexdigest(), "reviewed": [],
                                  "reason": "contract 1.3 synthetic test"}]
    p["artifact_types"]["native-library"]["origins"] = [REPO + "/archive/"]
    if advisory:
        p["advisory_sources"] = [SUP.ENDPOINT]
    else:
        p.pop("advisory_sources", None)  # the committed policy 1.3.0 lists the endpoint (doc 60)
    return dict(pol, policy=p, sha256=digest(p))


class Base13(Base):
    ADVISORY = True

    def setUp(self):
        super().setUp()
        self.pol = policy13(self.ADVISORY)
        Pipeline.commit_files(self, {"candidates/synthetic/Dockerfile": DOCKERFILE13,
                                     f"{BP.SPEC_DIR}/synthetic.json": json.dumps(spec13()).encode(), BP.DB_LOCATOR: db_locator()})
        self.commit_anchor(env_anchor(self.keys, self.pol))
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()

    def run_bp(self, tools, s):
        made = BP.run(s, self.ctx, self.trust, self.pol, self.tmp() / "work", repo=self.repo, now=F.NOW, tools=tools,
                      verifier_sha256=self.trust["verifier_pin"]["sha256"])
        return made, tools

    def run13(self, tools=None, s=None):
        return self.run_bp(tools or BuildTools(), s=s or spec13())


class Pipeline13(Base13):
    def test_01_inputs_built_inventory_and_supplementary_bound(self):
        made, tools = self.run13()
        rec = json.loads(made["record"])
        a, ev = rec["artifact"], rec["evidence"]
        self.assertEqual(rec["contract"], A.CONTRACT)
        self.assertEqual(a["inputs"], {"inputs/src.tar.gz": SRC_SHA})
        self.assertEqual(a["built"], [MODULE])
        self.assertNotIn(SRC_SHA, a["components"].values())  # the input is never a component
        self.assertEqual(list(a["components"]), [MODULE])
        self.assertEqual(len(ev["supplementary_sha256"]), 1)
        self.assertIn(("advisory-query", f"{MODULE}::roaring"), tools.calls)
        image_id = a["image_id"]
        with mock.patch.object(SG4, "verifier_identity", return_value=self.trust["verifier_pin"]["sha256"]):
            r = SG4.verify("t", kind="execution", entry_point="t", record=made["record"], signature=None, evidence=made["evidence"],
                           pol=self.pol, trust=self.trust, clock=C.FixedClock(F.NOW),
                           approval={"approvals": [entry(EA.required_comment(image_id, 1001, 1))], "context": self.ctx})
        self.assertEqual(r["status"], "pass", r["reasons"])
        return made, image_id

    def _verify(self, record, evidence, image_id):
        with mock.patch.object(SG4, "verifier_identity", return_value=self.trust["verifier_pin"]["sha256"]):
            return SG4.verify("t", kind="execution", entry_point="t", record=record, signature=None, evidence=evidence,
                              pol=self.pol, trust=self.trust, clock=C.FixedClock(F.NOW),
                              approval={"approvals": [entry(EA.required_comment(image_id, 1001, 1))], "context": self.ctx})

    def test_02_sg4_refuses_supplementary_removed_or_replaced(self):
        made, image_id = self.test_01_inputs_built_inventory_and_supplementary_bound()
        for sup in ([], [b'{"other":1}']):
            ev = dict(made["evidence"], supplementary=sup)
            with self.subTest(sup):
                self.assertIn("evidence_mismatch", codes(self._verify(made["record"], ev, image_id)))

    def test_03_sg4_refuses_policy_for_another_contract(self):
        made, image_id = self.test_01_inputs_built_inventory_and_supplementary_bound()
        p = copy.deepcopy(self.pol["policy"])
        p["approval"]["contract"] = "pdr.signed-authorization/1.2"
        self.pol = dict(self.pol, policy=p, sha256=digest(p))
        self.assertIn("contract_not_in_policy", codes(self._verify(made["record"], made["evidence"], image_id)))

    def test_05_inconclusive_query_refuses(self):
        for osv in (FakeOSV(fail=True), FakeOSV({CONTROL: [], COMMIT: []})):
            with self.subTest(osv.answers), self.assertRaises(BP.PipelineError) as cm:
                self.run13(BuildTools(osv=osv))
            self.assertEqual(cm.exception.code, "supplementary_inconclusive")

    def test_05b_identity_must_be_the_verified_input(self):
        """The declared commit must be the one the SG0-verified input records, downloaded from the declared repo."""
        other = source_archive("1" * 40)
        s = spec13()
        s["acquisitions"][0].update(sha256=hashlib.sha256(other).hexdigest(), size=len(other))
        cases = {"archive records another commit": (BuildTools(src=other), s),
                 "declared input absent": (BuildTools(source=dict(SOURCE, input="inputs/none.tar.gz")), spec13()),
                 "declared repository differs": (BuildTools(source=dict(SOURCE, repo="https://github.com/example/other")), spec13()),
                 "source malformed": (BuildTools(source={"repo": REPO}), spec13())}
        for name, (tools, sp) in cases.items():
            with self.subTest(name), self.assertRaises(BP.PipelineError) as cm:
                self.run13(tools, s=sp)
            self.assertEqual(cm.exception.code, "supplementary_identity_unverified")
            self.assertNotIn("advisory-query", [c[0] for c in tools.calls])

    def test_06_inventory_must_describe_the_built_component(self):
        with self.assertRaises(BP.PipelineError) as cm:
            self.run13(BuildTools(inv_hash="0" * 64))
        self.assertEqual(cm.exception.code, "inventory_mismatch")
        with self.assertRaises(BP.PipelineError) as cm:
            self.run13(BuildTools(no_inventory=True))
        self.assertEqual(cm.exception.code, "inventory_missing")

    def test_07_built_component_absent_refused(self):
        with self.assertRaises(BP.PipelineError) as cm:
            self.run13(s=spec13(built=["opt/pdr/absent.so"]))
        self.assertEqual(cm.exception.code, "built_component_missing")

    def test_08_spec_rules(self):
        bad = [spec13(built=[MODULE, MODULE]), spec13(built=["b", "a"]),
               spec13(inventory={"source": "commit", "path": "candidates/synthetic/inventory.json"}),  # built needs image inventory
               spec13(inventory={"source": "image", "path": MODULE}),  # the inventory is not a component
               spec13(inventory={"source": "elsewhere", "path": INV_PATH}),
               dict(spec13(), schema=BP.OLD_SPEC_SCHEMA)]
        for s in bad:
            with self.subTest(str(s)[-90:]), self.assertRaises(BP.PipelineError):
                BP.parse_spec(json.dumps(s).encode(), "synthetic")
        dup = spec13()
        dup["acquisitions"].append(dict(dup["acquisitions"][0]))
        with self.assertRaises(BP.PipelineError):
            BP.parse_spec(json.dumps(dup).encode(), "synthetic")
        self.assertEqual(BP.parse_spec(json.dumps(spec13()).encode(), "synthetic")["built"], [MODULE])

    def test_09_sg0_input_hash_mismatch_refused_before_any_build(self):
        s = spec13()
        s["acquisitions"][0]["sha256"] = "0" * 64
        tools = BuildTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run13(tools, s=s)
        self.assertEqual(cm.exception.code, "stage_refused")
        self.assertNotIn("build", [c[0] for c in tools.calls])

    def test_10_sg4_input_without_sg0_record_or_built_from_sg0_refused(self):
        made, image_id = self.test_01_inputs_built_inventory_and_supplementary_bound()
        ev = dict(made["evidence"], stages=dict(made["evidence"]["stages"], SG0=[]))
        self.assertIn("stage_record_mismatch", codes(self._verify(made["record"], ev, image_id)))
        r = SG4._sg0_subjects({"inputs": {"i": "a" * 64}, "components": {MODULE: "b" * 64, "x": "c" * 64}, "built": [MODULE]})
        self.assertEqual(r, {"a" * 64, "c" * 64})  # a built component is never an SG0 subject


class Pipeline13NoAdvisorySource(Base13):
    ADVISORY = False

    def test_04_policy_without_advisory_source_refuses_before_any_query(self):
        tools = BuildTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run13(tools)
        self.assertEqual(cm.exception.code, "supplementary_not_authorized")
        self.assertNotIn("advisory-query", [c[0] for c in tools.calls])


class Reuse(unittest.TestCase):
    def test_01_one_implementation(self):
        """Synthea (R2) and HAPI (R3) use the same pipeline, record and supplementary module: no candidate-specific
        code path exists in the gate."""
        for mod in ("build_pipeline.py", "supplementary.py", "sg1_inspect.py", "sg4_approval.py", "authorization.py"):
            text = (ROOT / "tools" / "security" / "gate" / mod).read_text().lower()
            for name in ("duckdb", "synthea", "hapi", "croaring"):
                with self.subTest(mod=mod, name=name):
                    self.assertFalse(name in text, f"{mod} names {name}")


if __name__ == "__main__":
    unittest.main()

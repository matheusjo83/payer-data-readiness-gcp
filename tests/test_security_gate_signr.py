"""A24A-SIGN.R (doc 55): adversarial tests of R1 (exact subject of the SG1 and SG2 records) and R2 (layer list
when an authorization binds several SG3 records). pdr: security-relevant

Fixtures, temporary directories and mocks only: no container, no image, no pull, no scanner, no write outside
temporary directories. Cryptographic tests use disposable keys (sign_fixtures). The SIGN.2 harness is reused.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from test_security_gate_sign2 import Base  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import sg1_inspect, sg2_build, sg5_preexec  # noqa: E402
from tools.security.gate.oci_identity import ResolveError  # noqa: E402

OTHER = "sha256:" + "9" * 64
L1, L2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64


def codes(res):
    return {r["code"] for r in res["reasons"]}


def subject_detail(res):
    return [r.get("detail", "") for r in res["reasons"] if r["code"] == "stage_subject_mismatch"]


class Bound(Base):
    """Helpers: replace one stage's records and sign a record over them."""

    def with_stage(self, st, evidences, *, art=None, ev=None):
        ev = dict(ev or self.ev)
        ev["stages"] = dict(ev["stages"], **{st: [S.stage_result(st, self.pol, evidence=e) for e in evidences]})
        return self.signed(ev, art=art)

    def verdict(self, signed, pol=None):
        rec, sig, ev = signed
        return self.sg4(rec=rec, sig=sig, ev=ev, pol=pol)

    def sg1(self, **subject_changes):
        e = S.sg1_evidence(S.artifact(), {k: self.ev[k] for k in ("conventional_scan", "compiled_scan")})
        e["subject"].update(subject_changes)
        return e


# ------------------------------------------------------------------------------------------ R1: SG1 subject
class SG1Subject(Bound):
    def test_01_valid_binding_passes(self):
        r = self.sg4()
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertIn("Build: synthetic/app:1 Dockerfile " + "b" * 64, A.summary(self.rec))

    def test_02_record_without_subject_refused(self):
        # an SG1 result as SIGN.2 produced it: hash, status and policy match, but no subject
        r = self.verdict(self.with_stage("SG1", [{"compiled_sbom_sha256": S.COMPILED_SBOM}]))
        self.assertIn("SG1: subject absent", subject_detail(r))

    def test_03_record_of_another_artifact_refused(self):
        other = dict(S.artifact(), components={"usr/bin/app": "0" * 64})
        e = S.sg1_evidence(other, {k: self.ev[k] for k in ("conventional_scan", "compiled_scan")})
        self.assertIn("SG1: components", subject_detail(self.verdict(self.with_stage("SG1", [e]))))

    def test_04_component_set_must_be_exact(self):
        cases = {"missing hash": None, "subset": [], "superset": sorted(["e" * 64, "0" * 64]), "not a list": "e" * 64}
        for name, v in cases.items():
            with self.subTest(name):
                r = self.verdict(self.with_stage("SG1", [self.sg1(artifacts_sha256=v)]))
                self.assertIn("SG1: components", subject_detail(r))

    def test_05_scan_results_swapped_or_of_another_scan_refused(self):
        conv = F.scan(F.match("CVE-0000-0003", "libsynth", "1.0", "Low"))
        ev = S.evidence(self.pol, conventional=conv)  # conventional and compiled scans now differ
        files = {k: ev[k] for k in ("conventional_scan", "compiled_scan")}
        good = S.sg1_evidence(S.artifact(), files)
        self.assertEqual(self.verdict(self.signed(ev))["status"], "pass")
        swapped = json.loads(json.dumps(good))
        sc = swapped["subject"]["scans"]
        sc["compiled"]["result_sha256"], sc["conventional"]["result_sha256"] = sc["conventional"]["result_sha256"], sc["compiled"]["result_sha256"]
        self.assertIn("SG1: compiled scan result", subject_detail(self.verdict(self.with_stage("SG1", [swapped], ev=ev))))
        stale = S.sg1_evidence(S.artifact(), S.scan_files())  # results of other (default) scans
        self.assertIn("SG1: conventional scan result", subject_detail(self.verdict(self.with_stage("SG1", [stale], ev=ev))))
        for k in ("compiled", "conventional"):
            with self.subTest(k):
                absent = json.loads(json.dumps(good))
                absent["subject"]["scans"][k]["result_sha256"] = None
                self.assertTrue(subject_detail(self.verdict(self.with_stage("SG1", [absent], ev=ev))))

    def test_06_conventional_target_rules_per_type(self):
        files = {k: self.ev[k] for k in ("conventional_scan", "compiled_scan")}
        sbom = A.parse(self.rec)["evidence"]["sbom_sha256"]
        ok = S.sg1_evidence(S.artifact(), files, conventional_target={"type": "sbom", "sha256": sbom})
        self.assertEqual(self.verdict(self.with_stage("SG1", [ok]))["status"], "pass")
        bad = {
            "sbom of another file": {"type": "sbom", "sha256": "0" * 64},
            "config of another image": {"type": "image_config", "sha256": "0" * 64},
            "sbom hash given as image_config": {"type": "image_config", "sha256": sbom},
            "config given as sbom": {"type": "sbom", "sha256": S.CONFIG.split(":", 1)[1]},
            "type confusion compiled_sbom": {"type": "compiled_sbom", "sha256": S.COMPILED_SBOM},
            "type missing": {"type": None, "sha256": sbom},
            "unknown type": {"type": "image", "sha256": sbom},
            "extra field": {"type": "sbom", "sha256": sbom, "also": "x"},
        }
        for name, target in bad.items():
            with self.subTest(name):
                e = S.sg1_evidence(S.artifact(), files, conventional_target=target)
                r = self.verdict(self.with_stage("SG1", [e]))
                self.assertEqual(r["status"], "block")
                self.assertTrue(any(d.startswith("SG1: conventional scan target") for d in subject_detail(r)), r["reasons"])

    def test_07_compiled_target_must_be_its_own_compiled_sbom(self):
        for target in ({"type": "sbom", "sha256": S.COMPILED_SBOM}, {"type": "compiled_sbom", "sha256": "0" * 64}, {}):
            with self.subTest(target):
                e = self.sg1()
                e["subject"]["scans"]["compiled"]["target"] = target
                self.assertIn("SG1: compiled scan target", subject_detail(self.verdict(self.with_stage("SG1", [e]))))

    def test_08_cross_stage_substitution_refused(self):
        sg1 = self.ev["stages"]["SG1"]
        st = dict(self.ev["stages"], SG2=sg1)  # an SG1 record offered as SG2
        rec, sig, _ = self.signed(dict(self.ev, stages=st))
        self.assertIn("stage_record_mismatch", codes(self.sg4(rec=rec, sig=sig, ev=dict(self.ev, stages=st))))
        e = S.stage_result("SG2", self.pol, evidence=self.sg1())  # SG1 evidence under an SG2 stage label
        st = dict(self.ev["stages"], SG2=[e])
        rec, sig, _ = self.signed(dict(self.ev, stages=st))
        self.assertIn("SG2: build", subject_detail(self.sg4(rec=rec, sig=sig, ev=dict(self.ev, stages=st))))

    def test_09_producer_records_the_subject(self):
        r, inp = F.run_sg1()
        sub = r["evidence"]["subject"]
        self.assertEqual(sub["scans"]["compiled"]["target"], {"type": "compiled_sbom", "sha256": r["evidence"]["compiled_sbom_sha256"]})
        self.assertEqual(sub["scans"]["compiled"]["result_sha256"], inp["scans"]["compiled"]["result_sha256"])
        self.assertEqual(sub["scans"]["conventional"]["result_sha256"], inp["scans"]["conventional"]["result_sha256"])
        self.assertEqual(sub["scans"]["conventional"]["target"], {"type": "image_config", "sha256": F.CONV_TARGET})
        untyped = sg1_inspect.check("s", pol=F.policy(), triage={}, image_policy={}, conventional_target=F.CONV_TARGET, now=F.NOW,
                                    **{k: v for k, v in inp.items() if k != "conventional_target_type"})
        self.assertEqual(untyped["evidence"]["subject"]["scans"]["conventional"]["target"]["type"], None)  # SG4 refuses a missing type
        self.assertEqual({x["code"] for x in untyped["reasons"]}, {"observation_of_another_image"})
        arts = [a.get("sha256") for a in inp["inventory"]["artifacts"]]
        self.assertEqual(sub["artifacts_sha256"], sorted(set(arts)) if all(arts) else None)
        inv = json.loads(json.dumps(inp["inventory"]))
        for a in inv["artifacts"]:
            a["sha256"] = "e" * 64
        r2 = sg1_inspect.check("s", inventory=inv, scans=inp["scans"], results=inp["results"], pol=F.policy(), triage={},
                               image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET,
                               conventional_target_type="image_config", now=F.NOW)
        self.assertEqual(r2["evidence"]["subject"]["artifacts_sha256"], ["e" * 64])
        self.assertEqual(r2["evidence"]["subject"]["scans"]["conventional"]["target"]["type"], "image_config")
        inv["artifacts"][0]["sha256"] = "E" * 64  # malformed: not lower-case hex
        r3 = sg1_inspect.check("s", inventory=inv, scans=inp["scans"], results=inp["results"], pol=F.policy(), triage={},
                               image_policy={"exceptions": []}, conventional_target=F.CONV_TARGET, now=F.NOW)
        self.assertIsNone(r3["evidence"]["subject"]["artifacts_sha256"])


# ------------------------------------------------------------------------------------------ R1: SG2 subject
class SG2Subject(Bound):
    def test_10_other_dockerfile_image_or_unauthorized_refused(self):
        cases = {"other Dockerfile": {"image": S.BUILD["image"], "dockerfile": {"sha256": "0" * 64}, "authorization": True},
                 "other image": {"image": "synthetic/other:1", "dockerfile": {"sha256": S.BUILD["dockerfile_sha256"]}, "authorization": True},
                 "not authorized": dict(S.sg2_evidence(None), authorization=False),
                 "no image (SIGN.2 form)": {"dockerfile": {"sha256": S.BUILD["dockerfile_sha256"]}, "authorization": True},
                 "no dockerfile": {"image": S.BUILD["image"], "authorization": True}}
        for name, e in cases.items():
            with self.subTest(name):
                self.assertIn("SG2: build", subject_detail(self.verdict(self.with_stage("SG2", [e]))))

    def test_11_build_absent_from_authorization_refused(self):
        art = S.artifact(build=None)
        self.assertIn("SG2: build absent from the authorization", subject_detail(self.verdict(self.with_stage("SG2", [S.sg2_evidence(None)], art=art))))

    def test_12_build_must_be_authorized_once_by_the_trusted_policy(self):
        for name, auths in {"absent": [], "other": [{"image": "x:1", "dockerfile_sha256": "0" * 64, "reviewed": []}],
                            "duplicated": [dict(S.BUILD, reviewed=[]), dict(S.BUILD, reviewed=[])]}.items():
            with self.subTest(name):
                pol = S.enabled_policy(build_authorizations=auths)
                ev = S.evidence(pol)
                rec = S.record(pol, ev)
                trust = S.trust_cfg(self.keys, pol)
                r = self.sg4(rec=rec, sig=self.keys.sign("owner", rec), ev=ev, pol=pol, trust=trust)
                self.assertIn("SG2: build not authorized by the trusted policy", subject_detail(r))

    def test_13_build_named_with_sg2_not_applicable_refused(self):
        stages = {k: v for k, v in self.ev["stages"].items() if k != "SG2"}
        na = {"SG2": {"status": "not_applicable", "justification": "prebuilt_image_pinned_in_policy"}}
        rec, sig, ev = self.signed(dict(self.ev, stages=stages), stages_override=na)
        r = self.sg4(rec=rec, sig=sig, ev=ev)
        self.assertIn("SG2: a build is named but SG2 is declared not applicable", subject_detail(r))

    def test_14_contracts_without_build_refused(self):
        for mutate in (lambda r: r.__setitem__("contract", "pdr.signed-authorization/1.1"),
                       lambda r: r["artifact"].pop("build"),
                       lambda r: r["artifact"].__setitem__("build", {"image": "x:1"}),
                       lambda r: r["artifact"].__setitem__("build", {"image": "x:1", "dockerfile_sha256": "Z" * 64})):
            rec, sig = S.resign(self.rec, self.keys, mutate)
            self.assertIn("record_malformed", codes(self.sg4(rec=rec, sig=sig)))

    def test_15_producer_records_image_and_dockerfile(self):
        r = sg2_build.check("x", image="img:1", dockerfile="FROM scratch\n", pol=F.policy())
        self.assertEqual(r["evidence"]["image"], "img:1")
        self.assertEqual(len(r["evidence"]["dockerfile"]["sha256"]), 64)


# ------------------------------------------------------------------------------------------ R2: SG3 layers
class Layers(Bound):
    def sg3(self, layers, art=None, run=0):
        a = art or S.artifact()
        e = {"run": run, "identity": {"image_id": a["image_id"], "manifest_digest": a["manifest_digest"], "config_digest": a["config_digest"]},
             "platform": {k: v for k, v in a["platform"].items() if v}, "binaries": dict(a["components"])}
        if layers is not ...:
            e["diff_ids"] = layers
        return e

    def sg5(self, signed, *, inspected=None):
        rec, sig, ev = signed
        seen = {}

        def res(image_id, art, layers):
            seen["layers"] = layers
            if inspected is not None and layers != inspected:
                raise ResolveError("layers_mismatch")
            return {"manifest_digest": art["manifest_digest"], "platform": sg5_preexec.platform_str(art["platform"])}
        out = sg5_preexec.check("t", reference="synthetic/app:1", pol=self.pol, inspect=lambda r: S.ID,
                                source=lambda i: (rec, sig, ev), resolver=res, trust=self.trust, clock=C.FixedClock(F.NOW))
        return out, seen

    def test_16_unit_layer_list_rules(self):
        st = lambda *ls: {"stages": {"SG3": [S.stage_result("SG3", self.pol, evidence=self.sg3(x, run=i)) for i, x in enumerate(ls)]}}  # noqa: E731
        self.assertEqual(sg5_preexec._layers(st([L1, L2], [L1, L2])), [L1, L2])
        bad = {"no record": {"stages": {"SG3": []}}, "no stages": {}, "divergent": st([L1, L2], [L1, OTHER]),
               "reordered": st([L1, L2], [L2, L1]), "incomplete": st([L1, L2], [L1]), "empty": st([]),
               "malformed": st(["sha256:XYZ"]), "not a list": st(L1), "absent": st(...),
               "one absent": st([L1], ...), "unreadable": {"stages": {"SG3": [b"not json"]}}}
        for name, ev in bad.items():
            with self.subTest(name), self.assertRaises(sg5_preexec.LayersUnverifiable):
                sg5_preexec._layers(ev)

    def test_17_several_consistent_records_compared_with_the_image(self):
        signed = self.with_stage("SG3", [self.sg3([L1, L2]), self.sg3([L1, L2], run=1)])  # two runs, one image
        self.assertEqual(self.verdict(signed)["status"], "pass")
        out, seen = self.sg5(signed, inspected=[L1, L2])
        self.assertEqual(out["status"], "pass", out["reasons"])
        self.assertEqual(seen["layers"], [L1, L2])  # never None: the comparison always happens
        out, _ = self.sg5(signed, inspected=[L2, L1])
        self.assertIn("layers_mismatch", codes(out))

    def test_18_several_divergent_or_incomplete_records_refused(self):
        cases = {"divergent": [[L1, L2], [L1, OTHER]], "reordered": [[L1, L2], [L2, L1]], "incomplete": [[L1, L2], [L1]]}
        for name, lists in cases.items():
            with self.subTest(name):
                signed = self.with_stage("SG3", [self.sg3(x, run=i) for i, x in enumerate(lists)])
                self.assertEqual(self.verdict(signed)["status"], "pass")  # each record is individually well formed
                out, seen = self.sg5(signed)
                self.assertIn("layers_unverifiable", codes(out))
                self.assertNotIn("layers", seen)  # the resolver is never reached without one authorized list

    def test_19_missing_or_malformed_layers_refused_by_sg4(self):
        for name, layers in {"absent": ..., "empty": [], "malformed": ["sha256:" + "Z" * 64], "not a list": L1,
                             "too many": [L1] * 129}.items():
            with self.subTest(name):
                self.assertIn("SG3: layers", subject_detail(self.verdict(self.with_stage("SG3", [self.sg3(layers)]))))


if __name__ == "__main__":
    unittest.main()

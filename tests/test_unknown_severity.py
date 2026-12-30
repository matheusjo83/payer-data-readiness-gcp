"""Findings of unknown severity (doc 71, gate 1.10.0): refused by SG1 unless each one is evaluated from raw official
records. Adversarial cases first. Offline: synthetic scans; the CVE-2026-154165 records are the public answers of
2026-12-23 with the source addresses removed.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools" / "checks"))

import check_repo  # noqa: E402
import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools, git  # noqa: E402
from tools.security import scan_compare as SC  # noqa: E402
from tools.security import severity_evidence as COL  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import unknown_severity as US  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "severity"
FID, PKG, VER, CVE = "CGA-mc7p-cj9w-hx64", "libexpat1", "2.11.0-r0", "CVE-2026-154165"
KEY = f"{FID}|{PKG}"
STAMP = (F.NOW - dt.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
WHY = "Out-of-bounds write in the DTD parser of libexpat. The candidate imports no XML module, so the library is never loaded."
SPLIT = "The CNA scores the flaw higher than NVD because it assumes that external entities are enabled; the higher value is used."


def cvss(score, label=None, version="V3_1"):
    return {f"cvss{version}": {"baseScore": score, "baseSeverity": label or SC.cvss_bucket(score).upper()}}


def cve_doc(*metrics, cve=CVE, state="PUBLISHED", adp=(), tags=()):
    return {"cveMetadata": {"cveId": cve, "state": state}, "containers": {"cna": {"metrics": list(metrics), "tags": list(tags)},
                                                                      "adp": [{"metrics": list(adp)}]}}


def nvd_doc(*scores, cve=CVE, status="Analyzed", at=STAMP, v2=(), **extra):
    m = {"cvssMetricV31": [{"cvssData": {"baseScore": s, "baseSeverity": SC.cvss_bucket(s).upper()}} for s in scores]} if scores else {}
    if v2:
        m["cvssMetricV2"] = [{"cvssData": {"baseScore": s}} for s in v2]
    return {"format": "NVD_CVE", "totalResults": 1, "timestamp": at.rstrip("Z") + ".000",
            "vulnerabilities": [{"cve": {"id": cve, "vulnStatus": status, "metrics": m, **extra}}]}


def match(sev="Unknown", fid=FID, pkg=PKG, ver=VER, related=(CVE,), rel_sev="Unknown", rel_cvss=(), rel_kev=False, kev=False):
    m = F.match(fid, pkg, ver, sev, kev=kev)
    m["relatedVulnerabilities"] = [{"id": r, "severity": rel_sev, "cvss": [{"version": "3.1", "metrics": {"baseScore": s}} for s in rel_cvss],
                                    "knownExploited": [{"cve": r}] if rel_kev else []} for r in related]
    return m


def entry(cve_data=None, nvd_data=None, classification="High", cve=CVE, fid=FID, pkg=PKG, ver=VER, **change):
    """(entry, evidence bytes) with both records."""
    docs = {"cve": cve_data if cve_data is not None else cve_doc(cvss(8.2), cve=cve),
            "nvd": nvd_data if nvd_data is not None else nvd_doc(8.2, cve=cve)}
    ev, items = {}, []
    for s, d in sorted(docs.items()):
        path = f"{US.EVIDENCE_DIR}probe-b2/{cve}.{s}.json"
        ev[path] = d if isinstance(d, bytes) else json.dumps(d).encode()
        items.append({"cve": cve, "source": s, "path": path, "sha256": hashlib.sha256(ev[path]).hexdigest(), "retrieved_at": STAMP})
    e = {"schema": US.SCHEMA, "id": fid, "package": pkg, "version": ver, "cves": [cve], "classification": classification,
         "evidence": items, "divergence": None, "justification": WHY}
    return dict(e, **change), ev


def sg1(*matches, triage=None, evidence=None, compiled=()):
    inp = F.sg1_inputs(conventional=F.scan(*matches), compiled=F.scan(*compiled))
    return F.sg1_inspect.check("t", pol=F.policy(), triage=triage or {}, image_policy={}, conventional_target=F.CONV_TARGET,
                               now=F.NOW, triage_evidence=evidence or {}, **inp)


def codes(r):
    return sorted({x["code"] for x in r["reasons"]})


class Case(unittest.TestCase):
    def judge(self, made, *matches, key=KEY):
        e, ev = made
        return sg1(*(matches or (match(),)), triage={key: e}, evidence=ev)

    def refused(self, code, made, *matches, key=KEY, says=""):
        r = self.judge(made, *matches, key=key)
        self.assertEqual((r["status"], codes(r)), ("block", [code]), r["reasons"])
        self.assertIn(says, " ".join(x["detail"] for x in r["reasons"]))
        self.assertEqual(r["evidence"]["unknown_severity"]["accepted"], [])


INVALID, INCONCLUSIVE = "unknown_severity_evidence_invalid", "unknown_severity_inconclusive"


class Refuses(Case):
    def test_01_no_entry_blocks_in_both_scans(self):
        self.assertEqual(codes(sg1(match())), ["unknown_severity_not_evaluated"])
        self.assertEqual(codes(sg1(compiled=[match()])), ["unknown_severity_not_evaluated"])

    def test_02_missing_null_and_unrecognised_severities_are_unknown(self):
        for sev in (None, "", "unknown", "UNKNOWN", "Important", "Moderate", "n/a", 9.8, ["High"], {"x": 1}):
            m = match(sev)
            with self.subTest(sev=sev):
                self.assertEqual(codes(sg1(m)), ["unknown_severity_not_evaluated"])
                self.assertEqual(codes(sg1(compiled=[m])), ["unknown_severity_not_evaluated"])
        m = match()
        del m["vulnerability"]["severity"]
        self.assertEqual(codes(sg1(m)), ["unknown_severity_not_evaluated"])
        self.assertEqual(codes(sg1(match("critical"))), ["critical_present"])  # another case is still Critical
        self.assertEqual(codes(sg1(match(" HIGH "))), ["high_not_evaluated"])
        for sev in ("Medium", "Low", "Negligible"):
            self.assertEqual(sg1(match(sev))["status"], "pass")

    def test_03_generic_entries(self):
        e, ev = entry()
        for triage in ({FID: e}, {CVE: e}, {PKG: e}, {f"{FID}|*": e}, {f"{CVE}|{PKG}": e}, {FID: e, KEY: e}, {FID: {}}, {KEY: {}},
                       {KEY: "accepted"}, {KEY: None}, {KEY: True}, {KEY: {"version": VER, "vulnerable_code_in_package": False}}):
            r = sg1(match(), triage=triage, evidence=ev)
            with self.subTest(keys=list(triage)):
                self.assertEqual(r["status"], "block")
                self.assertLessEqual(set(codes(r)), {"unknown_severity_not_evaluated", INVALID})

    def test_04_another_id_package_version_or_cve(self):
        for change in ({"id": "CGA-0000-0000-0000"}, {"package": "libexpat"}, {"version": "2.12.0-r0"}, {"version": "*"}, {"cves": []},
                       {"cves": [CVE, "CVE-2026-1"]}, {"cves": CVE}, {"schema": "pdr.unknown-severity-triage/2.0"}):
            with self.subTest(change=change):
                self.refused(INVALID, entry(**change))
        self.refused(INVALID, entry(), match(related=(CVE, "CVE-2026-99999")))  # the scanner relates one more
        self.refused(INVALID, entry(), match(ver="2.11.1-r0"))  # the package moved on

    def test_05_fields_exact(self):
        e, ev = entry()
        for k in US.FIELDS:
            bad = {x: v for x, v in e.items() if x != k}
            self.assertEqual(sg1(match(), triage={KEY: bad}, evidence=ev)["status"], "block", k)
        self.refused(INVALID, entry(note="x"))
        for k in US.EVIDENCE_FIELDS:
            bad = copy.deepcopy(e)
            del bad["evidence"][0][k]
            self.refused(INVALID, (bad, ev))

    def test_06_no_cve_to_consult(self):
        self.refused(INCONCLUSIVE, entry(cves=[]), match(related=()))

    def test_07_both_official_sources_needed_once_each(self):
        e, ev = entry()
        for items in ([], e["evidence"][:1], e["evidence"][1:], e["evidence"] + e["evidence"][:1], [e["evidence"][0]] * 2,
                      [dict(e["evidence"][0], source="blog"), e["evidence"][1]]):
            self.refused(INVALID, (dict(e, evidence=items), ev), says="one record per CVE")

    def test_08_files_altered_missing_or_elsewhere(self):
        e, ev = entry()
        p = e["evidence"][0]["path"]
        self.refused(INVALID, (e, {k: v for k, v in ev.items() if k != p}), says="file missing")
        self.refused(INVALID, (e, dict(ev, **{p: ev[p] + b" "})), says="hash differs")
        for path in ("docs/x.json", "security/candidates/evidence/../x.json", "/etc/passwd", None, f"{US.EVIDENCE_DIR}a/b/c.json"):
            bad = copy.deepcopy(e)
            bad["evidence"][0]["path"] = path
            self.refused(INVALID, (bad, dict(ev, **{str(path): ev[p]})), says="file missing")
            self.assertNotIn(path, US.evidence_paths({KEY: bad}))

    def test_09_records_of_another_cve_or_shape(self):
        for made in (entry(cve_doc(cvss(8.2), cve="CVE-2026-1")), entry(nvd_data=nvd_doc(8.2, cve="CVE-2026-1")), entry(b"not json"), entry(b"[]"),
                     entry(b'{"a":1,"a":2}'), entry(b'{"a":NaN}'), entry(nvd_data=dict(nvd_doc(8.2), totalResults=0)),
                     entry(nvd_data=dict(nvd_doc(8.2), timestamp="yesterday")), entry(cve_doc(cvss(11))), entry(cve_doc(cvss(True, "HIGH"))),
                     entry(cve_doc(cvss("8.2", "HIGH"))), entry(cve_doc({"cvssV3_1": 8.2})), entry(cve_doc("x")),
                     entry(b" " * (US.MAX_BYTES + 1)), entry(nvd_doc(8.2), cve_doc(cvss(8.2)))):
            self.refused(INVALID, made)
        good = json.dumps(cve_doc(cvss(8.2))).encode()
        self.assertEqual(self.judge(entry(good + b" "))["status"], "pass")
        self.refused(INVALID, entry(good + b" " * US.MAX_BYTES), says="too large")
        self.refused(INVALID, entry(b'{"containers": {}, ' + good[1:]), says="strict JSON")  # the last of two keys would win

    def test_10_inconclusive(self):
        for made in (entry(cve_doc(), nvd_doc()), entry(cve_doc(), nvd_doc(v2=[7.5])), entry(cve_doc({"cvssV2_0": {"baseScore": 5}}), nvd_doc(8.2)),
                     entry(cve_doc(cvss(8.2), state="REJECTED")), entry(cve_doc(cvss(8.2), state="RESERVED")), entry(cve_doc(cvss(8.2), tags=["disputed"])),
                     entry(nvd_data=nvd_doc(8.2, status="Rejected")), entry(nvd_data=nvd_doc(8.2, cveTags=[{"tags": ["disputed"]}])),
                     entry(cve_doc({"cvssV5_0": {"baseScore": 9.9}}, cvss(8.2)))):
            self.refused(INCONCLUSIVE, made)

    def test_11_age_and_time(self):
        for days in (8, -1):
            at = (F.NOW - dt.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            e, ev = entry(nvd_data=nvd_doc(8.2, at=at))
            for x in e["evidence"]:
                x["retrieved_at"] = at
            self.refused(INVALID, (e, ev), says="older than 7 days")
        self.refused(INVALID, entry(nvd_data=nvd_doc(8.2, at="2026-01-01T00:00:00Z")), says="retrieved_at is not the time")  # an old answer, dated today
        e, ev = entry()
        next(x for x in e["evidence"] if x["source"] == "cve")["retrieved_at"] = "2020-01-01T00:00:00Z"
        self.refused(INVALID, (e, ev), says="older than 7 days")

    def test_12_classification_is_computed_not_believed(self):
        for c in ("Low", "Medium", "Critical", "Unknown", "high", None, ""):
            self.refused(INVALID, entry(classification=c), says="the sources say High")
        self.refused(INVALID, entry(cve_doc(cvss(8.2, "LOW")), classification="Low", divergence=SPLIT), says="the sources say High")  # a label cannot lower a score
        self.assertEqual([US._label({"baseScore": 8.2, "baseSeverity": x}) for x in ("LOW", "CRITICAL", None)], ["High", "Critical", "High"])
        self.refused(INVALID, entry(cve_doc(cvss(3.1, "HIGH")), nvd_doc(3.1), classification="Low"), says="the sources say High")  # nor a score a label

    def test_13_divergence_must_be_explained_and_only_then(self):
        made = dict(cve_data=cve_doc(cvss(8.2)), nvd_data=nvd_doc(5.3))
        for text in (None, "", "they differ", " " * 200, 5):
            self.refused(INVALID, entry(**made, divergence=text), says="not explained")
        self.refused(INVALID, entry(divergence=SPLIT), says="must be null")
        self.refused(INVALID, entry(**made, classification="Medium", divergence=SPLIT), says="the sources say High")
        self.refused(INVALID, entry(), match(rel_cvss=[5.0]), says="not explained")  # the scanner's own data count as a source

    def test_14_justification_individual(self):
        for text in ("", "not affected", None, "x" * 79, " " * 300):
            self.refused(INVALID, entry(justification=text), says="justification")
        a, ev = entry()
        b, ev2 = entry(cve="CVE-2026-20002", fid="CGA-2", pkg="libother")
        ms = (match(), match(fid="CGA-2", pkg="libother", related=("CVE-2026-20002",)))
        b["justification"] = WHY.upper().replace(" ", "  ")
        r = sg1(*ms, triage={KEY: a, "CGA-2|libother": b}, evidence=ev | ev2)
        self.assertEqual(codes(r), [INVALID])
        b["justification"] = WHY.replace("DTD parser", "attribute parser")
        self.assertEqual(sg1(*ms, triage={KEY: a, "CGA-2|libother": b}, evidence=ev | ev2)["status"], "pass")


class CriticalAndExploited(Case):
    def test_01_critical_in_any_source(self):
        for made in (entry(cve_doc(cvss(9.8))), entry(nvd_data=nvd_doc(9.0)), entry(cve_doc(cvss(8.2), cvss(9.3, version="V4_0"))),
                     entry(cve_doc(cvss(8.2), adp=[cvss(9.1)])), entry(cve_doc(cvss(8.2, "CRITICAL"))),
                     entry(cve_doc(cvss(8.2), {"other": {"type": "vendor rating", "content": {"value": "Critical"}}}))):
            for c in ("High", "Critical", "Low"):
                self.refused("critical_present", (dict(made[0], classification=c, divergence=SPLIT), made[1]))

    def test_02_critical_known_to_the_scanner_needs_no_entry(self):
        for m in (match(rel_sev="Critical"), match(rel_cvss=[5.0, 9.8])):
            self.assertEqual(codes(sg1(m)), ["critical_present"])
            self.refused("critical_present", entry(divergence=SPLIT), m)

    def test_03_exploited(self):
        for made in (entry(nvd_data=nvd_doc(8.2, cisaExploitAdd="2026-12-01")), entry(cve_doc(cvss(8.2), adp=[{"other": {"type": "kev", "content": {}}}])),
                     entry(cve_doc(cvss(8.2), adp=[{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}}]))):
            self.refused("kev_present", made)
        for m in (match(rel_kev=True), match(kev=True)):
            self.assertEqual(codes(sg1(m)), ["kev_present"])
            self.refused("kev_present", entry(), m)

    def test_04_critical_is_reported_even_if_the_other_record_is_unusable(self):
        self.refused("critical_present", entry(cve_doc(cvss(9.8)), nvd_doc(status="Rejected")))
        self.refused("kev_present", entry(cve_doc(state="REJECTED"), nvd_doc(8.2, cisaExploitAdd="2026-12-01")))

    def test_05_one_critical_among_several_cves(self):
        a, ev = entry()
        b, ev2 = entry(cve_doc(cvss(9.8), cve="CVE-2026-20002"), nvd_doc(9.8, cve="CVE-2026-20002"), cve="CVE-2026-20002")
        both = dict(a, cves=[CVE, "CVE-2026-20002"], evidence=a["evidence"] + b["evidence"], divergence=SPLIT)
        self.refused("critical_present", (both, ev | ev2), match(related=(CVE, "CVE-2026-20002")))
        self.refused(INVALID, (a, ev), match(related=(CVE, "CVE-2026-20002")))  # leaving it out does not help
        c, ev3 = entry(cve_doc(cve="CVE-2026-20002"), nvd_doc(cve="CVE-2026-20002"), cve="CVE-2026-20002")  # the second one unscored
        self.refused(INCONCLUSIVE, (dict(both, evidence=a["evidence"] + c["evidence"], divergence=None), ev | ev3), match(related=(CVE, "CVE-2026-20002")))

    def test_06_an_unknown_entry_is_never_a_high_triage(self):
        e, ev = entry()
        for key in (KEY, FID):
            self.assertEqual(codes(sg1(match("High"), triage={key: e}, evidence=ev)), ["high_not_evaluated"])
        self.assertEqual(codes(sg1(match("Critical"), triage={KEY: e}, evidence=ev)), ["critical_present"])
        self.assertEqual(sg1(match("High"), triage={KEY: {}})["status"], "pass")  # the High rule itself is unchanged

    def test_07_a_repeated_match_cannot_hide_the_worst(self):
        for ms in ((match("Critical"), match("Low")), (match("Low"), match("Critical"))):
            self.assertIn("critical_present", codes(sg1(*ms)))
        self.assertIn("kev_present", codes(sg1(match("Low", kev=True), match("Low"))))
        self.assertEqual(codes(sg1(match(), match("Low"))), ["unknown_severity_not_evaluated"])


class Accepts(Case):
    def test_01_complete_evaluation_and_what_it_records(self):
        for score, c in ((8.2, "High"), (5.3, "Medium"), (2.0, "Low")):
            r = self.judge(entry(cve_doc(cvss(score)), nvd_doc(score), classification=c))
            self.assertEqual(r["status"], "pass", r["reasons"])
            got = r["evidence"]["unknown_severity"]
            self.assertEqual((got["found"], len(got["accepted"])), (1, 1))
            x = got["accepted"][0]
            self.assertEqual((x["id"], x["package"], x["version"], x["cves"], x["classification"], x["divergent"]), (FID, PKG, VER, [CVE], c, False))
            self.assertEqual([(s["source"], s["severities"]) for s in x["sources"]], [("cve", [c]), ("nvd", [c])])

    def test_02_explained_divergence_and_one_unscored_source(self):
        r = self.judge(entry(cve_doc(cvss(8.2)), nvd_doc(5.3), divergence=SPLIT))
        self.assertEqual((r["status"], r["evidence"]["unknown_severity"]["accepted"][0]["divergent"]), ("pass", True), r["reasons"])
        self.assertEqual(self.judge(entry(nvd_data=nvd_doc(status="Awaiting Analysis")))["status"], "pass")  # consulted, not yet scored

    def test_03_real_records(self):
        cve, nvd = (FIX / f"{CVE}.cve.json").read_bytes(), (FIX / f"{CVE}.nvd.json").read_bytes()
        self.assertEqual(US.read_cve(cve, CVE)["severities"], ["High", "High"])
        e, ev = entry(cve, nvd)
        now = dt.datetime(2026, 12, 23, 14, 0, tzinfo=dt.UTC)
        for x in e["evidence"]:
            x["retrieved_at"] = "2026-12-23T13:35:32Z"
        why, got = US.check([F.scan(match())], {KEY: e}, ev, block={"Critical"}, now=now)
        self.assertEqual((why, got["accepted"][0]["classification"]), ([], "High"))
        why, _ = US.check([F.scan(match())], {KEY: dict(e, classification="Medium")}, ev, block={"Critical"}, now=now)
        self.assertEqual(why[0][0], INVALID)

    def test_04_no_unknown_no_effect(self):
        r = sg1(match("Low"))
        self.assertEqual((r["status"], r["evidence"]["unknown_severity"]), ("pass", {"found": 0, "accepted": []}))


class ThroughThePipeline(ProbePipeline):
    """The evidence is read from the run's commit, never from the working tree."""

    class Tools(ProbeTools):
        def scan(self, tool, target, mount, db):
            if F.is_coverage(target):
                return F.coverage_answer(mount)
            return json.dumps(F.scan(*([match()] if target.startswith("docker-archive:") else []))).encode()

    def commit(self, made):
        e, ev = made
        t = self.repo / f"{BP.SPEC_DIR}/probe-b2.triage.json"
        t.write_text(json.dumps({KEY: e}))
        for p, data in ev.items():
            f = self.repo / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
            git(self.repo, "add", p)
        git(self.repo, "add", str(t))
        git(self.repo, "commit", "-qm", "triage")
        self.repin(self.pol)

    def refusal(self):
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=self.Tools())
        return cm.exception.code, str(cm.exception)

    def test_accepted_and_recorded(self):
        self.commit(entry())
        made, _ = self.run_bp(tools=self.Tools())
        sg1_result = json.loads(made["evidence"]["stages"]["SG1"][0])
        self.assertEqual(sg1_result["evidence"]["unknown_severity"]["accepted"][0]["id"], FID)

    def test_not_evaluated_and_critical(self):
        (self.repo / f"{BP.SPEC_DIR}/probe-b2.triage.json").write_text("{}")
        git(self.repo, "commit", "-qam", "no triage")
        self.repin(self.pol)
        code, msg = self.refusal()
        self.assertEqual(code, "stage_refused")
        self.assertIn("unknown_severity_not_evaluated", msg)
        self.commit(entry(cve_doc(cvss(9.8)), divergence=SPLIT))
        self.assertIn("critical_present", self.refusal()[1])

    def test_evidence_only_in_the_working_tree_refused(self):
        made = entry()
        self.commit(made)
        for p in made[1]:
            git(self.repo, "rm", "-q", "--cached", p)
        git(self.repo, "commit", "-qm", "evidence removed")
        from test_security_gate_sign3gh import context
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()
        self.assertEqual(self.refusal()[0], "source_unreadable")


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only
    setattr(ThroughThePipeline, _name, None)
del ProbePipeline


class Collector(unittest.TestCase):
    class Answer(io.BytesIO):
        status = 200

    def opener(self, answers, seen=None):
        def go(req, timeout):
            if seen is not None:
                seen.append((req.full_url, dict(req.headers)))
            a = answers["nvd" if "nist.gov" in req.full_url else "cve"]
            if isinstance(a, Exception):
                raise a
            return self.Answer(a)
        return go

    def test_01_two_fixed_addresses_and_entry_items(self):
        seen, ans = [], {"cve": json.dumps(cve_doc(cvss(8.2))).encode(), "nvd": json.dumps(nvd_doc(8.2)).encode()}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(COL, "ROOT", Path(d)):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(COL.main([CVE, "--out", US.EVIDENCE_DIR + "probe-b2"], opener=self.opener(ans, seen), now=lambda: F.NOW), 0)
            items = json.loads(out.getvalue())
            for x in items:
                self.assertEqual(set(x), US.EVIDENCE_FIELDS)
                self.assertEqual((Path(d) / x["path"]).read_bytes(), ans[x["source"]])
        self.assertEqual([u for u, _ in seen], [US.SOURCES[s].format(cve=CVE) for s in ("cve", "nvd")])
        self.assertEqual({h["User-agent"] for _, h in seen}, {"pdr-security-gate"})
        self.assertFalse(any("uthorization" in h or "piKey" in k for _, h in seen for k in h))

    def test_02_fails_without_writing(self):
        good = json.dumps(cve_doc(cvss(8.2))).encode()
        for nvd in (OSError("down"), b"<html>", json.dumps(nvd_doc(8.2, cve="CVE-2026-1")).encode()):
            with self.assertRaises((OSError, US.Refused)):
                COL.collect(CVE, opener=self.opener({"cve": good, "nvd": nvd}))
        for bad in ("CVE-1", "CVE-2026-1234&x=1", "../x", "CVE-2026-1234\n", ""):
            with self.assertRaises(ValueError):
                COL.collect(bad, opener=self.opener({}))
        self.assertIsNone(COL._NoRedirect().redirect_request(object(), None, 302, "", {}, "https://example.org"))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            COL.main([CVE, "--out", "docs"], opener=self.opener({}))


class Scope(unittest.TestCase):
    def test_01_neutral_and_not_in_a_workflow(self):
        for f in ("gate/unknown_severity.py", "severity_evidence.py"):
            text = (ROOT / "tools/security" / f).read_text().lower()
            for word in ("probe-b2", "duckdb", "gcp", "google", "aws", "azure", "chainguard"):
                self.assertNotIn(word, text, f)
        for w in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("severity_evidence", w.read_text())

    def test_02_history_of_the_other_candidates(self):
        """Findings the rule would ask about in the committed scans; every one relates exactly one CVE."""
        want = {"python-base": 0, "pipeline": 0, "api": 0, "generator": 0, "hapi": 1, "postgres-base": 5, "legacy-db": 5}
        for name, n in want.items():
            scan = SC.load(ROOT / f"docs/evidence/v0.3.0/images/scan/{name}.grype.json.gz")
            got = US.unknown_matches([scan])
            self.assertEqual((len(got), all(len(x["cves"]) == 1 for x in got.values())), (n, True), name)

    def test_03_only_the_address_pattern_is_relaxed_for_official_records(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(check_repo, "ROOT", Path(d)):
            for p in (US.EVIDENCE_DIR + "x/a.json", "docs/a.json"):
                (Path(d) / p).parent.mkdir(parents=True, exist_ok=True)
                (Path(d) / p).write_text('{"source": "nvd' + "@" + 'nist.gov"}\n{"k": "' + "AKIA" + "ABCDEFGHIJKLMNOP" + '"}\n')
            got = check_repo.check_sensitive([US.EVIDENCE_DIR + "x/a.json", "docs/a.json"])
        self.assertEqual(len([g for g in got if g.startswith("docs/")]), 2, got)
        mine = [g for g in got if g.startswith(US.EVIDENCE_DIR)]
        self.assertEqual((len(mine), any("e-mail" in g for g in mine)), (1, False), got)


if __name__ == "__main__":
    unittest.main()

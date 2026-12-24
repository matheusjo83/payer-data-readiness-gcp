"""Triage of the known findings of the probe base (doc 73, replacing doc 69's for the previous base): individual, bound
to the signed SBOM, the official records and the base digest, and never an exemption for a Critical, exploited, new or
inconclusive finding. Offline: committed evidence only; no scan of this base has run."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from tools.security import verify_image_signature as V  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import unknown_severity as US  # noqa: E402

SPECS = ROOT / "security" / "candidates"
TRIAGE = json.loads((SPECS / "probe-b2.triage.json").read_text())
ENTRIES = {k: v for k, v in TRIAGE.items() if "|" in k}
UNKNOWN = {k: v for k, v in ENTRIES.items() if US.is_entry(v)}
HIGH = {k: v for k, v in ENTRIES.items() if k not in UNKNOWN}
EVIDENCE = {p: (ROOT / p).read_bytes() for p in US.evidence_paths(TRIAGE)}
COLLECTED = min(dt.datetime.fromisoformat(e["retrieved_at"].replace("Z", "+00:00")) for v in UNKNOWN.values() for e in v["evidence"])
SOON = COLLECTED + dt.timedelta(hours=1)
EXPAT = ("libexpat1", "2.11.0-r0")


def finding(fid: str, cve: str, pkg: tuple, severity: str, *, related=(), kev=False) -> dict:
    m = F.match(fid, *pkg, severity)
    m["artifact"]["type"] = "apk"
    m["relatedVulnerabilities"] = [{"id": cve, "severity": "Unknown", "knownExploited": [{"cve": cve}] if kev else [],
                                    "cvss": [{"version": "3.1", "metrics": {"baseScore": s}} for s in related]}]
    return m


# what the scanner is expected to report [H]: the vendor's advisories for linux/amd64, for the package and its origin, and
# NVD where the vendor is silent
KNOWN = [finding(k.split("|")[0], v["cve"], (k.split("|")[1], v["version"]), "High") for k, v in HIGH.items()] + \
        [finding(v["id"], v["cves"][0], (v["package"], v["version"]), "Unknown") for v in UNKNOWN.values()] + \
        [finding("CGA-63cx-pp5h-g7v3", "CVE-2026-137951", EXPAT, "Medium"), finding("CGA-gprm-jj6v-qrhg", "CVE-2026-139881", EXPAT, "Medium"),
         finding("CVE-2026-6238", "CVE-2026-6238", ("glibc-2.44", "2.44-r39"), "Medium"), finding("CVE-2026-3184", "CVE-2026-3184", ("libuuid", "2.42.4-r4"), "Medium"),
         finding("CGA-9353-957v-cmhp", "CVE-2026-152923", ("sqlite-libs", "3.55.0-r0"), "Medium")]


class Content(unittest.TestCase):
    def test_01_exactly_the_known_findings(self):
        self.assertEqual({(k, v["cve"]) for k, v in HIGH.items()}, {
            ("CGA-v8pw-cvpg-43wc|libexpat1", "CVE-2026-137992"), ("CGA-vhgq-gjxj-mxx9|libexpat1", "CVE-2026-137992"),
            ("CGA-q5jg-3m24-m822|libexpat1", "CVE-2026-141595"), ("CGA-rx9x-336j-gvcq|libexpat1", "CVE-2026-141595"),
            ("CGA-9w7c-fxr5-8gfq|libexpat1", "CVE-2026-141596"), ("CGA-wq9c-p8g2-w4q7|libexpat1", "CVE-2026-141596"),
            ("CVE-2026-5435|glibc-2.44", "CVE-2026-5435"), ("CVE-2026-5435|glibc-2.44-locale-posix", "CVE-2026-5435"), ("CVE-2026-5435|ld-linux-2.44", "CVE-2026-5435"),
            ("CVE-2026-154739|sqlite-libs", "CVE-2026-154739"), ("CVE-2026-154740|sqlite-libs", "CVE-2026-154740")})  # doc 102
        self.assertEqual({(k, *v["cves"], v["classification"]) for k, v in UNKNOWN.items()}, {
            ("CGA-mc7p-cj9w-hx64|libexpat1", "CVE-2026-154165", "High"), ("CGA-4cjg-6276-qv2j|libstdc++", "CVE-2026-125709", "Medium"),
            ("CGA-mxrq-8359-fj56|libstdc++", "CVE-2026-115456", "Low")})

    def test_02_no_blanket_key(self):
        self.assertEqual(set(TRIAGE) - set(ENTRIES), {"_about", "_base", "_assessed_at", "_source", "_run_conditions", "_assessments"})

    def test_03_every_cve_has_its_own_justification(self):
        a = TRIAGE["_assessments"]
        self.assertEqual(set(a), {v["cve"] for v in HIGH.values()})
        texts = [x["justification"] for x in a.values()] + [v["justification"] for v in UNKNOWN.values()]
        self.assertEqual((len(texts), len(set(texts)), min(map(len, texts)) > US.MIN_TEXT), (9, 9, True))
        for cve, x in a.items():
            holding = {k.split("|")[1] for k, v in HIGH.items() if v["cve"] == cve and v["vulnerable_code_in_package"]}
            self.assertEqual((x["class"], set(x["code_in"])), ("not_reached", holding))
            self.assertTrue(x["fix"] and x["severity"] and x["evidence"][0].endswith(cve))

    def test_04_bound_to_the_base_and_the_signed_sbom(self):
        """SG1 does not compare the version of a High finding. If the base changes, this fails and the triage is redone."""
        froms = re.findall(r"(?m)^FROM (\S+)", (ROOT / "candidates/probe-b2/Dockerfile").read_text())
        self.assertEqual(froms, [TRIAGE["_base"]])
        st = json.loads(base64.b64decode(json.loads(V.load(V.DOCUMENTS)["reg/manifest.att.2"])["payload"]))
        self.assertEqual(st["subject"][0]["digest"], {"sha256": V.MANIFEST.removeprefix("sha256:")})
        sbom = {(p["name"], p.get("versionInfo")) for p in st["predicate"]["packages"]}
        for k, v in ENTRIES.items():
            self.assertIn((k.split("|")[1], v["version"]), sbom)
        refs = [r["referenceLocator"] for p in st["predicate"]["packages"] if p["name"] == "libexpat1" for r in p.get("externalRefs", [])]
        self.assertTrue(any("origin=expat" in r for r in refs))  # why both advisory families are listed

    def test_05_only_the_probe_uses_it(self):
        self.assertEqual(json.loads((SPECS / "probe-b2.json").read_text())["triage"], "security/candidates/probe-b2.triage.json")
        self.assertIsNone(json.loads((SPECS / "duckdb-d.json").read_text())["triage"])  # R1: no reuse without its own review
        self.assertEqual({str(p.relative_to(ROOT)) for p in (SPECS / "evidence").rglob("*") if p.is_file()},
                         set(EVIDENCE) | {e for a in TRIAGE["_assessments"].values() for e in a["evidence"] if e.startswith("security/")})

    def test_06_the_probe_loads_none_of_the_affected_modules(self):
        code = ("import runpy,sys; runpy.run_path(sys.argv[1], run_name='probe'); "
                "print([m for m in ('pyexpat','xml','xml.parsers.expat','plistlib','sqlite3','_sqlite3','ctypes','_ctypes') if m in sys.modules])")
        r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "candidates/probe-b2/probe.py")], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "[]"), r.stderr)

    def test_07_no_official_record_is_critical_or_exploited(self):
        for v in UNKNOWN.values():
            for e in v["evidence"]:
                r = US.READERS[e["source"]](EVIDENCE[e["path"]], e["cve"])
                self.assertTrue(r["severities"] and "Critical" not in r["severities"] and not r["exploited"] and not r["v2_only"])


class Bound(unittest.TestCase):
    """The two SQLite findings of window E (doc 102): bound to exact files and to one snapshot, for the time of the window. SG1 reads the key only; these
    tests, the hashes in the policy and the grants keep the binding."""
    KEYS = ("CVE-2026-154739|sqlite-libs", "CVE-2026-154740|sqlite-libs")
    REACH = json.loads((ROOT / "docs/evidence/window-e/static-reach-sqlite.json").read_text())

    def test_01_bound_to_the_files_and_the_snapshot(self):
        sha = lambda f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest()  # noqa: E731
        now = {"base": V.INDEX, "base_manifest_amd64": V.MANIFEST, "recipe": sha("candidates/probe-b2/Dockerfile"), "probe": sha("candidates/probe-b2/probe.py"),
               "inventory": sha("candidates/probe-b2/inventory.json"), "snapshot": json.loads((ROOT / BP.DB_LOCATOR).read_text())["sha256"]}
        for k in self.KEYS:
            self.assertEqual(ENTRIES[k]["bound_to"], now, "a bound value changed: the triage is void and has to be done again")
            self.assertTrue(all(w in ENTRIES[k]["void_if"] for w in ("bound_to", "valid_until", "Critical", "exploitation", "fixed package")))
        self.assertEqual({k for k, v in ENTRIES.items() if v["version"] == "3.55.0-r0"}, set(self.KEYS))

    def test_02_valid_only_during_the_window(self):
        p = json.loads((ROOT / P.POLICY_PATH).read_text())
        self.assertTrue(p["tool_grants"], "the window is closed: these two entries leave with it")
        for k in self.KEYS:
            self.assertEqual({g["valid_until"] for g in p["tool_grants"]}, {ENTRIES[k]["valid_until"]})
        self.assertEqual({g["db"]["sha256"] for g in p["tool_grants"] if g["db"]}, {ENTRIES[k]["bound_to"]["snapshot"] for k in self.KEYS})
        self.assertEqual([b["dockerfile_sha256"] for b in p["build_authorizations"]], [ENTRIES[self.KEYS[0]]["bound_to"]["recipe"]])

    def test_03_official_records(self):
        for k in self.KEYS:
            cve = k.split("|")[0]
            for src in ("cve", "nvd"):
                data = (SPECS / f"evidence/probe-b2/{cve}.{src}.json").read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), ENTRIES[k]["records"][src])
                r = US.READERS[src](data, cve)
                self.assertEqual((set(r["severities"]) - {"High"}, bool(r["severities"]), bool(r["exploited"])), (set(), True, False), (cve, src))
            a = json.loads((SPECS / f"evidence/probe-b2/{cve}.cve.json").read_text())["containers"]["cna"]
            self.assertEqual([v["lessThanOrEqual"] for x in a["affected"] for v in x["versions"]], ["3.55.0"])
            self.assertIn("FTS5", a["descriptions"][0]["value"])

    def test_04_static_analysis_of_these_files(self):
        r = self.REACH
        self.assertEqual((r["conclusive"], r["reached"], r["control_found"]), (True, False, True))
        self.assertEqual(r["program_sha256"], ENTRIES[self.KEYS[0]]["bound_to"]["probe"])
        self.assertEqual([Path(x).name.split(".")[0] for x in r["linked_to_the_library"]], ["_sqlite3"])
        st = json.loads(base64.b64decode(json.loads(V.load(V.DOCUMENTS)["reg/manifest.att.2"])["payload"]))
        signed = {f"{p['name']}-{p['versionInfo']}.apk" for p in st["predicate"]["packages"] if any(e["referenceLocator"].startswith("pkg:apk") for e in p.get("externalRefs", []))}
        self.assertEqual(set(r["packages"]), signed)  # every package of the signed list, in its exact version

    def test_05_every_program_the_probe_starts_is_the_probe_or_one_print(self):
        text = (ROOT / "candidates/probe-b2/probe.py").read_text()
        self.assertEqual(sorted(re.findall(r"= execute\((.+)\)\n", text)), ['HEALTH_COMMAND[0], HEALTH_COMMAND[1:], {}', 'PYTHON, ["-I", os.path.abspath(__file__), "--proxies"], planted',
                                                                              "PYTHON, code, {}", "path, code, {}"])
        self.assertIn("""code = os.path.join(AREA, "program"), ["-I", "-c", "print('ran')"]""", text)
        self.assertEqual(len(re.findall(r"os\.(?:exec|spawn|posix_spawn|popen|system)", text)), 1)  # only the one inside `execute`

    def test_06_only_this_package_and_only_while_not_worse(self):
        for k in self.KEYS:
            cve = k.split("|")[0]
            hit = lambda pkg, sev, **kw: Gate.sg1(None, [*KNOWN, finding(cve, cve, pkg, sev, **kw)])  # noqa: E731
            lib = ("sqlite-libs", "3.55.0-r0")
            self.assertEqual(hit(lib, "High"), ("pass", set()))
            self.assertEqual(hit(("sqlite", "3.55.0-r0"), "High"), ("block", {"high_not_evaluated"}))
            self.assertEqual(hit(lib, "Critical"), ("block", {"critical_present"}))
            own = finding(cve, cve, lib, "High")
            own["vulnerability"]["knownExploited"] = [{"cve": cve}]  # where the scanner puts it: the finding is the CVE itself
            self.assertEqual(Gate.sg1(None, [*KNOWN, own]), ("block", {"kev_present"}))
            self.assertEqual(hit(lib, "Unknown")[0], "block")  # not an evaluation of an Unknown


class Records(unittest.TestCase):
    """The committed records through the rule, at the times that matter."""

    def codes(self, at, triage=TRIAGE, evidence=EVIDENCE):
        why, got = US.check([F.scan(*KNOWN)], triage, evidence, block={"Critical"}, now=at)
        return {c for c, _ in why}, len(got["accepted"])

    def test_01_valid_for_seven_days_and_no_longer(self):
        self.assertEqual(self.codes(SOON), (set(), 3))
        self.assertEqual(self.codes(COLLECTED + US.MAX_AGE - dt.timedelta(minutes=5)), (set(), 3))
        self.assertEqual(self.codes(COLLECTED + US.MAX_AGE + dt.timedelta(minutes=5)), ({"unknown_severity_evidence_invalid"}, 0))

    def test_02_another_classification_version_or_record_refused(self):
        key = "CGA-mc7p-cj9w-hx64|libexpat1"
        for change in ({"classification": "Medium"}, {"version": "2.12.0-r0"}, {"cves": ["CVE-2026-141595"]}):
            self.assertEqual(self.codes(SOON, dict(TRIAGE, **{key: dict(TRIAGE[key], **change)})), ({"unknown_severity_evidence_invalid"}, 2))
        p = TRIAGE[key]["evidence"][0]["path"]
        self.assertEqual(self.codes(SOON, evidence=dict(EVIDENCE, **{p: EVIDENCE[p] + b" "}))[1], 2)


class Gate(ProbePipeline):
    """The committed triage through the unchanged SG1, with the scanner's expected output."""

    def sg1(self, matches):
        inp = F.sg1_inputs(conventional=F.scan(*matches))
        pol = F.policy()
        when = {"scanned_at": F.iso(SOON)}
        for x in inp["results"].values():
            x["descriptor"]["db"]["status"]["built"] = F.iso(SOON - dt.timedelta(hours=2))
        scans = {k: F.sg1_inspect.scan_record(k, inp["results"][k], target_sha256=s["target"]["sha256"], **when)
                 for k, s in inp["scans"].items()}
        r = F.sg1_inspect.check("probe", inventory=inp["inventory"], scans=scans, results=inp["results"], pol=pol, triage=TRIAGE,
                                image_policy={}, conventional_target=F.CONV_TARGET, now=SOON, triage_evidence=EVIDENCE)
        return r["status"], {x["code"] for x in r["reasons"]}

    def test_01_the_known_findings_pass(self):
        self.assertEqual(self.sg1(KNOWN), ("pass", set()))

    def test_02_anything_else_still_refuses(self):
        for extra, code in ((finding("CGA-aaaa-bbbb-cccc", "CVE-2026-1", EXPAT, "High"), "high_not_evaluated"),
                            (finding("CGA-v8pw-cvpg-43wc", "CVE-2026-137992", ("other", "1"), "High"), "high_not_evaluated"),
                            (finding("CGA-aaaa-bbbb-cccc", "CVE-2026-1", EXPAT, "Unknown"), "unknown_severity_not_evaluated"),
                            (finding("CGA-aaaa-bbbb-cccc", "CVE-2026-1", EXPAT, "Critical"), "critical_present"),
                            (finding("CGA-9353-957v-cmhp", "CVE-2026-152923", ("sqlite-libs", "3.55.0-r0"), "Unknown"), "unknown_severity_not_evaluated")):
            self.assertEqual(self.sg1([*KNOWN, extra]), ("block", {code}))

    def test_03_rescored_critical_exploited_or_high(self):
        base = [m for m in KNOWN if m["vulnerability"]["id"] != "CGA-mc7p-cj9w-hx64"]
        new = lambda sev, **kw: [*base, finding("CGA-mc7p-cj9w-hx64", "CVE-2026-154165", EXPAT, sev, **kw)]  # noqa: E731
        self.assertEqual(self.sg1(new("Unknown", related=[9.8])), ("block", {"critical_present"}))
        self.assertEqual(self.sg1(new("Unknown", kev=True)), ("block", {"kev_present"}))
        self.assertEqual(self.sg1(new("Critical")), ("block", {"critical_present"}))
        # the vendor publishes a High score: an Unknown entry is not a High triage, so a new assessment is due (doc 73 §5)
        self.assertEqual(self.sg1(new("High")), ("block", {"high_not_evaluated"}))

    def test_04_the_pipeline_reads_the_committed_evidence(self):
        class Tools(ProbeTools):
            def scan(self, tool, target, mount, db):
                return json.dumps(F.scan(*(KNOWN if target.startswith("docker-archive:") else []))).encode()
        with self.assertRaises(BP.PipelineError) as cm:  # the test clock is far from the collection: the age rule fires
            self.run_bp(tools=Tools())
        self.assertIn("unknown_severity_evidence_invalid", str(cm.exception))
        self.assertNotIn("high_not_evaluated", str(cm.exception))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only
    if _name not in vars(Gate):
        setattr(Gate, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()

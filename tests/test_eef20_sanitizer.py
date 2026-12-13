"""EEF-20 sanitization of new GCP evidence (A-20 §7), adversarial and EEF-17 regression tests.

Every sensitive-looking value is synthetic and assembled at run time, so no literal value sits in
this file (check_repo scans it).
"""

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security import evidence_sanitizer as ES  # noqa: E402
from tools.security.evidence_sanitizer import EvidenceSanitizer, SanitizationError  # noqa: E402

AT = "@"
IP = ".".join(["8", "8", "4", "4"])
IP2 = ".".join(["9", "9", "9", "9"])
IP6 = ":".join(["2001", "4860", "4860", "0", "0", "0", "0", "8888"])
USER = "someone" + AT + "corp-mail.net"
SA = "cdc-reader" + AT + "pdr-s02b-0f0f0f.iam.gserviceaccount.com"
UUID = "1b2c3d4e-0000-4000-8000-00000000c0de"
UUID2 = "1b2c3d4e-0000-4000-8000-00000000beef"
TOKEN = "ya29." + "c.SyntheticNeverReal_" + "Qw" * 20
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ4In0xxxx" + "." + "c2lnbmF0dXJl"
APIKEY = "AIza" + "S" * 35
PROJNUM = "1234" + "5678" + "9012"
BILLING = "-".join(["0A1B2C", "3D4E5F", "6A7B8C"])
SIG = "X-Goog-" + "Signature=" + "ab12" * 8


def clean(obj, secrets=None):
    s = EvidenceSanitizer(secrets)
    out = s.sanitize(obj)
    return s, out


def dump(o) -> str:
    return json.dumps(o, ensure_ascii=False)


class Categories(unittest.TestCase):
    def test_source_ips_pseudonymized_and_private_kept(self):
        s, out = clean({"callerIp": IP, "note": f"from {IP} and {IP6}", "private": "10.0.0.5", "loop": "127.0.0.1", "doc": "192.0.2.7"})
        self.assertEqual(out["callerIp"], "<ip-1>")
        self.assertEqual(out["note"], "from <ip-1> and <ip-2>")
        self.assertEqual((out["private"], out["loop"], out["doc"]), ("10.0.0.5", "127.0.0.1", "192.0.2.7"))

    def test_operation_ids(self):
        cases = [f"operations/create_project.global.{'7' * 19}", f"operations/acat.p2-<project-number>-{UUID}",
                 "databases/x/operations/" + "AbCdEf0123456789_" * 2, f"kind: sql#operation\\nname: {UUID}\\n"]
        _s, out = clean(cases)
        self.assertNotIn(UUID, dump(out))
        self.assertNotIn("7" * 19, dump(out))
        self.assertTrue(all("<operation-" in x for x in out), out)
        self.assertIn("operations/create_project.global.<operation-", out[0])

    def test_resource_ids_and_ducklake_allowlist(self):
        _s, out = clean({"budget": f"billingAccounts/<b>/budgets/{UUID}", "lake": f"s3://x/ducklake-{UUID}.parquet"})
        self.assertEqual(out["budget"], "billingAccounts/<b>/budgets/<resource-id-1>")
        self.assertEqual(out["lake"], f"s3://x/ducklake-{UUID}.parquet")

    def test_principals(self):
        _s, out = clean({"principalEmail": USER, "member": "serviceAccount:" + SA, "msg": f"user {USER} granted to {SA}",
                         "ok": "reviewer" + AT + "example.com"})
        self.assertEqual(out["principalEmail"], "<principal-1>")
        self.assertEqual(out["member"], "serviceAccount:<service-account-1>")
        self.assertEqual(out["msg"], "user <principal-1> granted to <service-account-1>")
        self.assertEqual(out["ok"], "reviewer" + AT + "example.com")

    def test_tokens_and_credential_fragments(self):
        s, out = clean({"stderr": f"Authorization: Bearer {TOKEN}", "jwt": JWT, "k": f"key {APIKEY}", "access_token": "anything-goes",
                        "url": f"https://x.example/?password=hunter22&ok=1", "pem": "-----BEGIN " + "PRIVATE KEY-----\nMIIB\n-----END " + "PRIVATE KEY-----"},
                       secrets=[TOKEN])
        text = dump(out)
        for bad in (TOKEN, TOKEN[:20], JWT, APIKEY, "anything-goes", "hunter22", "MIIB"):
            self.assertNotIn(bad, text)
        self.assertEqual(out["access_token"], "<redacted>")

    def test_sensitive_urls_and_service_urls(self):
        _s, out = clean({"signed": f"https://storage.googleapis.com/b/o?{SIG}&X-Goog-Expires=60",
                         "plain": "https://sqladmin.googleapis.com/v1/projects/<p>/instances?filter=x",
                         "run": "https://svc-abcdefghij-uc" + ".a.run" + ".app/path"})
        self.assertEqual(out["signed"], "https://storage.googleapis.com/b/o?<redacted-query>")
        self.assertEqual(out["plain"], "https://sqladmin.googleapis.com/v1/projects/<p>/instances?filter=x")
        self.assertEqual(out["run"], "https://<service-url>/path")

    def test_http_headers(self):
        _s, out = clean({"headers": {"Authorization": f"Bearer {TOKEN}", "Cookie": "sid=1", "Content-Type": "application/json",
                                     "X-Goog-Request-Id": "abc", "Retry-After": "2"}})
        self.assertEqual(out["headers"], {"Authorization": "<redacted-header>", "Cookie": "<redacted-header>",
                                          "Content-Type": "application/json", "X-Goog-Request-Id": "<redacted-header>", "Retry-After": "2"})

    def test_metadata_and_error_messages(self):
        _s, out = clean({"error": {"message": f"Permission denied for {SA} on projects/{PROJNUM} billing {BILLING}",
                                   "details": [{"reason": "IAM_PERMISSION_DENIED", "metadata": {"permission": "cloudsql.instances.get"}}]}})
        msg = out["error"]["message"]
        for bad in (SA, PROJNUM, BILLING):
            self.assertNotIn(bad, msg)
        self.assertEqual(out["error"]["details"][0]["metadata"]["permission"], "cloudsql.instances.get")

    def test_encoded_and_nested(self):
        inner = json.dumps({"callerIp": IP, "principalEmail": USER})
        b64 = base64.b64encode(inner.encode()).decode()
        doubly = json.dumps({"payload": json.dumps({"stderr": f"Deleted budget [{UUID}]."})})
        _s, out = clean({"blob": b64, "stderr": doubly, "deep": {"a": [{"b": {"c": f"ip {IP}"}}]}})
        text = dump(out)
        for bad in (IP, USER, UUID, b64):
            self.assertNotIn(bad, text)
        self.assertEqual(out["blob"], "<redacted-encoded>")
        self.assertEqual(out["deep"]["a"][0]["b"]["c"], "ip <ip-1>")

    def test_dropped_user_agent_and_network_fields(self):
        _s, out = clean({"requestMetadata": {"callerIp": IP, "callerSuppliedUserAgent": "gcloud/1.0 user-host",
                                             "callerNetwork": "//compute/networks/x"}})
        self.assertEqual(out["requestMetadata"]["callerSuppliedUserAgent"], "<redacted>")
        self.assertEqual(out["requestMetadata"]["callerNetwork"], "<redacted>")


class Preservation(unittest.TestCase):
    def test_metrics_timestamps_units_and_structure(self):
        doc = {"metric": "cloudsql.googleapis.com/database/disk/bytes_used", "unit": "bytes", "interval_s": 60,
               "points": [{"t": "2026-01-01T00:12:00Z", "value": 2.5e9}, {"t": "2026-01-01T00:13:00Z", "value": 2.6e9}],
               "ok": True, "missing": None, "method": "monitoring.timeSeries.list", "status": 403, "zone": "us-central1-a",
               "digest": "f" * 64, "commit": "a" * 40, "placeholder": "<s02b-project>", "version": "POSTGRES_16"}
        _s, out = clean(doc)
        self.assertEqual(out, doc)

    def test_pseudonyms_consistent_and_distinct(self):
        s = EvidenceSanitizer()
        a = s.sanitize({"x": IP, "y": USER})
        b = s.sanitize({"x": IP, "z": IP2, "y": USER, "w": f"budgets/{UUID}", "v": f"budgets/{UUID2}"})
        self.assertEqual(a["x"], b["x"])
        self.assertEqual(a["y"], b["y"])
        self.assertNotEqual(b["x"], b["z"])
        self.assertNotEqual(b["w"], b["v"])

    def test_report_has_counts_only(self):
        s, _ = clean({"callerIp": IP, "principalEmail": USER})
        text = dump(s.report())
        self.assertNotIn(IP, text)
        self.assertNotIn(USER, text)
        self.assertEqual(s.report()["pseudonyms"], {"ip": 1, "principal": 1})


class FailSafe(unittest.TestCase):
    def test_unsupported_types_refused(self):
        for bad in ({"b": b"bytes"}, {"s": {1, 2}}, {"o": object()}, {1: "non-string key"}):
            with self.assertRaises(SanitizationError):
                EvidenceSanitizer().sanitize(bad)

    def test_depth_and_size_limits(self):
        deep = {}
        cur = deep
        for _ in range(ES.MAX_DEPTH + 2):
            cur["n"] = {}
            cur = cur["n"]
        with self.assertRaises(SanitizationError):
            EvidenceSanitizer().sanitize(deep)
        with self.assertRaises(SanitizationError):
            EvidenceSanitizer().sanitize("x" * (ES.MAX_STRING + 1))

    def test_persist_writes_nothing_when_verification_fails(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "e.json"
            p.write_text("previous\n")
            s = EvidenceSanitizer()
            s.sanitize = lambda o: o      # a broken sanitizer: the independent verification must still refuse
            with self.assertRaises(SanitizationError):
                s.persist({"callerIp": IP}, p)
            self.assertEqual(p.read_text(), "previous\n")
            self.assertEqual(sorted(x.name for x in Path(t).iterdir()), ["e.json"])

    def test_persist_atomic_and_clean(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "sub" / "e.json"
            rep = EvidenceSanitizer(secrets=[TOKEN]).persist({"callerIp": IP, "h": {"headers": {"Authorization": TOKEN}}, "v": 1.5}, p)
            text = p.read_text()
            self.assertNotIn(IP, text)
            self.assertNotIn(TOKEN, text)
            self.assertIn('"v": 1.5', text)
            self.assertEqual(rep["policy"], "eef-20/1.0")

    def test_kit_verifier_is_independent(self):
        s = EvidenceSanitizer()
        self.assertIn("kit: resource uuid", s.findings({"x": f"id {UUID}"}))
        self.assertEqual(s.findings({"x": f"ducklake-{UUID}.parquet", "ip": "10.0.0.1"}), [])


class Eef17Regression(unittest.TestCase):
    """Synthetic replicas of the five EEF-17 exposure shapes must come out clean."""

    def test_incident_shapes(self):
        journal = {"cmd": "gcloud billing budgets delete", "rc": 0, "s": 1.7,
                   "stderr": f"Deleted budget [{UUID}].\nCreated [billingAccounts/<billing-account>/budgets/{UUID2}].",
                   "stdout": json.dumps([{"protoPayload": {"requestMetadata": {"callerIp": IP}, "methodName": "SetIamPolicy"}}])}
        firestore = {"name": "projects/<spike-project>/databases/pdr-g08-leases", "uid": UUID, "type": "FIRESTORE_NATIVE"}
        ops = {"a": f"Waiting for [operations/create_project.global.{'5' * 19}]",
               "b": "operation: projects/<p>/databases/x/operations/" + "Qx9" * 15,
               "c": f"kind: sql#operation\\nname: {UUID}\\noperationType: CREATE"}
        s, out = clean({"journal": journal, "firestore": firestore, "ops": ops})
        self.assertEqual(s.findings(out), [])
        text = dump(out)
        for bad in (UUID, UUID2, IP, "5" * 19, "Qx9" * 15):
            self.assertNotIn(bad, text)
        self.assertEqual(out["firestore"]["type"], "FIRESTORE_NATIVE")
        self.assertEqual(out["journal"]["rc"], 0)

    def test_committed_campaign_evidence_is_clean(self):
        dirs = ["docs/evidence/v0.3.0/g08", "docs/evidence/v0.3.0/s01", "docs/evidence/v0.4.0/s02", "docs/evidence/s02b-offline",
                "docs/evidence/eef/retro", "tests/fixtures/s02b"]
        found = {}
        for d in dirs:
            for p in sorted((ROOT / d).rglob("*")):
                if p.is_file() and p.suffix in (".json", ".jsonl", ".log", ".md", ".csv", ".txt", ".html", ".svg"):
                    k = ES.scan_file(p)
                    if k:
                        found[str(p.relative_to(ROOT))] = k
        self.assertEqual(found, {})


if __name__ == "__main__":
    unittest.main()

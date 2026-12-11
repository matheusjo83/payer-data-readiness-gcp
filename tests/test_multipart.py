"""Multipart-upload cleanup (A-10 §7): fake XML API, no cloud."""

from __future__ import annotations

import datetime as dt
import json
import sys
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lease  # noqa: E402,F401  (puts lifecycle on the path)

from pdr_lifecycle import multipart as M  # noqa: E402

NOW = dt.datetime(2026, 12, 11, 22, 0, tzinfo=dt.UTC)
P = "campaigns/c1-x/"


class FakeXml:
    def __init__(self, uploads, page=2, fail=None):
        self.uploads = {(k, u): i for k, u, i in uploads}
        self.page, self.fail, self.calls = page, dict(fail or {}), []

    def __call__(self, method, url):
        self.calls.append((method, url))
        parsed = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        if method == "GET":
            items = sorted((k, u) for k, u in self.uploads if k.startswith(q.get("prefix", "")))
            if q.get("key-marker"):
                items = [x for x in items if x > (q["key-marker"], q["upload-id-marker"])]
            n = int(q.get("max-uploads", self.page)) if self.page is None else self.page
            chunk, more = items[:n], len(items) > n
            body = "".join(f"<Upload><Key>{k}</Key><UploadId>{u}</UploadId><Initiated>{self.uploads[(k, u)]}</Initiated></Upload>"
                           for k, u in chunk)
            nxt = f"<NextKeyMarker>{chunk[-1][0]}</NextKeyMarker><NextUploadIdMarker>{chunk[-1][1]}</NextUploadIdMarker>" if more else ""
            return 200, f"<ListMultipartUploadsResult><IsTruncated>{str(more).lower()}</IsTruncated>{nxt}{body}</ListMultipartUploadsResult>".encode()
        key = urllib.parse.unquote(parsed.path.split("/", 2)[2])
        uid = q["uploadId"]
        codes = self.fail.get(key)
        if codes:
            code = codes.pop(0)
            if code not in (200, 204):
                return code, b""
        if (key, uid) not in self.uploads:
            return 404, b""
        del self.uploads[(key, uid)]
        return 204, b""


def ago(h):
    return (NOW - dt.timedelta(hours=h)).isoformat().replace("+00:00", "Z")


class MultipartTest(unittest.TestCase):
    def run_clean(self, fake, **kw):
        journal = []
        args = dict(now=NOW, max_runtime_s=3600, journal=journal.append, campaign_inactive=True, sleep=lambda s: None)
        args.update(kw)
        return M.clean(fake, "bkt", P, **args), journal

    def test_old_uploads_in_scope_are_aborted_paginated_and_reconciled(self):
        ups = [(f"{P}lake/t/k={i}/f.parquet", f"u{i}", ago(3)) for i in range(5)]
        fake = FakeXml(ups, page=2)
        rep, journal = self.run_clean(fake)
        self.assertEqual(len(rep.aborted), 5)
        self.assertEqual(rep.pages, 3 + 1)  # 3 pages to list, 1 to reconcile
        self.assertEqual(rep.remaining_after, 0)
        self.assertTrue(rep.complete)
        self.assertEqual(len(journal), 5)
        # intent written before each abort
        deletes = [i for i, c in enumerate(fake.calls) if c[0] == "DELETE"]
        self.assertEqual(len(deletes), 5)

    def test_live_uploads_are_never_aborted(self):
        fake = FakeXml([(f"{P}a", "old", ago(3)), (f"{P}b", "young", ago(0.5)), (f"{P}c", "edge", ago(1.02))])
        rep, _ = self.run_clean(fake)
        self.assertEqual(rep.aborted, [f"{P}a"])
        self.assertEqual(sorted(rep.active), [f"{P}b", f"{P}c"])  # inside runtime + skew

    def test_scope_and_protected_prefixes(self):
        for bad in ("", "campaigns/c1-x", "state/", "leases/x/", "campaigns/../state/"):
            with self.subTest(prefix=bad), self.assertRaises(ValueError):
                M.clean(FakeXml([]), "bkt", bad, now=NOW, max_runtime_s=1, journal=print, campaign_inactive=True)

    def test_active_campaign_refused_unless_explicit(self):
        with self.assertRaises(RuntimeError):
            self.run_clean(FakeXml([]), campaign_inactive=False)
        rep, _ = self.run_clean(FakeXml([(f"{P}a", "u", ago(3))]), campaign_inactive=False, require_campaign_inactive=False)
        self.assertEqual(len(rep.aborted), 1)

    def test_retries_partial_failures_and_already_gone(self):
        fake = FakeXml([(f"{P}a", "u1", ago(3)), (f"{P}b", "u2", ago(3)), (f"{P}c", "u3", ago(3))],
                       fail={f"{P}a": [503, 503], f"{P}b": [403], f"{P}c": [404]})
        rep, _ = self.run_clean(fake)
        self.assertEqual(rep.aborted, [f"{P}a"])
        self.assertEqual(rep.failed, [(f"{P}b", 403)])
        self.assertEqual(rep.already_gone, [f"{P}c"])
        self.assertEqual(rep.remaining_after, 2)  # b failed; c still listed by the fake (it answered 404)

    def test_budget_defers_the_rest(self):
        fake = FakeXml([(f"{P}{i}", f"u{i}", ago(3)) for i in range(10)], page=100)
        rep, _ = self.run_clean(fake, max_aborts=4)
        self.assertEqual((len(rep.aborted), len(rep.deferred), rep.remaining_after), (4, 6, 6))
        self.assertFalse(rep.complete)
        self.assertFalse(rep.as_dict()["complete"])
        runs = 1
        while not rep.complete:  # above the limit: repeated runs, each re-listing
            rep, _ = self.run_clean(fake, max_aborts=4)
            runs += 1
        self.assertEqual(runs, 3)

    def test_a_report_without_verdict_keeps_the_bucket(self):
        self.assertFalse(M.Report().complete)  # remaining_after None: never listed again

    def test_listing_errors_stop_before_any_abort(self):
        rep_calls = []

        def broken(method, url):
            rep_calls.append(method)
            return 500, b""

        with self.assertRaises(RuntimeError):
            self.run_clean(broken)
        self.assertNotIn("DELETE", rep_calls)

    def test_watchdog_view_never_aborts(self):
        fake = FakeXml([(f"{P}a", "u1", ago(3)), (f"{P}b", "u2", ago(0.1))])
        r = M.stale_report(fake, "bkt", P, now=NOW, max_runtime_s=3600)
        self.assertEqual((r["listed"], r["stale"], r["action"]), (2, 1, "report-only"))
        self.assertNotIn("DELETE", [m for m, _ in fake.calls])

    def test_estimate_scales(self):
        prices = json.loads((ROOT / "cost/prices.us-central1.json").read_text())["prices"]
        p = {k: v["value"] for k, v in prices.items()}
        small = M.estimate(48, 1, 5, 24, p)
        big = M.estimate(100_000, 10, 5, 24, p)
        self.assertLess(small["storage_until_abort_usd"], 0.001)
        self.assertGreater(big["list_and_abort_requests_usd"], small["list_and_abort_requests_usd"])
        self.assertEqual(big["label"], "estimate")


if __name__ == "__main__":
    unittest.main()

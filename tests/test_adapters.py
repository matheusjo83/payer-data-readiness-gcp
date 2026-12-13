"""Inventory adapters and conditional deleters (0.4-02): mocked HTTP, request shapes, preconditions."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lease  # noqa: E402,F401  (lifecycle on the path)

from pdr_lifecycle import adapters as A  # noqa: E402
from pdr_lifecycle.inventory import AUDITED_SERVICES, campaign_labels  # noqa: E402

PRJ = "pdr-c1-000000"  # synthetic
LAB = campaign_labels("c1-smoke-20261211", 1796990000)


class FakeHttp:
    def __init__(self, pages=None, fail=(), delete_status=None):
        self.pages, self.fail, self.delete_status = pages or {}, set(fail), dict(delete_status or {})
        self.calls = []

    def __call__(self, method, url, q):
        self.calls.append((method, url, dict(q)))
        if method == "GET":
            for svc in self.fail:
                if svc in url:
                    return 403, {"error": {}}
            for frag, pages in self.pages.items():
                if url.endswith(frag):
                    i = int(q.get("pageToken", "0"))
                    body = dict(pages[i])
                    if i + 1 < len(pages):
                        body["nextPageToken"] = str(i + 1)
                    return 200, body
            return 200, {}
        return self.delete_status.get(url.rsplit("/", 1)[-1], (200, None))


def svc_item(name, etag="e1"):
    return {"name": f"projects/{PRJ}/locations/us-central1/services/{name}", "labels": LAB, "etag": etag}


class AdapterTest(unittest.TestCase):
    def test_listing_paginates_and_parses(self):
        http = FakeHttp({"/services": [{"services": [svc_item("pdr-c1-api")]}, {"services": [svc_item("pdr-c1-hapi")]}],
                         "/b": [{"items": [{"name": "pdr-c1-lake", "location": "US-CENTRAL1", "labels": LAB, "metageneration": "3"}]}]})
        inv, raw = A.inventory(http, PRJ)
        names = sorted(r.name for r in inv.resources)
        self.assertEqual(names, ["pdr-c1-api", "pdr-c1-hapi", "pdr-c1-lake"])
        page2 = [c for c in http.calls if c[1].endswith("/services") and c[2].get("pageToken") == "1"]
        self.assertEqual(len(page2), 1)
        self.assertEqual([c[2] for c in http.calls if c[1].endswith("/b")], [{"project": PRJ}])
        bucket = next(r for r in inv.resources if r.kind == "storage-bucket")
        self.assertEqual((bucket.region, bucket.deployment()), ("us-central1", "c1-smoke-20261211"))

    def test_gaps_make_the_inventory_incomplete(self):
        inv, _ = A.inventory(FakeHttp(fail={"sqladmin"}), PRJ)
        self.assertIn("sql.instances", inv.failed)
        self.assertFalse(inv.complete)
        unadapted = set(AUDITED_SERVICES) - {s.service for s in A.SPECS}
        self.assertTrue(unadapted <= set(inv.failed))

    def test_deletes_carry_the_assessed_precondition(self):
        http = FakeHttp({"/services": [{"services": [svc_item("pdr-c1-api", etag="W/abc")]}],
                         "/secrets": [{"secrets": [{"name": f"projects/{PRJ}/secrets/pdr-c1-db", "labels": LAB, "etag": '"s1"'}]}],
                         "/b": [{"items": [{"name": "pdr-c1-lake", "location": "US-CENTRAL1", "labels": LAB, "metageneration": "7"}]}]})
        inv, raw = A.inventory(http, PRJ)
        d = A.deleter(http, raw)
        for r in inv.resources:
            d(r)
        dels = {c[1].rsplit("/", 1)[-1]: c[2] for c in http.calls if c[0] == "DELETE"}
        self.assertEqual(dels["pdr-c1-api"], {"etag": "W/abc"})
        self.assertEqual(dels["pdr-c1-db"], {"etag": '"s1"'})
        self.assertEqual(dels["pdr-c1-lake"], {"ifMetagenerationMatch": "7"})

    def test_changed_resource_is_not_retried_and_404_is_done(self):
        http = FakeHttp({"/services": [{"services": [svc_item("a"), svc_item("b")]}]},
                        delete_status={"a": (412, {}), "b": (404, None)})
        inv, raw = A.inventory(http, PRJ)
        d = A.deleter(http, raw)
        by = {r.name: r for r in inv.resources}
        with self.assertRaises(A.Changed):
            d(by["a"])
        self.assertIsNone(d(by["b"]))

    def test_long_running_operations_are_returned(self):
        http = FakeHttp({"/services": [{"services": [svc_item("a")]}],
                         "/instances": [{"items": [{"name": "pdr-c1-sql", "region": "us-central1", "settings": {"userLabels": LAB}}]}]},
                        delete_status={"a": (200, {"name": "op-1", "done": False}),
                                       "pdr-c1-sql": (200, {"name": "op-2", "status": "PENDING"})})
        inv, raw = A.inventory(http, PRJ)
        d = A.deleter(http, raw)
        ops = {r.name: d(r) for r in inv.resources if r.name in ("a", "pdr-c1-sql")}
        self.assertEqual(ops, {"a": "op-1", "pdr-c1-sql": "op-2"})

    def test_sql_backups_and_pending_operations(self):
        http = FakeHttp({f"/{PRJ}/instances": [{"items": [{"name": "pdr-s02-pg", "region": "us-central1", "settings": {"userLabels": LAB}}]}],
                         "/backupRuns": [{"items": [{"id": 17, "status": "SUCCESSFUL"}]}],
                         "/operations": [{"items": [{"name": "op-a", "status": "DONE"}, {"name": "op-b", "status": "RUNNING"}]}]})
        inv, _ = A.inventory(http, PRJ)
        kinds = sorted((r.kind, r.name, r.state) for r in inv.resources if r.kind != "sql-instance")
        self.assertEqual(kinds, [("sql-backup", "pdr-s02-pg/17", "SUCCESSFUL"), ("sql-operation", "pdr-s02-pg/op-b", "RUNNING")])
        self.assertIn("sql.backups", inv.listed)
        self.assertIn("sql.operations", inv.listed)
        ops = [c for c in http.calls if c[1].endswith("/operations")]
        self.assertEqual(ops[0][2], {"instance": "pdr-s02-pg"})

    def test_sql_children_unknown_when_instances_unlisted(self):
        inv, _ = A.inventory(FakeHttp(fail={"sqladmin"}), PRJ)
        self.assertIn("sql.backups", inv.failed)
        self.assertIn("sql.operations", inv.failed)


if __name__ == "__main__":
    unittest.main()

"""Spike S-04 offline (ADR 0013): the unchanged Lease protocol over FirestoreStore and a fake of the
Firestore REST API implementing the documented preconditions (`currentDocument.exists`,
`currentDocument.updateTime`) and IAM (no delete for holders). Level: simulation; status codes of
failed preconditions are a hypothesis until G-08."""

from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lease as T  # noqa: E402
from test_lease import DEP, Clock, make  # noqa: E402

from pdr_lifecycle import lease as L  # noqa: E402
from pdr_lifecycle.lease_firestore import FirestoreStore  # noqa: E402


class FakeFirestore:
    """Documents keyed by path; updateTime strictly increasing (microsecond-aligned strings)."""

    def __init__(self, holder_may_delete: bool = False):
        self.docs: dict[str, tuple[str, str]] = {}  # path -> (body, updateTime)
        self.calls: list[tuple[str, str]] = []
        self.lock = threading.Lock()
        self.t = dt.datetime(2026, 12, 11, 12, 0, tzinfo=dt.UTC)
        self.holder_may_delete = holder_may_delete

    def _tick(self) -> str:
        self.t += dt.timedelta(microseconds=1)
        return self.t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def __call__(self, method, url, headers, body):
        u = urlparse(url)
        path = unquote(u.path.split("/documents/", 1)[1])
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.calls.append((method, url))
        with self.lock:
            cur = self.docs.get(path)
            if method == "GET":
                if not cur:
                    return 404, {}, b'{"error":{"status":"NOT_FOUND"}}'
                return 200, {}, json.dumps({"fields": {"body": {"stringValue": cur[0]}}, "updateTime": cur[1]}).encode()
            if method == "DELETE":
                if not self.holder_may_delete:
                    return 403, {}, b'{"error":{"status":"PERMISSION_DENIED"}}'
                self.docs.pop(path, None)
                return 200, {}, b"{}"
            if method == "PATCH":
                if q.get("currentDocument.exists") == "false" and cur:
                    return 409, {}, b'{"error":{"status":"ALREADY_EXISTS"}}'
                if "currentDocument.updateTime" in q:
                    if not cur:
                        return 404, {}, b'{"error":{"status":"NOT_FOUND"}}'
                    if cur[1] != q["currentDocument.updateTime"]:
                        return 400, {}, b'{"error":{"status":"FAILED_PRECONDITION"}}'
                if not q:
                    return 500, {}, b'{"error":"test fake refuses unconditional writes"}'
                ut = self._tick()
                self.docs[path] = (json.loads(body)["fields"]["body"]["stringValue"], ut)
                return 200, {}, json.dumps({"updateTime": ut}).encode()
        return 405, {}, b"{}"


class FirestoreLeaseTest(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFirestore()
        self.store = FirestoreStore("pdr-control-test", "pdr-leases", self.fs, token=lambda: "t")
        self.c = Clock()

    def test_acquire_renew_release_and_reacquire(self):
        a = make(self.store, self.c)
        self.assertEqual(a.acquire()["generation"], 1)
        a.renew()
        a.intent("cloudsql.instances.delete x")
        a.release("done")
        self.assertEqual(make(self.store, self.c, run="202").acquire()["generation"], 2)

    def test_live_holder_blocks_and_takeover_needs_proof(self):
        make(self.store, self.c, kind="campaign", runtime=21600).acquire()
        b = make(self.store, self.c, run="202")
        with self.assertRaises(L.LeaseBusy):
            b.acquire()
        self.c.advance(700)
        with self.assertRaises(L.LeaseBusy):
            b.acquire()
        self.assertEqual(b.acquire(holder_inactive=lambda r: True)["generation"], 2)

    def test_replaced_holder_loses_at_next_write(self):
        a = make(self.store, self.c)
        a.acquire()
        self.c.advance(700)
        make(self.store, self.c, run="202").acquire(holder_inactive=lambda r: True)
        with self.assertRaises(L.LeaseLost):
            a.intent("x")

    def test_concurrent_creation_has_one_winner(self):
        winners = []

        def go(run):
            try:
                make(self.store, self.c, run=run).acquire(attempts=1)
                winners.append(run)
            except L.LeaseBusy:
                pass

        threads = [threading.Thread(target=go, args=(str(i),)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(winners), 1)

    def test_every_write_is_conditional_and_nothing_is_ever_deleted(self):
        a = make(self.store, self.c)
        a.acquire()
        a.renew()
        a.release("done")
        writes = [u for m, u in self.fs.calls if m == "PATCH"]
        self.assertTrue(writes)
        for u in writes:
            self.assertRegex(u, r"currentDocument\.(exists=false|updateTime=)")
        self.assertNotIn("DELETE", {m for m, _ in self.fs.calls})
        self.assertIn(f"/documents/lease-genesis/{DEP}.json", writes[0])
        self.assertIn(f"/documents/leases/{DEP}.json", writes[1])

    def test_status_mapping(self):
        self.assertIsInstance(FirestoreStore._classify(409, b""), L.PreconditionFailed)
        self.assertIsInstance(FirestoreStore._classify(400, b'{"status":"FAILED_PRECONDITION"}'), L.PreconditionFailed)
        self.assertIsInstance(FirestoreStore._classify(400, b'{"status":"INVALID_ARGUMENT"}'), L.Unavailable)
        self.assertIsInstance(FirestoreStore._classify(404, b""), L.NotFound)
        for s in (403, 429, 500, 503):
            self.assertIsInstance(FirestoreStore._classify(s, b""), L.Unavailable)

    def test_holder_delete_is_denied_by_iam_in_the_model(self):
        make(self.store, self.c).acquire()
        status, _, _ = self.fs("DELETE", self.store._url(L.key_for(DEP)), {}, None)
        self.assertEqual(status, 403)
        self.assertIn(f"leases/{DEP}.json", self.fs.docs)

    def test_overwrite_by_a_writer_is_still_possible_and_detected(self):
        """A holder identity can overwrite (it has update): the residual of ADR 0013."""
        a = make(self.store, self.c)
        a.acquire()
        path = f"leases/{DEP}.json"
        body, ut = self.fs.docs[path]
        forged = json.loads(body) | {"status": "released"}
        self.store.put(L.key_for(DEP), json.dumps(forged).encode(), if_generation_match=ut)
        with self.assertRaises(L.LeaseLost):
            a.renew()

    def test_residual_rollback_by_a_writer_repeats_generation_numbers(self):
        """No version history in Firestore: an identity with update can write back an old body.
        Holders detect the change (LeaseLost), but the next acquisition numbers from the old body,
        so a fencing number can repeat. On GCS the noncurrent history prevents this (test_6).
        Documented residual (doc 23 §7); fencing on Firestore must use updateTime as well."""
        path = f"leases/{DEP}.json"
        a = make(self.store, self.c)
        a.acquire()
        old_body = self.fs.docs[path][0]
        a.release("done")
        b = make(self.store, self.c, run="202")
        self.assertEqual(b.acquire()["generation"], 2)
        self.store.put(L.key_for(DEP), old_body.encode(), if_generation_match=self.fs.docs[path][1])
        with self.assertRaises(L.LeaseLost):
            b.renew()
        self.c.advance(600 + L.SKEW_S + 1)
        rec = make(self.store, self.c, run="303").acquire(holder_inactive=lambda r: True)
        self.assertEqual(rec["generation"], 2, "generation 2 issued twice: the documented residual")

    def test_fence_pair_never_repeats_after_a_rollback(self):
        """Fourth brief §4.2: (generation, updateTime) is unique and ordered even when the
        generation alone repeats."""
        path = f"leases/{DEP}.json"
        a = make(self.store, self.c)
        a.acquire()
        old_body = self.fs.docs[path][0]
        a.release("done")
        b = make(self.store, self.c, run="202")
        b.acquire()
        fence_b = b.fence()
        self.store.put(L.key_for(DEP), old_body.encode(), if_generation_match=self.fs.docs[path][1])
        self.c.advance(600 + L.SKEW_S + 1)
        c = make(self.store, self.c, run="303")
        c.acquire(holder_inactive=lambda r: True)
        fence_c = c.fence()
        self.assertEqual(fence_b[0], fence_c[0], "generation repeats (the residual)")
        self.assertNotEqual(fence_b, fence_c)
        self.assertGreater(fence_c[1], fence_b[1], "updateTime orders them")

    def test_concurrent_updates_one_wins_the_other_is_refused(self):
        a = make(self.store, self.c)
        a.acquire()
        path = f"leases/{DEP}.json"
        body, ut = self.fs.docs[path]
        self.store.put(L.key_for(DEP), body.encode(), if_generation_match=ut)
        with self.assertRaises(L.PreconditionFailed):
            self.store.put(L.key_for(DEP), body.encode(), if_generation_match=ut)

    def test_delete_without_permission_leaves_lease_and_marker(self):
        """§4.2: a holder identity without delete permission (the planned IAM) cannot remove either
        the lease or the genesis marker; both stay readable and the lease keeps its holder."""
        fs = FakeFirestore()
        store = FirestoreStore("pdr-control-test", "pdr-leases", fs, token=lambda: "t")
        a = make(store, self.c, kind="campaign", runtime=21600)
        a.acquire()
        for key in (L.key_for(DEP), L.genesis_key_for(DEP)):
            self.assertEqual(fs("DELETE", store._url(key), {}, None)[0], 403)
            self.assertIsNotNone(store.get(key))
        a.renew()
        self.assertTrue(a.held)

    def test_residual_if_iam_lets_a_holder_delete_the_guarantee_is_gone(self):
        """Firestore's deletion resistance is IAM only: with delete granted, a deleted lease looks
        never-created and is re-created at generation 1 without proof (the pre-v0.2.0 GCS defect).
        G-08 must show the delete denied."""
        fs = FakeFirestore(holder_may_delete=True)
        store = FirestoreStore("pdr-control-test", "pdr-leases", fs, token=lambda: "t")
        make(store, self.c, kind="campaign", runtime=21600).acquire()
        self.assertEqual(fs("DELETE", store._url(L.key_for(DEP)), {}, None)[0], 200)
        # the genesis marker still refuses a recreation without history (doc 23 §9): within the
        # marker's grace period as a first acquisition in progress (busy), then as a lost lease
        with self.assertRaises(L.LeaseBusy):
            make(store, self.c, run="202").acquire()
        self.c.advance(L.GENESIS_GRACE_S + L.SKEW_S + 1)
        with self.assertRaises(L.LeaseMissing):
            make(store, self.c, run="202").acquire()
        # but an identity allowed to delete the marker too removes the last evidence
        self.assertEqual(fs("DELETE", store._url(L.genesis_key_for(DEP)), {}, None)[0], 200)
        self.assertEqual(make(store, self.c, run="202").acquire()["generation"], 1)


class _Objects:
    """MemoryStore.objects over the fake's documents: (body bytes, token)."""

    def __init__(self, fake):
        self.fake = fake

    def __contains__(self, key):
        return key in self.fake.docs

    def __getitem__(self, key):
        body, ut = self.fake.docs[key]
        return body.encode(), ut

    def __setitem__(self, key, value):
        self.fake.docs[key] = (value[0].decode(errors="replace"), value[1])

    def get(self, key):
        return self[key] if key in self else None


class FirestoreHarness(FirestoreStore):
    """FirestoreStore over FakeFirestore with MemoryStore's fault injection, so the protocol suite
    of test_lease runs unchanged. Faults act on the transport (what a real outage looks like)."""

    def __init__(self):
        self.fake = FakeFirestore()
        super().__init__("pdr-control-test", "pdr-leases", self._transport, token=lambda: "t")
        self.objects = _Objects(self.fake)
        self.writes: list[tuple[str, str]] = []
        self.refused = 0
        self.fail_next = self.ambiguous_next = 0
        self.read_fails = False
        self.guard = threading.Lock()

    def _transport(self, method, url, headers, body):
        if method == "GET" and self.read_fails:
            raise TimeoutError("read timeout")
        if method == "PATCH":
            with self.guard:
                if self.fail_next:
                    self.fail_next -= 1
                    raise ConnectionResetError("connection reset")
            status, h, resp = self.fake(method, url, headers, body)
            with self.guard:
                if status == 200:
                    self.writes.append((url, json.loads(resp)["updateTime"]))
                    if self.ambiguous_next:
                        self.ambiguous_next -= 1
                        raise TimeoutError("timeout after send")
                elif status in (400, 409):
                    self.refused += 1
            return status, h, resp
        return self.fake(method, url, headers, body)

    def record(self, dep=DEP):
        return json.loads(self.objects[L.key_for(dep)][0])


def _on_firestore(cls):
    return type(f"Firestore{cls.__name__}", (cls,), {"new_store": staticmethod(FirestoreHarness), "__module__": __name__})


# The unchanged protocol suite of test_lease, over Firestore (acceptance of 0.3-10).
FirestoreAcquisitionTest = _on_firestore(T.AcquisitionTest)
FirestoreHolderTest = _on_firestore(T.HolderTest)
FirestoreConcurrencyTest = _on_firestore(T.ConcurrencyTest)
FirestoreExclusionTest = _on_firestore(T.GCSSpecificTest)


if __name__ == "__main__":
    unittest.main()

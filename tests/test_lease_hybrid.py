"""Hybrid lease (ADR 0013, A-09; doc 26): Firestore lease + create-only GCS genesis records.
Fakes: the Firestore REST fake of test_lease_firestore (holder has no delete) and a GCS fake with
the IAM G-08 measured for a create/get-only identity (create over existing → 412, overwrite → 403,
delete → 403, no listing). Level: simulation. The fifteen cross-service scenarios of the sixth
brief §3.2, the fencing points of §3.3. The protocol suite itself runs over Firestore in test_lease_firestore."""

from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_lease as T  # noqa: E402
from test_lease import DEP, Clock  # noqa: E402
from test_lease_firestore import FakeFirestore  # noqa: E402

from pdr_lifecycle import lease as L  # noqa: E402
from pdr_lifecycle import lease_hybrid as H  # noqa: E402
from pdr_lifecycle.lease_firestore import FirestoreStore  # noqa: E402

SCOPE = "firestore:pdr-control/pdr-leases"


class CreateOnlyGCS(T.MemoryStore):
    """The genesis bucket as a holder sees it: create (ifGenerationMatch=0) and get only."""

    def __init__(self):
        super().__init__()
        self.listed = 0
        self.unavailable = False

    def get(self, key):
        if self.unavailable:
            raise L.Unavailable("GCS 503")
        return super().get(key)

    def put(self, key, body, *, if_generation_match):
        if self.unavailable:
            raise L.Unavailable("GCS 503")
        if str(if_generation_match) != "0":
            raise L.Unavailable("HTTP 403 storage.objects.delete denied")  # overwrite needs delete
        return super().put(key, body, if_generation_match=if_generation_match)

    def previous(self, key):
        self.listed += 1
        raise AssertionError("the genesis store is never listed")

    def delete(self, key):
        raise L.Unavailable("HTTP 403")


class FaultyFirestore(FirestoreStore):
    def __init__(self, fake):
        super().__init__("pdr-control-test", "pdr-leases", fake, token=lambda: "t")
        self.fail_next = self.ambiguous_next = 0
        self.unavailable = False

    def get(self, key):
        if self.unavailable:
            raise L.Unavailable("firestore 503")
        return super().get(key)

    def put(self, key, body, *, if_generation_match):
        if self.unavailable:
            raise L.Unavailable("firestore 503")
        if self.fail_next:
            self.fail_next -= 1
            raise L.Unavailable("connection reset before send")
        etag = super().put(key, body, if_generation_match=if_generation_match)
        if self.ambiguous_next:
            self.ambiguous_next -= 1
            raise L.Unavailable("timeout after send")
        return etag


class Base(unittest.TestCase):
    def setUp(self):
        self.fake = FakeFirestore()
        self.fs = FaultyFirestore(self.fake)
        self.gcs = CreateOnlyGCS()
        self.c = Clock()

    def lease(self, run="101", kind="campaign", runtime=3600, owner=""):
        return H.HybridLease(self.fs, self.gcs, DEP, L.Holder(kind, run, runtime, owner), 600, 120, scope=SCOPE,
                             campaign_id="c1-r1", clock=self.c, monotonic=self.c.monotonic)

    def marker(self):
        return json.loads(self.gcs.objects[H.marker_key(DEP)][0])

    def has(self, key):
        return key in self.gcs.objects

    def lease_doc(self):
        return self.fs.get(L.key_for(DEP))


class Initialization(Base):
    def test_fresh_writes_marker_then_lease_then_commit(self):
        a = self.lease()
        self.assertEqual(a.acquire()["generation"], 1)
        self.assertEqual(a.state, H.FRESH)
        m = self.marker()
        self.assertEqual((m["schema"], m["phase"], m["lease_id"], m["scope"], m["campaign_id"], m["init_op_id"]),
                         (H.MARKER_SCHEMA, "marker", DEP, SCOPE, "c1-r1", a.holder.owner_id))
        self.assertTrue(self.has(H.commit_key(DEP)))
        self.assertNotIn("token", json.dumps(m).lower())
        self.assertEqual(self.gcs.listed, 0)

    def test_01_marker_created_lease_not_created(self):
        a = self.lease()
        self.fs.fail_next = 1  # the lease write never reaches Firestore
        with self.assertRaises(L.LeaseUnavailable):
            a.acquire()
        self.assertTrue(self.has(H.marker_key(DEP)))
        self.assertIsNone(self.lease_doc())
        with self.assertRaises(L.LeaseBusy):  # another initializer within the grace
            self.lease(run="202").acquire()
        self.c.advance(L.GENESIS_GRACE_S + L.SKEW_S + 1)
        with self.assertRaises(L.LeaseMissing):  # past the grace: never recreated by another holder
            self.lease(run="202").acquire()
        self.assertEqual(a.acquire()["generation"], 1)  # the initializer itself resumes
        self.assertEqual(a.state, H.RESUME)

    def test_02_lease_exists_marker_absent(self):
        a = self.lease()
        a.acquire()
        del self.gcs.objects[H.marker_key(DEP)]  # an admin-level loss: holders cannot delete it
        a.renew()  # the running holder is not stopped by the marker's loss
        a.release("ok")
        with self.assertRaises(L.LeaseCorrupt):
            self.lease(run="202").acquire()

    def test_03_marker_exists_lease_absent_after_use_is_lost(self):
        a = self.lease()
        a.acquire()
        a.release("ok")
        self.fake.docs.clear()  # admin deletion
        for run in ("202", "101"):
            with self.subTest(run=run), self.assertRaises(L.LeaseMissing):
                self.lease(run=run).acquire()

    def test_04_failure_between_the_two_services_then_retry(self):
        a = self.lease()
        self.fs.unavailable = True
        with self.assertRaises(L.LeaseUnavailable):
            a.acquire()
        self.assertFalse(self.has(H.marker_key(DEP)))  # the state read failed first: nothing written
        self.fs.unavailable = False
        self.fs.fail_next = 1
        with self.assertRaises(L.LeaseUnavailable):
            a.acquire()
        self.assertEqual(a.acquire()["generation"], 1)

    def test_05_timeout_after_marker_creation(self):
        a = self.lease()
        self.gcs.ambiguous_next = 1
        self.assertEqual(a.acquire()["generation"], 1)  # read back: own marker, continue
        self.assertEqual(self.marker()["init_op_id"], a.holder.owner_id)

    def test_06_timeout_after_lease_creation(self):
        a = self.lease()
        self.fs.ambiguous_next = 1
        with self.assertRaises(L.LeaseUnavailable):
            a.acquire()
        self.assertFalse(self.has(H.commit_key(DEP)))
        rec = a.acquire()  # adopts its own landed write, then writes the commit
        self.assertEqual(rec["generation"], 1)
        self.assertTrue(self.has(H.commit_key(DEP)))

    def test_07_concurrent_initializations_one_winner_no_break_glass(self):
        results, lock = [], threading.Lock()

        def go(i):
            try:
                self.lease(run=str(300 + i)).acquire()
                out = "won"
            except L.LeaseError as exc:
                out = type(exc).__name__
            with lock:
                results.append(out)
        ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(results.count("won"), 1, results)
        self.assertEqual(set(results) - {"won"}, {"LeaseBusy"})

    def test_08_repetition_of_the_same_operation(self):
        a = self.lease()
        first = a.acquire()
        again = a.acquire()
        self.assertEqual((first["generation"], again["generation"]), (1, 1))
        self.assertEqual(sum(1 for k, _ in self.gcs.writes if k == H.marker_key(DEP)), 1)

    def test_09_marker_incompatible_with_the_lease(self):
        other = H.genesis_record("marker", DEP, "firestore:another/db", L.Holder("campaign", "9", 60), T.T0)
        self.gcs.put(H.marker_key(DEP), json.dumps(other).encode(), if_generation_match="0")
        with self.assertRaises(H.MarkerCorrupt):
            self.lease().acquire()
        self.assertIsNone(self.lease_doc())

    def test_10_marker_corrupted(self):
        for body in (b"not json", json.dumps({**H.genesis_record("marker", DEP, SCOPE, L.Holder("campaign", "9", 60),
                                                                  T.T0), "campaign_id": "forged"}).encode()):
            with self.subTest(body=body[:20]):
                self.gcs.objects.clear()
                self.gcs.objects[H.marker_key(DEP)] = (body, "1")
                with self.assertRaises(H.MarkerCorrupt):
                    self.lease().acquire()
                self.assertIsNone(self.lease_doc())

    def test_11_gcs_unavailable(self):
        self.gcs.unavailable = True
        with self.assertRaises(L.LeaseUnavailable):
            self.lease().acquire()
        self.assertIsNone(self.lease_doc())  # never a lease without a confirmed marker
        self.gcs.unavailable = False
        a = self.lease()
        a.acquire()
        self.gcs.unavailable = True
        a.renew()  # a running holder does not depend on GCS
        with self.assertRaises(L.LeaseUnavailable):
            self.lease(run="202").acquire()

    def test_12_firestore_unavailable(self):
        a = self.lease()
        a.acquire()
        self.fs.unavailable = True
        with self.assertRaises(L.LeaseUnavailable):
            a.renew()
        self.c.advance(600)
        with self.assertRaises(L.LeaseLost):  # past the local deadline: stop
            a.renew()

    def test_13_process_interrupted_during_initialization(self):
        a = self.lease(run="101", runtime=1800)
        self.fs.fail_next = 1
        with self.assertRaises(L.LeaseUnavailable):
            a.acquire()  # marker written, then the process dies
        restart = self.lease(run="101", runtime=1800)  # same execution, new process (new owner id)
        self.c.advance(L.GENESIS_GRACE_S + L.SKEW_S + 1)
        with self.assertRaises(L.LeaseMissing):  # the first process may still be inside its bound
            restart.acquire()
        self.c.advance(1800)
        self.assertEqual(restart.acquire()["generation"], 1)
        self.assertEqual(restart.state, H.RESUME)
        with self.assertRaises(L.LeaseMissing):  # another run never resumes someone else's init
            self.fake.docs.clear()
            self.lease(run="999").acquire()

    def test_14_old_process_resumes(self):
        a = self.lease(run="101", runtime=1800)
        a.acquire()
        self.c.advance(600 + L.SKEW_S + 1800 + 1)  # expired and past its runtime bound
        b = self.lease(run="202")
        self.assertEqual(b.acquire()["generation"], 2)
        with self.assertRaises(L.LeaseLost):
            a.renew()
        with self.assertRaises(L.LeaseLost):
            a.verify()

    def test_15_recovery_after_partial_failure(self):
        a = self.lease()
        a.acquire()
        a.intent("cloudsql.instances.delete x")
        self.fake.docs.clear()  # lease lost (admin-level)
        with self.assertRaises(L.LeaseMissing):
            self.lease(run="202").acquire()
        op = L.Holder("watchdog", "recovery-1", 600)
        with self.assertRaises(ValueError):
            H.admin_recover(self.fs, self.gcs, DEP, scope=SCOPE, operator=op, min_generation=5, audit_ref=" ",
                            reason="x", clock=self.c)
        H.admin_recover(self.fs, self.gcs, DEP, scope=SCOPE, operator=op, min_generation=5,
                        audit_ref="audit:2026-12-12/entry-1", reason="lease deleted", clock=self.c)
        b = self.lease(run="202")
        self.assertEqual(b.acquire()["generation"], 6)
        with self.assertRaises(L.LeaseBusy):  # recovery never overwrites a lease
            H.admin_recover(self.fs, self.gcs, DEP, scope=SCOPE, operator=op, min_generation=9,
                            audit_ref="a", reason="r", clock=self.c)


class Fencing(Base):
    def test_pair_orders_generation_then_update_time(self):
        self.assertTrue(H.fence_newer((2, "2026-12-11T12:00:00.000001Z"), (1, "2026-12-11T12:00:09Z")))
        self.assertTrue(H.fence_newer((2, "2026-12-11T12:00:00.000002Z"), (2, "2026-12-11T12:00:00.00000100Z")))
        self.assertFalse(H.fence_newer((2, "2026-12-11T12:00:00.000001Z"), (2, "2026-12-11T12:00:00.000001Z")))
        self.assertFalse(H.fence_newer((1, "2026-12-12T00:00:00Z"), (2, "2026-12-11T00:00:00Z")))

    def test_generation_repeat_after_a_write_back_is_ordered_by_the_pair(self):
        a = self.lease()
        a.acquire()
        seen = a.fence()
        body, _ut = self.fs.get(L.key_for(DEP))
        self.fs.put(L.key_for(DEP), body, if_generation_match=_ut)  # holder identity rewrites the same body
        back = self.fs.get(L.key_for(DEP))
        new = (json.loads(back[0])["generation"], back[1])
        self.assertEqual(new[0], seen[0])
        self.assertTrue(H.fence_newer(new, seen))
        with self.assertRaises(L.LeaseLost):
            a.verify()

    def test_verify_before_an_external_call(self):
        a = self.lease()
        a.acquire()
        self.assertEqual(a.verify(min_remaining_s=60), a.fence())
        self.c.advance(500)
        with self.assertRaises(L.LeaseLost):
            a.verify(min_remaining_s=60)

    def test_concurrent_updates_one_wins(self):
        a = self.lease()
        a.acquire()
        token = a.fence()[1]
        body = self.fs.get(L.key_for(DEP))[0]
        self.fs.put(L.key_for(DEP), body, if_generation_match=token)
        with self.assertRaises(L.PreconditionFailed):
            self.fs.put(L.key_for(DEP), body, if_generation_match=token)

    def test_admin_recreation_never_goes_below_the_recorded_pair(self):
        a = self.lease()
        a.acquire()
        seen = a.fence()
        a.release("ok")
        self.fake.docs.clear()
        op = L.Holder("watchdog", "rec", 600)
        H.admin_recover(self.fs, self.gcs, DEP, scope=SCOPE, operator=op, min_generation=seen[0],
                        audit_ref="a", reason="r", clock=self.c)
        b = self.lease(run="202")
        b.acquire()
        self.assertTrue(H.fence_newer(b.fence(), seen))

    def test_no_delete_is_ever_issued(self):
        a = self.lease()
        a.acquire()
        a.release("ok")
        self.lease(run="202").acquire()
        self.assertNotIn("DELETE", {m for m, _ in self.fake.calls})


if __name__ == "__main__":
    unittest.main()

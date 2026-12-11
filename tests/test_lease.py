"""The deployment lease (backlog 0.2-08, doc 10 §3): concurrency, simultaneous acquisition, expiry,
renewal, release, abandoned-lease recovery, ownership loss, a stale process resuming, GCS outage,
ambiguous writes, deletion as a forced release, and the GCSStore request shapes.

Provenance: adapted from payer-data-readiness-aws `tests/test_lease.py` @
11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged). MIT License, Copyright (c) 2026 Matheus
Julio de Oliveira. Changes: the in-memory store implements GCS generation preconditions
(`ifGenerationMatch=0` must not exist, otherwise the current generation; 412 on mismatch,
including a write conditioned on a deleted object); the moto-based S3 adapter test is replaced by
GCSStore tests over a fake transport; deletion and cleanup-vs-deploy tests added.

Level: simulation. The fake follows the documented semantics [D]; a real conditional write is a
level-A test (gate G-08).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lifecycle"))

from pdr_lifecycle import lease as L

T0 = dt.datetime(2026, 12, 11, 12, 0, tzinfo=dt.UTC)
DEP = "c1-smoke-20261211"


class MemoryStore:
    """GCS generation preconditions, with fault injection. `delete` exists because on GCS every
    holder needs storage.objects.delete to overwrite (doc 10 §3); the lease code never calls it."""

    def __init__(self):
        self.objects: dict[str, tuple[bytes, str]] = {}
        self.lock = threading.Lock()
        self.n = 0
        self.writes: list[tuple[str, str]] = []  # (key, etag) of every accepted write
        self.refused = 0
        self.fail_next = 0  # Unavailable before the write
        self.ambiguous_next = 0  # the write lands, the caller sees Unavailable
        self.read_fails = False
        self.history_fails = False
        self.noncurrent: dict[str, list[bytes]] = {}  # versioned bucket: replaced or deleted bodies

    def previous(self, key):
        if self.history_fails:
            raise L.Unavailable("versions listing failed")
        with self.lock:
            versions = self.noncurrent.get(key) or []
            return versions[-1] if versions else None

    def restore_previous(self, key):
        """An operator restores the newest noncurrent version (a new generation of old content)."""
        with self.lock:
            body = self.noncurrent[key][-1]
            if key in self.objects:
                self.noncurrent.setdefault(key, []).append(self.objects[key][0])
            self.n += 1
            self.objects[key] = (body, str(1000 + self.n))

    def get(self, key):
        if self.read_fails:
            raise L.Unavailable("read timeout")
        with self.lock:
            return self.objects.get(key)

    def put(self, key, body, *, if_generation_match):
        assert if_generation_match is not None and str(if_generation_match).isdigit(), "an unconditional lease write"
        with self.lock:
            if self.fail_next:
                self.fail_next -= 1
                raise L.Unavailable("connection reset")
            cur = self.objects.get(key)
            current = "0" if cur is None else cur[1]
            if str(if_generation_match) != current:
                self.refused += 1
                raise L.PreconditionFailed(412)
            self.n += 1
            etag = str(1000 + self.n)  # GCS generations grow; their values are opaque here
            if cur is not None:
                self.noncurrent.setdefault(key, []).append(cur[0])
            self.objects[key] = (body, etag)
            self.writes.append((key, etag))
            if self.ambiguous_next:
                self.ambiguous_next -= 1
                raise L.Unavailable("timeout after send")
            return etag

    def delete(self, key):
        with self.lock:
            cur = self.objects.pop(key, None)
            if cur is not None:
                self.noncurrent.setdefault(key, []).append(cur[0])

    def record(self, dep=DEP):
        return json.loads(self.objects[L.key_for(dep)][0])


class Clock:
    def __init__(self, t=T0):
        self.t, self.mono = t, 1000.0

    def __call__(self):
        return self.t

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.t += dt.timedelta(seconds=seconds)
        self.mono += seconds


def make(store, clock, kind="cleanup", run="101", ttl=600, safety=120, runtime=3600):
    return L.Lease(store, DEP, L.Holder(kind, run, runtime), ttl, safety, clock, clock.monotonic)


class StoreAgnostic(unittest.TestCase):
    """The protocol suite: every subclass runs again over another Store (S-04, test_lease_firestore)."""

    @staticmethod
    def new_store():
        return MemoryStore()


class AcquisitionTest(StoreAgnostic):
    def setUp(self):
        self.s, self.c = self.new_store(), Clock()

    def test_first_acquisition_creates_generation_one(self):
        a = make(self.s, self.c)
        rec = a.acquire()
        self.assertEqual((rec["generation"], rec["status"], rec["holder"]["kind"]), (1, "held", "cleanup"))
        self.assertTrue(a.held)
        self.assertEqual(self.s.record()["expires_at"], "2026-12-11T12:10:00Z")

    def test_simultaneous_acquisition_has_exactly_one_winner(self):
        for _ in range(20):
            s, c = self.new_store(), Clock()
            leases = [make(s, c, run=str(i)) for i in range(8)]
            barrier, won, busy = threading.Barrier(8), [], []

            def go(x, barrier=barrier, won=won, busy=busy):
                barrier.wait()
                try:
                    x.acquire()
                    won.append(x)
                except L.LeaseBusy:
                    busy.append(x)

            threads = [threading.Thread(target=go, args=(x,)) for x in leases]
            [t.start() for t in threads]
            [t.join() for t in threads]
            self.assertEqual(len(won), 1)
            self.assertEqual(len(busy), 7)
            self.assertEqual(s.record()["holder"]["owner_id"], won[0].holder.owner_id)

    def test_valid_lease_of_another_holder_is_busy(self):
        make(self.s, self.c, kind="campaign").acquire()
        with self.assertRaises(L.LeaseBusy):
            make(self.s, self.c).acquire()

    def test_expiry_alone_never_authorizes_a_takeover(self):
        make(self.s, self.c, kind="campaign", runtime=36000).acquire()
        self.c.advance(600 + L.SKEW_S + 1)  # expired, holder bound not elapsed, no external proof
        with self.assertRaisesRegex(L.LeaseBusy, "not proven inactive"):
            make(self.s, self.c).acquire()
        with self.assertRaisesRegex(L.LeaseBusy, "still active"):
            make(self.s, self.c).acquire(holder_inactive=lambda rec: False)
        self.assertEqual(self.s.record()["generation"], 1)

    def test_takeover_with_external_proof_or_runtime_bound(self):
        make(self.s, self.c, kind="campaign", runtime=36000).acquire()
        self.c.advance(700)
        b = make(self.s, self.c)
        rec = b.acquire(holder_inactive=lambda r: True)
        self.assertEqual(rec["generation"], 2)
        self.assertIn("takeover from campaign (external check)", rec["history"][-1]["event"])
        # the watchdog's own bound: a Cloud Run task cannot outlive its timeout
        s, c = self.new_store(), Clock()
        make(s, c, kind="watchdog", ttl=600, runtime=120).acquire()
        c.advance(600 + L.SKEW_S)
        rec = make(s, c).acquire()
        self.assertIn("runtime bound elapsed", rec["history"][-1]["event"])

    def test_released_lease_is_taken_with_a_new_generation(self):
        a = make(self.s, self.c)
        a.acquire()
        a.release("clean")
        self.assertEqual(self.s.record()["status"], "released")
        rec = make(self.s, self.c, kind="watchdog", runtime=120).acquire()
        self.assertEqual(rec["generation"], 2)

    def test_corrupt_or_foreign_object_is_never_overwritten(self):
        self.s.objects[L.key_for(DEP)] = (b"not json", "7")
        with self.assertRaises(L.LeaseCorrupt):
            make(self.s, self.c).acquire()
        self.s.objects[L.key_for(DEP)] = (json.dumps({"schema": 1, "deployment_id": "other"}).encode(), "8")
        with self.assertRaises(L.LeaseCorrupt):
            make(self.s, self.c).acquire()
        self.assertEqual(self.s.writes, [])

    def test_holder_validation(self):
        with self.assertRaises(ValueError):
            L.Holder("admin", "1", 60)
        with self.assertRaises(ValueError):
            L.Holder("cleanup", "1", 0)
        with self.assertRaises(ValueError):
            L.Lease(self.s, DEP, L.Holder("cleanup", "1", 60), 100, 100)


class HolderTest(StoreAgnostic):
    def setUp(self):
        self.s, self.c = self.new_store(), Clock()
        self.a = make(self.s, self.c)
        self.a.acquire()

    def test_heartbeat_extends_expiry_on_the_current_version(self):
        self.c.advance(300)
        etag = self.s.objects[L.key_for(DEP)][1]
        self.a.renew()
        self.assertNotEqual(self.s.objects[L.key_for(DEP)][1], etag)
        self.assertEqual(self.s.record()["expires_at"], "2026-12-11T12:15:00Z")
        self.assertEqual(self.s.record()["generation"], 1)

    def test_intent_is_a_fencing_write(self):
        gen = self.a.intent("compute.networks.delete pdr-c1")
        self.assertEqual(gen, 1)
        self.assertEqual(self.s.record()["intent"]["operation"], "compute.networks.delete pdr-c1")
        self.c.advance(450)  # 600 ttl - 120 safety: 30 s left of local validity
        with self.assertRaises(L.LeaseLost):
            self.a.ensure(min_remaining_s=60)
        self.a.intent("cloudsql.instances.delete pdr-c1-legacy", min_remaining_s=60)  # renews, then enough is left

    def test_ownership_loss_stops_every_write(self):
        self.c.advance(700)
        b = make(self.s, self.c)
        b.acquire(holder_inactive=lambda r: True)
        theirs = self.s.objects[L.key_for(DEP)]
        for op in (self.a.renew, lambda: self.a.intent("compute.subnetworks.delete s-1"), lambda: self.a.release("x")):
            with self.assertRaises(L.LeaseLost):
                op()
        self.assertEqual(self.s.objects[L.key_for(DEP)], theirs)
        self.assertFalse(self.a.held)

    def test_stale_process_resuming_cannot_write(self):
        """A paused for longer than its lease; B took over; A wakes up and tries to continue."""
        self.c.advance(3600 + L.SKEW_S + 1)  # A's own runtime bound elapsed: B may take over
        b = make(self.s, self.c, kind="watchdog", runtime=120)
        b.acquire()
        before = list(self.s.writes)
        with self.assertRaises(L.LeaseLost):
            self.a.intent("compute.networks.delete pdr-c1")
        self.assertEqual(self.s.writes, before)
        self.assertEqual(self.s.record()["holder"]["kind"], "watchdog")

    def test_abrupt_interruption_then_recovery(self):
        """A dies without releasing: nobody takes over before the expiry and a proof."""
        with self.assertRaises(L.LeaseBusy):
            make(self.s, self.c).acquire(holder_inactive=lambda r: True)  # not expired yet
        self.c.advance(601 + L.SKEW_S)
        rec = make(self.s, self.c).acquire(holder_inactive=lambda r: True)  # the GitHub run is terminal
        self.assertEqual(rec["generation"], 2)

    def test_gcs_unavailable_blocks_new_steps_then_counts_as_lost(self):
        self.s.fail_next = 1
        with self.assertRaises(L.LeaseUnavailable):
            self.a.renew()
        self.assertTrue(self.a.held)  # still within the local deadline
        self.c.advance(500)  # past ttl - safety since the last successful send
        self.s.fail_next = 1
        with self.assertRaises(L.LeaseLost):
            self.a.renew()
        with self.assertRaises(L.LeaseLost):
            self.a.intent("anything")

    def test_gcs_read_outage_during_acquisition(self):
        self.s.read_fails = True
        with self.assertRaises(L.LeaseUnavailable):
            make(self.s, self.c).acquire()

    def test_ambiguous_write_is_recovered_by_the_same_owner(self):
        self.s.ambiguous_next = 1
        with self.assertRaises(L.LeaseUnavailable):
            self.a.renew()  # landed, response lost: the local ETag is stale
        self.a.renew()  # 412, re-read shows this owner and generation: adopted
        self.assertEqual(self.s.record()["holder"]["owner_id"], self.a.holder.owner_id)

    def test_ambiguous_create_is_adopted_on_retry(self):
        s, c = self.new_store(), Clock()
        x = make(s, c)
        s.ambiguous_next = 1  # the genesis marker lands, its response is lost: adopted as ours
        rec = x.acquire()
        self.assertEqual(rec["generation"], 1)
        y_store = self.new_store()
        z = make(y_store, c, run="103")
        y_store.ambiguous_next = 2  # marker and lease both land, both responses lost
        with self.assertRaises(L.LeaseUnavailable):
            z.acquire()
        rec = z.acquire()
        self.assertEqual(rec["holder"]["owner_id"], z.holder.owner_id)
        self.assertEqual(len([w for w in y_store.writes if "lease-genesis" not in str(w[0])]), 1)

    def test_release_only_by_the_owner_and_never_a_delete(self):
        own = self.a.ownership()
        stranger = L.Holder("cleanup", "999", 3600)
        with self.assertRaises(L.LeaseLost):
            L.Lease.adopt(self.s, own, stranger, 600, 120, self.c, self.c.monotonic)
        forged = {**own, "generation": own["generation"] + 1}
        with self.assertRaises(L.LeaseLost):
            L.Lease.adopt(self.s, forged, self.a.holder, 600, 120, self.c, self.c.monotonic)
        verify = L.Lease.adopt(self.s, own, self.a.holder, 600, 120, self.c, self.c.monotonic)
        verify.release("clean")
        self.assertEqual(self.s.record()["status"], "released")
        self.assertIn(L.key_for(DEP), self.s.objects)  # overwritten, not deleted

    def test_heartbeat_thread_renews_and_reports_loss(self):
        ticks = threading.Semaphore(0)
        lost = []

        def sleep(_):
            ticks.acquire()
            return False

        hb = L.Heartbeat(self.a, 1, lost.append, sleep=sleep)
        with hb:
            ticks.release()
            for _ in range(200):
                if hb.renewals:
                    break
                threading.Event().wait(0.01)
            self.assertEqual(hb.renewals, 1)
            # another holder takes over (forced: test-only rewrite of the object)
            body = json.loads(self.s.objects[L.key_for(DEP)][0])
            body["holder"]["owner_id"] = "intruder"
            self.s.objects[L.key_for(DEP)] = (json.dumps(body).encode(), "9999")
            ticks.release()
            for _ in range(200):
                if lost:
                    break
                threading.Event().wait(0.01)
            ticks.release()
        self.assertEqual(len(lost), 1)
        self.assertIn("stop", lost[0])

    def test_history_is_bounded(self):
        for _ in range(50):
            self.a.renew()
        self.assertLessEqual(len(self.s.record()["history"]), L.HISTORY)


class ConcurrencyTest(StoreAgnostic):
    def test_heartbeats_and_intents_from_two_threads_never_lose_the_lease(self):
        s, c = self.new_store(), Clock()
        a = make(s, c)
        a.acquire()
        errors = []

        def work(n):
            try:
                for i in range(100):
                    (a.renew if n else a.intent)(*(() if n else (f"op-{i}",)))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(n,)) for n in (0, 1)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertEqual(s.refused, 0)


class GCSSpecificTest(StoreAgnostic):
    def test_cleanup_and_deploy_exclude_each_other(self):
        s, c = self.new_store(), Clock()
        deploy = make(s, c, kind="campaign", run="301", runtime=21600)
        deploy.acquire()
        with self.assertRaisesRegex(L.LeaseBusy, "held by campaign"):
            make(s, c, kind="cleanup", run="302").acquire()
        with self.assertRaises(L.LeaseBusy):
            make(s, c, kind="watchdog", run="exec-1", runtime=600).acquire()
        deploy.release("deployed-and-tested")
        self.assertEqual(make(s, c, kind="cleanup", run="302").acquire()["generation"], 2)


class DeletionThreatTest(unittest.TestCase):
    """Threat T-18 (doc 23): on GCS every lease writer can delete the object. The nine scenarios of
    the owner's review. Simulation; the real behaviour of versioned buckets is level A (G-08)."""

    def setUp(self):
        self.s, self.c = MemoryStore(), Clock()
        self.a = make(self.s, self.c, kind="campaign", run="101", runtime=21600)
        self.a.acquire()

    def delete(self):
        self.s.delete(L.key_for(DEP))

    def test_1_accidental_deletion_by_the_holder_does_not_free_the_lease(self):
        self.delete()
        with self.assertRaisesRegex(L.LeaseBusy, "deleted lease held by campaign"):
            make(self.s, self.c, kind="cleanup", run="202").acquire()

    def test_1b_the_holder_detects_its_own_deletion_and_stops(self):
        self.delete()
        with self.assertRaises(L.LeaseLost):
            self.a.renew()

    def test_2_deletion_by_a_compromised_identity_is_not_a_takeover(self):
        self.delete()
        intruder = make(self.s, self.c, kind="watchdog", run="exec-x", runtime=600)
        with self.assertRaises(L.LeaseBusy):
            intruder.acquire()
        self.assertNotIn(L.key_for(DEP), self.s.objects)  # nothing was recreated

    def test_3_after_deletion_a_legitimate_takeover_needs_the_usual_proof(self):
        self.a.intent("cloudsql.instances.delete pdr-x-legacy")
        self.delete()
        self.c.advance(700)  # expired, but the 6 h runtime bound has not elapsed
        b = make(self.s, self.c, kind="cleanup", run="202")
        with self.assertRaisesRegex(L.LeaseBusy, "not proven inactive"):
            b.acquire()
        rec = b.acquire(holder_inactive=lambda r: True)  # e.g. the GitHub run is cancelled
        self.assertEqual(rec["generation"], 2)  # numbering continues, no restart at 1
        self.assertEqual(rec["history"][-1]["event"], "acquired after deletion")

    def test_4_the_successor_inherits_the_pending_intent(self):
        self.a.intent("cloudsql.instances.delete pdr-x-legacy")
        self.delete()
        self.c.advance(700)
        rec = make(self.s, self.c, kind="cleanup", run="202").acquire(holder_inactive=lambda r: True)
        self.assertEqual(rec["previous_intent"]["operation"], "cloudsql.instances.delete pdr-x-legacy")

    def test_4b_takeover_without_deletion_also_hands_over_the_intent(self):
        self.a.intent("run.services.delete pdr-x-api")
        self.c.advance(700)
        rec = make(self.s, self.c, kind="cleanup", run="202").acquire(holder_inactive=lambda r: True)
        self.assertEqual(rec["previous_intent"]["operation"], "run.services.delete pdr-x-api")

    def test_5_replaced_holder_cannot_renew_intend_or_release(self):
        self.delete()
        self.c.advance(700)
        make(self.s, self.c, kind="cleanup", run="202").acquire(holder_inactive=lambda r: True)
        for action in (self.a.renew, lambda: self.a.intent("x"), lambda: self.a.release("done")):
            with self.subTest(), self.assertRaises(L.LeaseLost):
                action()
        self.assertEqual(self.s.record()["holder"]["run_id"], "202")

    def test_6_restoring_an_old_version_stops_both_holders_and_keeps_numbering_forward(self):
        self.delete()
        self.c.advance(700)
        b = make(self.s, self.c, kind="cleanup", run="202")
        b.acquire(holder_inactive=lambda r: True)  # generation 2
        self.s.restore_previous(L.key_for(DEP))  # operator restores generation 1 (holder 101)
        with self.assertRaises(L.LeaseLost):
            b.renew()  # its generation no longer matches
        with self.assertRaises(L.LeaseLost):
            self.a.renew()  # a restored copy is a new object generation: no silent resurrection
        rec = make(self.s, self.c, kind="watchdog", run="exec-2", runtime=600).acquire(holder_inactive=lambda r: True)
        self.assertEqual(rec["generation"], 3)  # max(restored 1, newest noncurrent 2) + 1

    def test_7_cleanup_and_deploy_race_on_the_recreation(self):
        self.a.release("deployed")
        self.delete()
        winners, errors = [], []

        def contender(kind, run):
            try:
                make(self.s, self.c, kind=kind, run=run).acquire(attempts=1)
                winners.append(run)
            except L.LeaseBusy as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=contender, args=(k, r)) for k, r in (("campaign", "301"), ("cleanup", "302"))]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.s.record()["holder"]["run_id"], winners[0])

    def test_8_an_old_process_resuming_after_replacement_is_refused(self):
        ownership = self.a.ownership()
        self.delete()
        self.c.advance(21600 + L.SKEW_S + 1)  # runtime bound elapsed: holder provably gone
        make(self.s, self.c, kind="cleanup", run="202").acquire()
        with self.assertRaises(L.LeaseLost):
            L.Lease.adopt(self.s, ownership, L.Holder("campaign", "101", 21600, ownership["owner_id"]), 600, 120,
                          self.c, self.c.monotonic)
        with self.assertRaises(L.LeaseLost):
            self.a.intent("compute.networks.delete pdr-x-net")

    def test_9_deletion_between_intent_and_call_is_not_prevented_but_is_visible(self):
        """The intent write succeeds, the object is deleted, the call goes out: the lease cannot
        stop a call already issued (no GCP resource API takes a fencing token, doc 23 §3). The
        successor sees the operation as previous_intent and must reconcile it first."""
        self.a.intent("sql.instances.delete pdr-x-legacy")
        self.delete()
        issued = ["sql.instances.delete pdr-x-legacy"]  # the paused call still lands
        self.c.advance(21600 + L.SKEW_S + 1)
        rec = make(self.s, self.c, kind="cleanup", run="202").acquire()
        self.assertEqual(rec["previous_intent"]["operation"], issued[0])

    def test_unreadable_history_fails_closed(self):
        self.delete()
        self.s.history_fails = True
        with self.assertRaises(L.LeaseMissing):
            make(self.s, self.c, kind="cleanup", run="202").acquire()
        self.assertNotIn(L.key_for(DEP), self.s.objects)

    def test_10_history_entirely_gone_is_not_a_first_acquisition(self):
        """Fourth brief §4.1: live object, noncurrent versions and soft delete all gone (purge, then
        7 days). The genesis marker, which holders cannot delete, refuses the recreation."""
        key = L.key_for(DEP)
        self.s.objects.pop(key)
        self.s.noncurrent.pop(key, None)
        self.c.advance(30 * 86400)
        with self.assertRaisesRegex(L.LeaseMissing, "genesis marker"):
            make(self.s, self.c, run="202").acquire(holder_inactive=lambda r: True)

    def test_10b_crash_between_marker_and_lease_is_recovered_by_the_same_holder_only(self):
        s = MemoryStore()
        a = make(s, self.c, run="301")
        s.put(L.genesis_key_for(DEP), json.dumps({"deployment_id": DEP, "owner_id": a.holder.owner_id}).encode(),
              if_generation_match="0")
        with self.assertRaises(L.LeaseMissing):
            make(s, self.c, run="302").acquire()
        self.assertEqual(a.acquire()["generation"], 1)

    def test_10c_unreadable_or_foreign_marker_fails_closed(self):
        s = MemoryStore()
        s.put(L.genesis_key_for(DEP), b"not json", if_generation_match="0")
        with self.assertRaises(L.LeaseMissing):
            make(s, self.c, run="303").acquire()
        s2 = MemoryStore()
        s2.put(L.genesis_key_for(DEP), b"{}", if_generation_match="0")
        s2.read_fails = True
        with self.assertRaises(L.LeaseUnavailable):
            make(s2, self.c, run="304").acquire()

    def test_10d_concurrent_first_acquisition_loser_is_busy_not_missing(self):
        """Fifth brief §3.1 (race on the marker): the winner created the marker and has not written
        the lease yet. The loser must end LeaseBusy (read again), not LeaseMissing, which would send
        an ordinary race to the break-glass procedure. With real latencies (G-08) this interleaving
        is common; in-memory threads rarely produce it, so it is forced here."""
        s = MemoryStore()
        winner = make(s, self.c, run="401")
        s.put(L.genesis_key_for(DEP), json.dumps({"deployment_id": DEP, "owner_id": winner.holder.owner_id,
                                                  "created_at": L._iso(self.c())}).encode(), if_generation_match="0")
        with self.assertRaisesRegex(L.LeaseBusy, "lost every acquisition race"):
            make(s, self.c, run="402").acquire()
        self.assertNotIn(L.key_for(DEP), s.objects)
        self.assertEqual(winner.acquire()["generation"], 1)  # the winner finishes undisturbed
        with self.assertRaisesRegex(L.LeaseBusy, "held by"):
            make(s, self.c, run="403").acquire()

    def test_10e_orphan_marker_of_another_owner_is_busy_within_grace_then_missing(self):
        """A marker whose creator died before writing the lease: other owners wait out the grace
        period (LeaseBusy), then refuse (LeaseMissing, break-glass). Never a silent recreation."""
        s = MemoryStore()
        s.put(L.genesis_key_for(DEP), json.dumps({"deployment_id": DEP, "owner_id": "dead-owner",
                                                  "created_at": L._iso(self.c())}).encode(), if_generation_match="0")
        with self.assertRaises(L.LeaseBusy):
            make(s, self.c, run="404").acquire()
        self.c.advance(L.GENESIS_GRACE_S + L.SKEW_S + 1)
        with self.assertRaisesRegex(L.LeaseMissing, "genesis marker"):
            make(s, self.c, run="405").acquire()
        self.assertNotIn(L.key_for(DEP), s.objects)

    def test_first_ever_acquisition_still_starts_at_one(self):
        s = MemoryStore()
        self.assertEqual(make(s, Clock()).acquire()["generation"], 1)


class FakeTransport:
    """Records requests and answers like the Cloud Storage JSON API [D: request preconditions]."""

    def __init__(self):
        self.objects: dict[str, tuple[bytes, int]] = {}
        self.noncurrent: dict[str, list[tuple[bytes, int]]] = {}
        self.soft_deleted: dict[str, list[tuple[bytes, int]]] = {}
        self.calls: list[tuple[str, str, dict]] = []
        self.gen = 1700000000000000
        self.next_status: int | None = None

    def __call__(self, method, url, headers, body):
        from urllib.parse import parse_qs, unquote, urlparse
        self.calls.append((method, url, dict(headers)))
        if self.next_status is not None:
            status, self.next_status = self.next_status, None
            return status, {}, b"{}"
        u = urlparse(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if method == "GET" and u.path.endswith("/o"):
            key = q["prefix"]
            if q.get("softDeleted") == "true":
                items = [{"name": key, "generation": str(g), "softDeleteTime": "2026-12-11T00:00:00Z"}
                         for _, g in self.soft_deleted.get(key, [])]
                return 200, {}, json.dumps({"items": items}).encode()
            items = [{"name": key, "generation": str(g), "timeDeleted": "2026-12-11T00:00:00Z"}
                     for _, g in self.noncurrent.get(key, [])]
            if key in self.objects:
                items.append({"name": key, "generation": str(self.objects[key][1])})
            return 200, {}, json.dumps({"items": items}).encode()
        if method == "GET":
            key = unquote(u.path.rsplit("/o/", 1)[1])
            if "generation" in q:
                pool = self.soft_deleted if q.get("softDeleted") == "true" else self.noncurrent
                for data, g in pool.get(key, []):
                    if str(g) == q["generation"]:
                        return 200, {"X-Goog-Generation": str(g)}, data
                return 404, {}, b"{}"
            if key not in self.objects:
                return 404, {}, b"{}"
            data, gen = self.objects[key]
            return 200, {"X-Goog-Generation": str(gen)}, data
        key = q["name"]
        current = self.objects.get(key, (b"", 0))[1]
        if int(q["ifGenerationMatch"]) != current:
            return 412, {}, b'{"error": {"code": 412}}'
        self.gen += 1
        if key in self.objects:
            self.noncurrent.setdefault(key, []).append(self.objects[key])
        self.objects[key] = (body, self.gen)
        return 200, {}, json.dumps({"name": key, "generation": str(self.gen)}).encode()


class GCSStoreTest(unittest.TestCase):
    def purge_history(self, key):
        """A compromised holder deletes the live object and every noncurrent generation: all of it
        lands in soft delete, which holders cannot shorten."""
        moved = self.t.noncurrent.pop(key, []) + ([self.t.objects.pop(key)] if key in self.t.objects else [])
        self.t.soft_deleted.setdefault(key, []).extend(moved)

    def test_purged_history_is_read_from_soft_delete(self):
        c = Clock()
        a = make(self.store, c, kind="campaign", runtime=21600)
        a.acquire()
        a.renew()
        self.purge_history(L.key_for(DEP))
        with self.assertRaisesRegex(L.LeaseBusy, "deleted lease"):
            make(self.store, c, run="202").acquire()
        c.advance(21600 + L.SKEW_S + 1)
        rec = make(self.store, c, run="202").acquire()
        self.assertEqual(rec["generation"], 2)
        self.assertIn("after deletion", rec["history"][-1]["event"])

    def test_unreadable_soft_delete_listing_fails_closed(self):
        c = Clock()
        make(self.store, c).acquire()
        self.purge_history(L.key_for(DEP))
        orig = self.t.__call__

        def broken(method, url, headers, body):
            if "softDeleted=true" in url and "/o?" in url:
                return 403, {}, b"{}"
            return orig(method, url, headers, body)

        self.store.transport = broken
        with self.assertRaises(L.LeaseMissing):
            make(self.store, c, run="202").acquire()

    def setUp(self):
        self.t = FakeTransport()
        self.store = L.GCSStore("pdr-state-test", self.t, token=lambda: "test-token")

    def test_protocol_over_the_json_api(self):
        c = Clock()
        a, b = make(self.store, c), make(self.store, c, run="202")
        a.acquire()
        with self.assertRaises(L.LeaseBusy):
            b.acquire()
        a.renew()
        a.intent("run.services.delete pdr-c1-api")
        c.advance(700)
        b.acquire(holder_inactive=lambda r: True)
        with self.assertRaises(L.LeaseLost):
            a.renew()
        rec = L.read(self.store, DEP)
        self.assertEqual((rec["generation"], rec["holder"]["run_id"]), (2, "202"))

    def test_every_write_carries_a_generation_precondition_and_a_bearer_token(self):
        make(self.store, Clock()).acquire()
        posts = [c for c in self.t.calls if c[0] == "POST"]
        self.assertTrue(posts)
        for _, url, headers in self.t.calls:
            self.assertEqual(headers["Authorization"], "Bearer test-token")
        for _, url, _ in posts:
            self.assertIn("ifGenerationMatch=0", url)  # marker and first lease: create-only
        self.assertIn("name=lease-genesis%2F" + DEP + ".json", posts[0][1])
        self.assertIn("name=leases%2F" + DEP + ".json", posts[1][1])

    def test_deleted_lease_is_judged_from_the_versions_listing(self):
        c = Clock()
        make(self.store, c, kind="campaign").acquire()
        key = L.key_for(DEP)
        self.t.noncurrent.setdefault(key, []).append(self.t.objects.pop(key))  # deleted, versioned
        with self.assertRaisesRegex(L.LeaseBusy, "deleted lease"):
            make(self.store, c, kind="cleanup", run="202").acquire()
        listing = [u for m, u, _ in self.t.calls if m == "GET" and "versions=true" in u]
        self.assertTrue(listing)

    def test_unconditional_write_is_refused_locally(self):
        with self.assertRaises(ValueError):
            self.store.put("leases/x.json", b"{}", if_generation_match=None)

    def test_status_classification(self):
        self.assertIsInstance(L.GCSStore._classify(412), L.PreconditionFailed)
        self.assertIsInstance(L.GCSStore._classify(404), L.NotFound)
        for status in (403, 429, 500, 503):
            self.assertIsInstance(L.GCSStore._classify(status), L.Unavailable)
        self.t.next_status = 503
        with self.assertRaises(L.Unavailable):
            self.store.get("leases/x.json")

    def test_transport_errors_are_unavailable(self):
        def broken(*_):
            raise TimeoutError("read timeout")
        with self.assertRaises(L.Unavailable):
            L.GCSStore("b", broken, token=lambda: "t").get("leases/x.json")


if __name__ == "__main__":
    unittest.main()

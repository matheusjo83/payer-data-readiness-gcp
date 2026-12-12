"""Token renewal (A-10 §6): offline, fake clock and fake token source; no cloud."""

import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))

from pdr_step import credentials as C  # noqa: E402


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class Env:
    def __init__(self, life=3600, fail_fetch=False, fail_apply=False):
        self.clock = Clock()
        self.life, self.fail_fetch, self.fail_apply = life, fail_fetch, fail_apply
        self.fetches, self.applied = 0, []
        self.lock = threading.Lock()
        self.mgr = C.TokenManager(self.fetch, self.apply, C.Policy(), self.clock)

    def fetch(self):
        with self.lock:
            self.fetches += 1
            n = self.fetches
        if self.fail_fetch:
            raise ConnectionError("metadata server down")
        return C.Token(f"synthetic-token-{n}", self.clock() + self.life)

    def apply(self, conn, tok):
        if self.fail_apply:
            raise RuntimeError("secret update failed")
        self.applied.append(tok.value)


class Renewal(unittest.TestCase):
    def test_renews_before_the_statement_when_life_is_short(self):
        e = Env()
        e.mgr.ensure("c", estimate_s=600)
        self.assertEqual(e.fetches, 1)
        e.mgr.ensure("c", estimate_s=600)  # still enough
        self.assertEqual(e.fetches, 1)
        e.clock.t += 3600 - 600 - 300 - 60 - 15 + 1  # just below the required remaining life
        e.mgr.ensure("c", estimate_s=600)
        self.assertEqual(e.fetches, 2)

    def test_never_relies_on_acceptance_after_exp(self):
        e = Env()
        e.mgr.ensure("c", estimate_s=10)
        e.clock.t = e.mgr.current.expires_at - 30  # nominal life left 30 s < skew + margin
        e.mgr.ensure("c", estimate_s=10)
        self.assertEqual(e.fetches, 2)

    def test_statement_longer_than_any_token_is_refused(self):
        e = Env()
        with self.assertRaises(C.StatementTooLong):
            e.mgr.ensure("c", estimate_s=3400)
        self.assertEqual(e.fetches, 0)

    def test_renewal_failure_means_the_statement_never_starts(self):
        e = Env(fail_fetch=True)
        ran = []
        out, why = C.run_statement(e.mgr, "c", lambda c: ran.append(1), estimate_s=10, idempotent=True)
        self.assertEqual((out, ran), (C.FAILED, []))
        self.assertIn("not started", why)
        self.assertNotIn("synthetic-token", why)

    def test_fresh_token_too_short_is_a_renewal_failure(self):
        e = Env(life=200)
        with self.assertRaises(C.RenewalFailed):
            e.mgr.ensure("c", estimate_s=60)

    def test_failure_during_secret_update_marks_the_connection_unusable(self):
        e = Env(fail_apply=True)
        with self.assertRaises(C.SecretUpdateFailed):
            e.mgr.ensure("c", estimate_s=10)
        e.fail_apply = False
        with self.assertRaises(C.SecretUpdateFailed):  # still unusable: reconnect, new manager
            e.mgr.ensure("c", estimate_s=10)

    def test_token_repr_hides_the_value(self):
        self.assertNotIn("abc", repr(C.Token("abc-secret", 1.0)))


class Limits(unittest.TestCase):
    """A-11 §6: margins are cumulative; the effective limit of a fresh 3600 s token is 3225 s."""

    def test_effective_limit_is_3225(self):
        self.assertEqual(C.Policy().max_statement_s, 3225)

    def test_3224_and_3225_accepted_3226_refused(self):
        for est in (3224, 3225):
            with self.subTest(est=est):
                e = Env()
                e.mgr.ensure("c", estimate_s=est)
                self.assertEqual(e.fetches, 1)
        e = Env()
        with self.assertRaises(C.StatementTooLong):
            e.mgr.ensure("c", estimate_s=3226)
        self.assertEqual(e.fetches, 0)

    def test_retries_count_toward_the_limit(self):
        with self.assertRaises(C.StatementTooLong):
            Env().mgr.ensure("c", estimate_s=1700, attempts=2)

    def test_unpredictable_duration_is_refused(self):
        e = Env()
        out, why = C.run_statement(e.mgr, "c", lambda c: 1, estimate_s=None, idempotent=True)
        self.assertEqual(out, C.FAILED)
        self.assertIn("no duration bound", why)

    def test_token_issued_earlier_is_renewed(self):
        e = Env()
        e.mgr.current = C.Token("synthetic-old", e.clock() + 1000)  # issued 2600 s ago
        e.mgr.ensure("c", estimate_s=900)  # needs 1215 > 1000 - 60
        self.assertEqual(e.fetches, 1)

    def test_token_with_shorter_life_than_expected(self):
        e = Env(life=1800)
        e.mgr.ensure("c", estimate_s=1425)  # 1800 - 60 - 315
        with self.assertRaises(C.RenewalFailed):
            Env(life=1800).mgr.ensure("c", estimate_s=1426)

    def test_slow_renewal_is_judged_after_it_returns(self):
        e = Env()
        orig = e.fetch

        def slow():
            tok = orig()
            e.clock.t += 400  # renewal took 400 s: the token aged meanwhile
            return tok

        e.mgr.fetch = slow
        with self.assertRaises(C.RenewalFailed):
            e.mgr.ensure("c", estimate_s=3000)  # 3600 - 400 - 60 = 3140 < 3315

    def test_divergent_clock_inside_the_skew_bound(self):
        e = Env()
        e.mgr.ensure("c", estimate_s=100)
        e.clock.t = e.mgr.current.expires_at - 60 - 415  # exactly the required life left
        e.mgr.ensure("c", estimate_s=100)
        self.assertEqual(e.fetches, 1)
        e.clock.t += 1  # one second later: renew
        e.mgr.ensure("c", estimate_s=100)
        self.assertEqual(e.fetches, 2)

    def test_overrun_is_recorded_not_hidden(self):
        e = Env()

        def long(c):
            e.clock.t += 50
            return "ok"

        self.assertEqual(C.run_statement(e.mgr, "c", long, estimate_s=10, idempotent=True)[0], C.OK)
        self.assertEqual(e.mgr.overruns, [40])

    def test_overrun_into_expiry_fails_as_401_and_is_not_called_expiry(self):
        e = Env()
        calls = []

        def stmt(c):
            calls.append(1)
            e.clock.t += 3700  # ran far past its estimate: the token expired mid-statement
            raise C.AuthRejected()

        out, why = C.run_statement(e.mgr, "c", stmt, estimate_s=600, idempotent=False)
        self.assertEqual(out, C.FAILED)
        self.assertIn("not idempotent", why)


class Outcomes(unittest.TestCase):
    def test_401_renews_once_and_retries_only_idempotent(self):
        e = Env()
        calls = []

        def stmt(c):
            calls.append(1)
            if len(calls) == 1:
                raise C.AuthRejected()
            return "rows"

        self.assertEqual(C.run_statement(e.mgr, "c", stmt, estimate_s=10, idempotent=True), (C.RETRIED, "rows"))
        self.assertEqual(e.fetches, 2)
        e2, cleaned = Env(), []
        calls.clear()
        out, why = C.run_statement(e2.mgr, "c", stmt, estimate_s=10, idempotent=False, on_failure=cleaned.append)
        self.assertEqual(out, C.FAILED)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(cleaned), 1)  # orphan/multipart cleanup scheduled

    def test_second_401_is_not_called_expiry(self):
        e = Env()

        def stmt(c):
            raise C.AuthRejected()

        out, why = C.run_statement(e.mgr, "c", stmt, estimate_s=10, idempotent=True)
        self.assertEqual(out, C.FAILED)
        self.assertIn("invalid credential or permission, not expiry", why)
        self.assertEqual(e.fetches, 2)  # one renewal, no loop

    def test_403_does_not_renew(self):
        e = Env()
        out, _ = C.run_statement(e.mgr, "c", lambda c: (_ for _ in ()).throw(C.Forbidden()), estimate_s=10, idempotent=True)
        self.assertEqual((out, e.fetches), (C.FAILED, 1))

    def test_interrupted_commit_goes_through_reconciliation(self):
        def boom(c):
            raise C.Ambiguous()

        e = Env()
        self.assertEqual(C.run_statement(e.mgr, "c", boom, estimate_s=10, idempotent=True)[0], C.NEEDS_RECONCILIATION)
        e = Env()
        self.assertEqual(C.run_statement(e.mgr, "c", boom, estimate_s=10, idempotent=False, reconcile=lambda c: True),
                         (C.OK, "committed (confirmed by reconciliation)"))
        e = Env()
        self.assertEqual(C.run_statement(e.mgr, "c", boom, estimate_s=10, idempotent=False, reconcile=lambda c: False)[0],
                         C.NEEDS_RECONCILIATION)
        attempts = []

        def flaky(c):
            attempts.append(1)
            if len(attempts) == 1:
                raise C.Ambiguous()
            return "done"

        e = Env()
        self.assertEqual(C.run_statement(e.mgr, "c", flaky, estimate_s=10, idempotent=True, reconcile=lambda c: False),
                         (C.RETRIED, "done"))

    def test_classification(self):
        self.assertIs(C.classify(401), C.AuthRejected)
        self.assertIs(C.classify(403), C.Forbidden)
        for s in (None, 500, 503, 408, 429):
            self.assertIs(C.classify(s), C.Ambiguous)
        self.assertIsNone(C.classify(404))

    def test_concurrent_statements_share_one_renewal(self):
        e = Env()
        barrier = threading.Barrier(8)

        def worker():
            barrier.wait()
            e.mgr.ensure("c", estimate_s=60)

        th = [threading.Thread(target=worker) for _ in range(8)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        self.assertEqual(e.fetches, 1)


if __name__ == "__main__":
    unittest.main()

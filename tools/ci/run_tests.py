#!/usr/bin/env python3
"""The whole unit test suite, in several processes of one machine (CI-PAR, doc 106). pdr: security-relevant

    python3 tools/ci/run_tests.py              # one process per processor
    python3 tools/ci/run_tests.py --jobs 1     # one after the other, same accounting

Same tests as `python3 -m unittest discover -s tests`: that discovery runs once, here, and the processes are forked from it. Nothing is
selected or left out, whatever changed. A group is a test class; its tests stay together and in order. Free processes take the next group.

It fails (exit 1) if a test fails, or if the accounting is not exact: every discovered test must have been reported once, by one process.
So a process that dies, stops early or loses a result is a failure, never a smaller suite. An empty discovery is also a failure.
`SLOW_FIRST` only changes the order. No option or environment variable leaves a test out. Standard library only.
"""

from __future__ import annotations

import argparse
import io
import itertools
import multiprocessing as mp
import os
import sys
import time
import traceback
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from multiprocessing.connection import wait
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SLOW_FIRST = ("test_gate_container_run.", "test_gate_error_text.", "test_gate_pin.", "test_s02.", "test_gate_what_runs.", "test_a21_hardening.")
OUTCOMES = ("ok", "skipped", "expected failure", "FAIL", "ERROR", "unexpected success")
BAD = ("FAIL", "ERROR", "unexpected success")


def flat(suite) -> list[unittest.TestCase]:
    return [t for x in suite for t in (flat(x) if isinstance(x, unittest.TestSuite) else [x])]


def discover(root: Path = ROOT) -> list[unittest.TestCase]:
    """As `python -m unittest discover -s tests` from `root`: the same folders in `sys.path`, the same loader."""
    sys.path[:] = [str(root)] + [p for p in sys.path if Path(p or ".").resolve() != Path(__file__).resolve().parent]
    return flat(unittest.TestLoader().discover(str(root / "tests")))


def group(tests: list) -> list[list[int]]:
    """Positions in the discovery order, one list per run of tests of the same class; the slow ones first."""
    out = [[i for i, _ in g] for _, g in itertools.groupby(enumerate(tests), key=lambda x: type(x[1]))]
    return sorted(out, key=lambda g: next((n for n, s in enumerate(SLOW_FIRST) if tests[g[0]].id().startswith(s)), len(SLOW_FIRST)))


class _Result(unittest.TestResult):
    """One outcome per test: the worst of what unittest reports for it, subtests included."""

    def __init__(self, positions: dict):
        super().__init__()
        self.positions, self.seen, self.loose = positions, {}, []

    def note(self, test, outcome: str, text: str = "") -> None:
        test = getattr(test, "test_case", test)  # a subtest counts for its test
        i = self.positions.get(id(test))
        if i is None:  # setUpClass, setUpModule and the like: not a test
            self.loose.append((outcome, str(test), text))
            return
        old, texts = self.seen.get(i, ("ok", []))
        self.seen[i] = (max(old, outcome, key=OUTCOMES.index), [*texts, text] if text else texts)

    def addSuccess(self, test):
        self.note(test, "ok")

    def addSkip(self, test, why):
        self.note(test, "skipped", why)

    def addExpectedFailure(self, test, err):
        self.note(test, "expected failure")

    def addUnexpectedSuccess(self, test):
        self.note(test, "unexpected success")

    def addFailure(self, test, err):
        self.note(test, "FAIL", "".join(traceback.format_exception(*err)))

    def addError(self, test, err):
        self.note(test, "ERROR", "".join(traceback.format_exception(*err)))

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.note(test, "FAIL" if issubclass(err[0], test.failureException) else "ERROR", f"{subtest}\n" + "".join(traceback.format_exception(*err)))


def run_group(tests: list, positions: list[int]) -> dict:
    result, out, start = _Result({id(tests[i]): i for i in positions}), io.StringIO(), time.monotonic()
    with redirect_stdout(out), redirect_stderr(out):
        unittest.TestSuite(tests[i] for i in positions).run(result)
    skipped_class = [x for x in result.loose if x[0] == "skipped"]
    if skipped_class and not result.seen:  # SkipTest in setUpClass: unittest reports the class once and runs nothing
        result.seen = {i: ("skipped", [skipped_class[0][2]]) for i in positions}
    return {"seen": result.seen, "loose": [x for x in result.loose if x[0] in BAD], "out": out.getvalue(), "seconds": time.monotonic() - start}


def _worker(tests: list, conn) -> None:
    signature = [t.id() for t in tests]
    while (positions := conn.recv()) is not None:
        r = run_group(tests, positions)
        r["ids"] = {i: signature[i] for i in r["seen"]}
        conn.send(r)
    conn.close()
    sys.stdout.flush()
    os._exit(0)  # the parent's exit handlers are not this process's


def run(tests: list, jobs: int, stream=sys.stdout) -> bool:
    say = lambda s: print(s, file=stream, flush=True)  # noqa: E731
    ctx, pending, reports, lost, open_ = mp.get_context("fork"), group(tests), [], [], {}
    stream.flush()
    start = time.monotonic()
    for _ in range(max(1, min(jobs, len(pending)))):
        here, there = ctx.Pipe()
        p = ctx.Process(target=_worker, args=(tests, there))
        p.start()
        there.close()
        open_[here] = [p, None]

    def feed(conn) -> None:
        g = pending.pop(0) if pending else None
        open_[conn][1] = g
        try:
            conn.send(g)
        except OSError:
            pass  # it died: `recv` says so below
        if g is None:
            p, _ = open_.pop(conn)
            p.join()
            conn.close()

    for conn in list(open_):
        feed(conn)
    while open_:
        for conn in wait(list(open_)):
            p, g = open_[conn]
            try:
                r = conn.recv()
            except (EOFError, OSError):
                p.join()
                lost.append((g, p.exitcode))
                del open_[conn]
                continue
            reports.append((g, r))
            for i, (outcome, texts) in sorted(r["seen"].items()):
                say(f"{r['ids'][i]} ... {outcome}" + (f": {texts[0]}" if outcome == "skipped" and texts else ""))
            feed(conn)
    lost += [(g, None) for g in pending]  # no process was left to run them
    return account(tests, reports, lost, time.monotonic() - start, say)


def account(tests: list, reports: list, lost: list, seconds: float, say=print) -> bool:
    """Print the summary; True only when every discovered test was reported exactly once and none is bad."""
    times, outcomes, problems = Counter(), Counter(), []
    for g, r in reports:
        for i, (outcome, texts) in r["seen"].items():
            if i not in g or r["ids"][i] != tests[i].id():
                problems.append(f"reported by a group it is not in: {r['ids'][i]}")
            times[i] += 1
            outcomes[outcome] += 1
            if outcome in BAD:
                problems.append(f"{outcome}: {tests[i].id()}\n" + "\n".join(texts) + r["out"])
        problems += [f"{outcome}: {name}\n{text}" for outcome, name, text in r["loose"]]
    problems += [f"a process ended (exit {code}) while running {tests[g[0]].id()} and {len(g) - 1} more" for g, code in lost]
    problems += [f"not reported exactly once ({times[i]}): {t.id()}" for i, t in enumerate(tests) if times[i] != 1]
    if not tests:
        problems.append("no test was discovered")
    for p in problems:
        say("=" * 70 + "\n" + p)
    slow = sorted(((r["seconds"], tests[g[0]].id().rsplit(".", 1)[0]) for g, r in reports), reverse=True)[:8]
    say("-" * 70 + "\nslowest classes: " + ", ".join(f"{n} {s:.1f}s" for s, n in slow))
    say(f"Ran {sum(times.values())} of {len(tests)} discovered tests in {seconds:.3f}s; "
        + ", ".join(f"{k}={outcomes[k]}" for k in OUTCOMES if outcomes[k]))
    say("FAILED" if problems else "OK")
    return not problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    args = ap.parse_args(argv)
    os.chdir(ROOT)
    return 0 if run(discover(), args.jobs) else 1


if __name__ == "__main__":
    sys.exit(main())

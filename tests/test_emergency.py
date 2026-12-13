"""Emergency procedure (0.4-04): dry-run rehearsal, order and guards. Synthetic project ids."""

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "emergency"))
import emergency as E  # noqa: E402

DEP, CAMP, CTL = "c1-smoke-20261211", "pdr-c1-000000", "pdr-ctl-000000"


class EmergencyTest(unittest.TestCase):
    def test_rehearsal_order_and_no_problems(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = E.main(["--deployment", DEP, "--campaign-project", CAMP, "--control-project", CTL,
                         "--service", "pdr-c1-api", "--sql", "pdr-c1-sql"])
        self.assertEqual(rc, 0)
        steps = E.plan(DEP, CAMP, CTL, ["pdr-c1-api"], ["pdr-c1-sql"])
        self.assertEqual([s["step"] for s in steps], [1, 2, 3, 3, 4, 4, 4, 5, 6, 7])
        cmds = [s["command"] for s in steps if s["command"]]
        self.assertLess(cmds.index(next(c for c in cmds if "sql export" in c)),
                        cmds.index(next(c for c in cmds if "instances delete" in c)))
        self.assertIn("dry-run", buf.getvalue())
        self.assertTrue(all(CTL not in c for c in cmds))  # watchdog not paused by default

    def test_guards(self):
        for camp, ctl in ((CTL, CTL), ("my-first-project-12345", CTL), ("other", CTL)):
            with self.subTest(camp=camp), self.assertRaises(E.Refused):
                E.plan(DEP, camp, ctl, [], [])
        with self.assertRaises(E.Refused):
            E.plan(DEP, CAMP, CTL, ["someone-else-svc"], [])
        steps = E.plan(DEP, CAMP, CTL, [], [])
        steps.append({"step": 8, "why": "x", "command": f"gcloud iam service-accounts keys create k.json --project={CAMP}", "manual": None})
        steps.append({"step": 9, "why": "x", "command": "gcloud run services delete x --project=pdr-zz-111111", "manual": None})
        problems = E.check(steps, CAMP, CTL)
        self.assertTrue(any("forbidden" in p for p in problems))
        self.assertTrue(any("another project" in p for p in problems))

    def test_pause_watchdog_only_when_asked_and_only_the_scheduler(self):
        steps = E.plan(DEP, CAMP, CTL, [], [], pause_watchdog=True)
        self.assertIn("scheduler jobs pause", steps[0]["command"])
        self.assertEqual(E.check(steps, CAMP, CTL), [])

    def test_never_executes(self):
        src = (ROOT / "tools/emergency/emergency.py").read_text()
        self.assertNotIn("subprocess", src)
        self.assertNotIn("os.system", src)


if __name__ == "__main__":
    unittest.main()

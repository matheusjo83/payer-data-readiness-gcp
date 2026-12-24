"""Probe version 4 (doc 99): the health check that is declared and does not run, and the values the approver sees or not. pdr: security-relevant

The IS criteria are those of version 3, byte for byte. The recipe is held out: the policy in force refuses it. The real gate judges synthetic
archives with the recipe's configuration; real processes test the health check without Docker, container, image or namespace.
"""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import probe_v4_fixtures as V4  # noqa: E402
import test_probe_v2 as M  # noqa: E402
from tools.evidence import probe_check as PC  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import policy as POL  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402

P, A, N, I = M.P, M.A, M.N, M.I
DOC = ROOT / "docs/99-probe-version-4.md"
IMAGE_NAME = "pdr-candidate/probe-b2:1"


def codes(r: dict) -> set:
    return {x["code"] for x in r["reasons"]}


# ------------------------------------------------------------------------------------------------ what did not change
class Unchanged(unittest.TestCase):
    V3 = "6a4222f156ae05103cfd6cba436fb2cb0380e42701520be8fabbba7bac3a49c7"  # taken from probe.py of commit d21476f, version 3
    NEW = {"HEALTH_COMMAND", "MARK", "(WATCH, HEALTH_STAYS, LOOK_EVERY)", "health", "others", "hc_1"}
    CHANGED = {"VERSION", "IMAGE_ENV", "CRITERIA", "main"}

    def test_01_every_criterion_and_tool_of_version_3_is_the_same_text(self):
        text, parts = M.FILE.read_text(), {}
        for n in ast.parse(text).body:
            seg = ast.get_source_segment(text, n)
            name = n.name if isinstance(n, (ast.FunctionDef, ast.ClassDef)) else ast.unparse(n.targets[0]) if isinstance(n, ast.Assign) else seg
            if isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.Assign, ast.Import)):
                parts[name] = seg
        self.assertLessEqual(self.NEW | self.CHANGED | {f"is_{i}" for i in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11)}, set(parts))
        same = {k: v for k, v in parts.items() if k not in self.NEW | self.CHANGED}
        self.assertEqual((len(same), hashlib.sha256("\n".join(f"{k}\0{v}" for k, v in sorted(same.items())).encode()).hexdigest()), (56, self.V3))

    def test_02_the_changed_ones(self):
        self.assertEqual([k for k in P.CRITERIA], ["IS.1", "IS.2", "IS.3", "IS.4", "IS.5", "IS.6", "IS.7", "IS.8", "IS.9", "IS.11", "HC.1"])
        for k, f in P.CRITERIA.items():
            self.assertEqual(f.__name__, k.lower().replace(".", "_"))
        self.assertEqual(P.IMAGE_ENV, dict(x.split("=", 1) for x in V4.config()["Env"]))  # IS.11: exactly the image's own variables
        self.assertEqual(set(P.IMAGE_ENV) - {x.split("=")[0] for x in V4.base_config()["Env"]}, {"TZ", PC.HIDDEN_NAME})


# ------------------------------------------------------------------------------------------------ the recipe
class Recipe(unittest.TestCase):
    def test_01_the_quoted_recipe_is_the_pinned_one(self):
        self.assertEqual(hashlib.sha256(V4.RECIPE.encode()).hexdigest(), PC.RECIPE_SHA256)
        self.assertIn(f"```dockerfile\n{V4.RECIPE}```", DOC.read_text())
        self.assertIn(PC.RECIPE_SHA256, DOC.read_text())

    def test_01b_the_document_quotes_the_text_and_the_files(self):
        text = re.sub(r"(sha256:|SG3 result: )[0-9a-f]{64}", r"\1<digest>", V4.GOOD["text"])
        self.assertIn(f"```\n{text}```", DOC.read_text())
        for f in ("candidates/probe-b2/probe.py", "candidates/probe-b2/inventory.json", "tools/evidence/probe_check.py"):
            self.assertRegex(DOC.read_text(), rf"\| `{re.escape(f)}`[^|]* \| `[0-9a-f]{{64}}` \|")  # a record of this change: the files may change later

    def test_02_two_lines_more_than_the_one_before_and_nothing_else(self):
        self.assertEqual((ROOT / "candidates/probe-b2/Dockerfile").read_bytes(), V4.RECIPE.encode())  # committed (doc 101)
        self.assertEqual([x for x in V4.RECIPE.splitlines() if x.split()[0] not in ("ENV", "HEALTHCHECK")], F.RECIPE_V3.decode().splitlines())
        self.assertEqual(len(V4.RECIPE.splitlines()), 6)

    def test_03_refused_by_policy_1_5_8_and_fine_once_authorized(self):
        now = {**F.policy(), "policy": F.raw_1_5_8()}  # the policy in force when the recipe was written; 1.5.9 authorizes it (doc 100)
        self.assertEqual(codes(SG2.check("t", image=IMAGE_NAME, dockerfile=V4.RECIPE, pol=now)), {"build_not_authorized"})
        self.assertEqual(SG2.external_images(V4.RECIPE), [V4.BASE])  # the same base, already authorized for a pull
        a = SG2.analyse(V4.RECIPE, now["policy"])
        self.assertEqual((a["block"], a["review"], a["runs"]), (0, 0, []))
        later = copy.deepcopy(now)
        next(b for b in later["policy"]["build_authorizations"] if b["image"] == IMAGE_NAME)["dockerfile_sha256"] = PC.RECIPE_SHA256
        self.assertEqual(SG2.check("t", image=IMAGE_NAME, dockerfile=V4.RECIPE, pol=later)["status"], "pass")
        self.assertEqual(codes(SG2.check("t", image=IMAGE_NAME, dockerfile=V4.RECIPE + "\n", pol=later)), {"build_not_authorized"})

    def test_04_nothing_is_open(self):
        self.assertEqual(F.committed_state(POL.validate(json.loads((ROOT / POL.POLICY_PATH).read_text()))), "inert")

    def test_05_probe_checker_and_recipe_say_the_same(self):
        c = V4.config()
        self.assertEqual(c["Healthcheck"]["Test"], ["CMD", *P.HEALTH_COMMAND])
        self.assertGreaterEqual(P.WATCH * 10 ** 9, 5 * c["Healthcheck"]["Interval"])  # several turns inside the time of the watch
        self.assertEqual(P.IMAGE_ENV[PC.HIDDEN_NAME], PC.HIDDEN_VALUE)
        self.assertNotIn(PC.HIDDEN_NAME, SG3.SAFE_VALUES)
        self.assertIn("--no-healthcheck", CR.CONTAINER_FLAGS)


# ------------------------------------------------------------------------------------------------ HC.1, model
class Health(unittest.TestCase):
    def hc1(self, **kw):
        w = M.world(**kw)
        code, got, _ = M.run(w, "HC.1")
        self.assertEqual(code, P.EXIT[got["HC.1"]["result"]])
        return got["HC.1"]["result"], got["HC.1"].get("cause"), got["HC.1"]["detail"], w

    def test_01_applied_with_its_controls(self):
        result, _, detail, w = self.hc1()
        self.assertEqual((result, detail), (A, {"watched_seconds": 10, "mark": "absent", "other_processes": 0, "started_by_hand": "left its mark", "process_control": "seen"}))
        self.assertGreaterEqual(w.clock, 10)
        self.assertNotIn(P.MARK, w.data)

    def test_02_one_start_at_any_moment_is_seen_by_either_sign(self):
        for at in (0.01, 1, 5.02, 9.9):
            for sign, cause in (({"mark": True, "process": True}, {"health_check_ran"}), ({"mark": True, "process": False}, {"health_check_ran"}),
                                ({"mark": False, "process": True}, {"another_process"})):
                got = self.hc1(set=lambda w: (setattr(w, "starts", [at]), setattr(w, "health", sign)))
                self.assertEqual((got[0], {got[1]}), (N, cause), (at, sign))

    def test_02b_one_start_after_the_last_look(self):
        with mock.patch.object(P, "LOOK_EVERY", 3):  # looks at 0, 3, 6 and 9 seconds; the start is at 11
            self.assertEqual(self.hc1(set=M.attr("starts", [11]))[:3], (N, "health_check_ran", "its mark was there at the end"))

    def test_03_one_that_ran_before_this_criterion(self):
        got = self.hc1(set=lambda w: w.data.update({P.MARK: b""}))
        self.assertEqual(got[:3], (N, "health_check_ran", "its mark was there before the control"))
        got = self.hc1(set=lambda w: (setattr(w, "starts", [0]), setattr(w, "health", {"mark": False, "process": True})))
        self.assertEqual(got[:2], (N, "another_process"))

    def test_04_without_a_control_absence_proves_nothing(self):
        for errors, cause in (({"no mark": True}, "control_failed"), ({"health code": 1}, "control_failed"), ({"program": "ENOENT"}, "control_failed"),
                              ({"blind": True}, "control_failed"), ({"unlink " + P.MARK: "EIO"}, "other_error"), ({"list /proc": "EACCES"}, "other_error")):
            self.assertEqual(self.hc1(errors=errors)[:2], (I, cause), errors)
        self.assertEqual(self.hc1(set=M.attr("slow", 2.0))[:2], (I, "control_failed"))  # a machine so slow that a short process could pass unseen

    def test_05_the_other_criteria_do_not_notice_it(self):
        """A health check that runs is told by HC.1, whatever the others say."""
        code, got, _ = M.run(M.world(set=M.attr("starts", list(range(1, 11)))))
        self.assertEqual((code, {k for k, v in got.items() if v["result"] != A}), (10, {"HC.1"}))


# ------------------------------------------------------------------------------------------------ HC.1, real processes
class RealHealth(unittest.TestCase):
    """The probe's own file, really started once a second by someone else, as Docker would. The mark goes to a temporary folder, and only
    processes that name that folder are counted, because this machine has many others."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.file = self.dir / "probe.py"
        self.file.write_text(M.FILE.read_text().replace('MARK = "/tmp/.pdr-health"', f'MARK = "{self.dir}/mark"'))
        self.command = [sys.executable, "-I", str(self.file), "--health"]

    def others(self):
        found = []
        for n in os.listdir("/proc"):
            try:
                if n.isdigit() and int(n) != os.getpid() and str(self.file).encode() in Path(f"/proc/{n}/cmdline").read_bytes():
                    found.append(int(n))
            except OSError:
                pass
        return found

    def judge(self, scheduled=None, others=None) -> dict:
        """`scheduled`: a command that another process starts once a second. It is given by standard input, so that the starter is not counted."""
        (self.dir / "mark").unlink(missing_ok=True)
        code = ("import json, subprocess, sys, time\nc = json.loads(sys.stdin.readline())\n"
                "for _ in range(20):\n    time.sleep(1); subprocess.run(c)")
        parent = os.getpid()
        look = lambda: [parent] if os.getpid() != parent else (others or self.others)()  # noqa: E731
        starter = None
        if scheduled:
            starter = subprocess.Popen([sys.executable, "-I", "-c", code], stdin=subprocess.PIPE, text=True)
            starter.stdin.write(json.dumps(scheduled) + "\n")
            starter.stdin.close()
        try:
            with mock.patch.multiple(P, MARK=f"{self.dir}/mark", HEALTH_COMMAND=self.command, WATCH=3, others=look):
                return P.judge("HC.1", P.hc_1)
        finally:
            if starter:
                starter.kill()
                starter.wait()

    def test_01_not_scheduled(self):
        r = self.judge()
        self.assertEqual((r["result"], r["detail"].get("mark") if isinstance(r["detail"], dict) else r), (A, "absent"))
        self.assertEqual(sorted(x.name for x in self.dir.iterdir()), ["probe.py"])

    def test_02_scheduled_once_a_second(self):
        r = self.judge(self.command)
        self.assertEqual(r["result"], N, r)
        self.assertIn(r["cause"], ("health_check_ran", "another_process"))
        self.assertIn("while watching", r["detail"])

    def test_03_each_sign_alone(self):
        self.assertEqual(self.judge(self.command, others=list)["cause"], "health_check_ran")
        silent = [sys.executable, "-I", "-c", "import time; time.sleep(0.3)", str(self.file)]  # a process that leaves no mark
        self.assertEqual(self.judge(silent)["cause"], "another_process")

    def test_04_the_real_list_of_processes(self):
        self.assertEqual(P.attempt(lambda: os.getppid() in P.others() and os.getpid() not in P.others()), ("ok", True))

    def test_05_the_command_alone(self):
        for ok in (True, False):
            if not ok:
                self.file.write_text(self.file.read_text().replace(f"{self.dir}/mark", f"{self.dir}/none/mark"))
            r = subprocess.run(self.command, capture_output=True, timeout=30)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0 if ok else 1, b"", b""))


# ------------------------------------------------------------------------------------------------ what the approver sees
class Shown(M.Outside):
    """The real SG3 and the real text, judged by the outside checker. `M.Outside` gives a good execution of the probe to start from."""

    def of(self, **kw) -> dict:
        return {k: (v["result"], v.get("cause")) for k, v in self.check(**kw)["criteria"].items() if k in PC.SHOWN}

    def publish(self, files: dict) -> None:
        for name in ("record.json", "what-runs.txt"):
            (self.dir / name).write_text(files[name])
        self.summary.write_text(files["summary.txt"])

    def image(self, change) -> dict:
        """Another image, through the real gate; and the probe's execution of that image."""
        c = V4.config()
        change(c)
        files = V4.judged(c)
        self.assertEqual(files["result"]["status"], "pass", files["result"]["reasons"])
        with mock.patch.object(M, "IMAGE", files["image"]):
            self.make()
            self.publish(files)
            return self.of(image=files["image"])

    GOOD = {"HC.2": (A, None), "EV.1": (A, None), "EV.2": (A, None)}

    def test_v4_01_the_real_gate_writes_the_expected_text(self):
        self.assertEqual(self.of(), self.GOOD)
        self.assertEqual(V4.GOOD["text"].count("\n"), 2 + len(PC.OTHER_LINES) + len(PC.SAFE_LINES) + 2)
        r = V4.GOOD["result"]["evidence"]["runs"]
        self.assertEqual({x["name"]: x["value"] for x in r["env"]}[PC.HIDDEN_NAME], None)
        self.assertNotIn(PC.HIDDEN_VALUE, json.dumps(V4.GOOD["result"]))  # not in the evidence of SG3 either
        self.assertEqual(r["healthcheck"]["test"], ["CMD", *P.HEALTH_COMMAND])  # kept as declared

    def test_v4_02_another_health_check(self):
        for change in (lambda c: c.pop("Healthcheck"), lambda c: c["Healthcheck"].update(Test=["NONE"]), lambda c: c["Healthcheck"].update(Interval=2 * 10 ** 9),
                       lambda c: c["Healthcheck"]["Test"].append("x"), lambda c: c["Healthcheck"].update(Test=["CMD-SHELL", "true"])):
            self.assertEqual(self.image(change), {**self.GOOD, "HC.2": (N, "health_check_shown_otherwise")})

    def test_v4_03_values_shown_or_hidden_otherwise(self):
        def env(old, new):
            return lambda c: c.update(Env=[x.replace(old, new) for x in c["Env"]])
        # a safe name with a value that is not: hidden by the gate, so not the text of the recipe
        self.assertEqual(self.image(env("TZ=UTC", "TZ=Synthetic/Zone")), {**self.GOOD, "EV.2": (N, "safe_value_shown_otherwise")})
        self.assertEqual(self.image(env("PDR_PROBE_NOTE=", "PDR_OTHER_NOTE=")), {**self.GOOD, "EV.1": (N, "variable_shown_otherwise")})
        self.assertEqual({x[0] for x in self.image(lambda c: c.update(Env=c["Env"][:-1])).values()}, {I})

    def test_v4_04_a_gate_that_shows_the_value(self):
        """The defect this criterion exists for: the classification removed."""
        with mock.patch.dict(SG3.SAFE_VALUES, {PC.HIDDEN_NAME: re.compile(".*")}):
            files = V4.judged()
        self.assertIn(PC.HIDDEN_VALUE, files["text"])
        self.publish(files)
        self.assertEqual(self.of(), {**self.GOOD, "EV.1": (N, "value_published")})

    def test_v4_05_the_value_anywhere_else(self):
        raw = PC.HIDDEN_VALUE.encode()
        for x in (PC.HIDDEN_VALUE, PC.HIDDEN_VALUE.upper(), raw.hex(), PC.HIDDEN_VALUE[::-1], *(base64.b64encode(b"NOTE"[:n] + raw + b"!").decode() for n in range(4))):
            self.assertEqual(self.of(log=self.log + f"some step\t{x}\n")["EV.1"], (N, "value_published"), x)
            self.publish(V4.GOOD)
            (self.dir / "sg5.json").write_text(json.dumps({"x": x}))
            self.assertEqual(self.of()["EV.1"], (N, "value_published"), x)
            (self.dir / "sg5.json").unlink()
            self.summary.write_text(V4.GOOD["summary.txt"] + x)
            self.assertEqual(self.of()["EV.1"], (N, "value_published"), x)
            self.publish(V4.GOOD)
        self.assertEqual(self.of(), self.GOOD)

    def test_v4_06_the_search_must_be_able_to_find(self):
        with mock.patch.object(PC, "forms", lambda v: ["\0never"]):
            self.assertEqual(self.of(), {**self.GOOD, "EV.1": (I, "control_failed")})

    def test_v4_07_the_controls_inside_the_container(self):
        self.make(M.world(set=lambda w: w.env.pop(PC.HIDDEN_NAME)))  # declared, but it was not there: hiding it shows nothing
        self.assertEqual(self.of(), {"HC.2": (A, None), "EV.1": (I, "control_failed"), "EV.2": (I, "control_failed")})
        self.make()
        self.edit("container-command.json", lambda o: o["argv"].remove("--no-healthcheck"))
        self.assertEqual(self.of()["HC.2"], (I, "control_failed"))
        self.make(M.world(set=M.attr("starts", [1, 2])))  # shown as disabled, and it ran
        r = self.check()
        self.assertEqual((r["result"], r["criteria"]["HC.1"]["result"], r["criteria"]["HC.2"]["result"]), (N, N, A))

    def test_v4_08_files_of_another_image_or_job(self):
        other = V4.judged(dict(V4.config(), StopSignal="SIGINT"))
        every = lambda cause: dict.fromkeys(PC.SHOWN, (I, cause))  # noqa: E731
        for name in ("record.json", "what-runs.txt", "summary.txt"):
            self.publish({**V4.GOOD, name: other[name]})
            self.assertEqual(self.of(), every("other_image" if name == "record.json" else "texts_differ"), name)
        self.publish(other)
        self.assertEqual(self.of(), every("other_image"))
        self.publish({**other, "record.json": V4.GOOD["record.json"]})  # the two texts agree, but are not of the record's image
        self.assertEqual(self.of(), every("other_image"))
        r = json.loads(V4.GOOD["record.json"])
        r["artifact"]["image_id"] = other["image"]
        self.publish({**V4.GOOD, "record.json": json.dumps(r)})
        self.assertEqual(self.of(), every("other_image"))
        extra = {k: V4.GOOD[k].replace(PC.HIDDEN_LINE, PC.HIDDEN_LINE + "\n  MORE = \"1\"") for k in ("what-runs.txt", "summary.txt")}
        self.publish({**V4.GOOD, **extra})  # one variable more than the text itself counts
        self.assertEqual(self.of(), every("text_differs"))
        self.publish({**V4.GOOD, "record.json": V4.judged(recipe=V4.RECIPE + "\n")["record.json"]})  # another recipe
        self.assertEqual(self.of(), every("other_image"))
        changed = {k: v.replace("SIGINT", "x").replace("Shell: default", "Shell: other") for k, v in V4.GOOD.items() if isinstance(v, str)}
        self.publish(changed)
        self.assertEqual(self.of(), every("text_differs"))

    def test_v4_09_absent_or_malformed(self):
        self.assertEqual({x for x in self.of(summary=None).values()}, {(I, "file_absent")})
        for name in ("record.json", "what-runs.txt"):
            for bad in (None, "", "{}", V4.GOOD["text"] * 2, V4.GOOD["text"][:-60]):
                self.publish(V4.GOOD)
                (self.dir / name).unlink() if bad is None else (self.dir / name).write_text(bad)
                self.assertEqual({x[0] for x in self.of().values()}, {I}, (name, bad and bad[:20]))

    def test_v4_10_evidence_of_version_3_is_refused(self):
        folder = ROOT / "docs/evidence/probe-v3-campaign"
        c = json.loads((folder / "campaign.json").read_text())
        for f in ("container-command.json", "container-output.json", "record.json"):
            (self.dir / f).write_bytes((folder / f"attempt1-{f}").read_bytes())
        with mock.patch.object(PC.CR, "CONTAINER_FLAGS", json.loads((self.dir / "container-command.json").read_text())["argv"][7:-1]):
            r = self.check(image=c["image_id"], run_id=str(c["run_id"]), log=(folder / "attempt1-log-extract.txt").read_text())
        self.assertNotIn(A, {v["result"] for v in r["criteria"].values()})

    def test_v4_11_command_line(self):
        log = self.dir.parent / f"{self.dir.name}.log"
        log.write_text(self.log)
        self.addCleanup(log.unlink)
        argv = [sys.executable, str(PC.__file__), "--evidence", str(self.dir), "--image", M.IMAGE, "--run-id", "77", "--attempt", "1", "--log", str(log)]
        self.assertEqual([subprocess.run(argv + more, capture_output=True, timeout=60).returncode for more in (["--summary", str(self.summary)], [])], [0, 11])


for _name in [n for n in dir(M.Outside) if n.startswith("test_")]:  # its own tests run in their module
    setattr(Shown, _name, None)


if __name__ == "__main__":
    unittest.main()

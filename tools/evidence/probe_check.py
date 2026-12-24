#!/usr/bin/env python3
"""Checks, from outside, the published result of one run of probe B2 (docs 89, 91, 94 and 99): IS.10, the probe's own lines, and what
the approver was shown.

    probe_check.py --evidence DIR --summary FILE --image sha256:... --run-id N --attempt N --log FILE [--compare DIR2] [--version N]

DIR holds the files of the `execute` job; `--summary` is `summary.txt` of the `build` job, the text read before the approval; `--log` is the text
log of the `execute` job. Offline; nothing is executed.
HC.2: the health check is declared in the image, kept in both texts, and disabled. EV.1: the variable without a classification is named and its
value is nowhere. EV.2: the values classified as safe are shown exactly. The expected text is written here from the recipe, not read from the gate.
Three results, as in the probe: `applied`, `not_applied` and `inconclusive`. What is absent, malformed, cut or withheld is never taken as
proof. Exit code 0, 10 or 11. `--compare` also requires the same lines from another execution (rule 5 of doc 89).
The probe must be the present version; `--version 2` and `--version 3` are only for the evidence of docs 93 and 96, which stays as it was.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import container_run as CN  # noqa: E402

APPLIED, NOT_APPLIED, INCONCLUSIVE = "applied", "not_applied", "inconclusive"
EXIT = {APPLIED: 0, NOT_APPLIED: 10, INCONCLUSIVE: 11}
INSIDE = ["IS.1", "IS.2", "IS.3", "IS.4", "IS.5", "IS.6", "IS.7", "IS.8", "IS.9", "IS.11"]  # the probe's lines up to version 3
INSIDE_4 = [*INSIDE, "HC.1"]
SHOWN = ["HC.2", "EV.1", "EV.2"]
MAX_FILE = 4 << 20
VERSION = 4
RECIPE_SHA256 = "e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7"
HIDDEN_NAME, HIDDEN_VALUE = "PDR_PROBE_NOTE", "synthetic-note-never-shown"
FIRST = "--- What the container will run (from the image's configuration, exact, in JSON text) ---"
LAST = "The absence of ATTENTION is not a guarantee."
HEALTH_LINE = ('Health check: DISABLED by the gate (--no-healthcheck). The image declares: ["CMD", "/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]  '
               "Interval=1000000000  Timeout=5000000000  StartPeriod=0  StartInterval=0  Retries=1  (times in ns, 0 is Docker's default)")
HIDDEN_LINE = f"  {HIDDEN_NAME} = hidden: not classified as safe to show"
SAFE_LINES = ['  PATH = "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin"',
              '  SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt"  <- ATTENTION, can change which code or certificates are used',
              '  TZ = "UTC"']
OTHER_LINES = ['Entry point: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]', "Command: []",
               'Runs: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]  in "/"', 'User: 10001:10001, fixed by the gate; the image declares "10001"',
               "Shell: default  Stop signal: default  Stop timeout: default", "Variables of the image: 4",
               "Not from the image: Docker adds HOSTNAME and HOME, PATH if absent, and proxy variables if its client on the machine has them (doc 88, N9).", LAST]
_PREFIX = re.compile(r"^(?:[^\t]*\t[^\t]*\t)?\ufeff?(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z )?")
_RESULT = re.compile(r"run: (pass|fail) \(exit code (-?\d+|None), output (\w+)\)")


class Problem(Exception):
    """(result, cause, detail)"""


def unclear(cause: str, detail: str = "") -> Problem:
    return Problem(INCONCLUSIVE, cause, detail)


def strict(data: bytes | str):
    def pairs(items):
        d = dict(items)
        if len(d) != len(items):
            raise ValueError("repeated key")
        return d

    def constant(x):
        raise ValueError(x)
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def load(path: Path, schema: str, keys: set) -> dict:
    try:
        data = path.read_bytes()
    except OSError:
        raise unclear("file_absent", path.name) from None
    try:
        o = strict(data) if len(data) <= MAX_FILE else None
    except (ValueError, RecursionError):
        o = None
    if not isinstance(o, dict) or o.get("schema") != schema or set(o) != keys:
        raise unclear("file_malformed", path.name)
    return o


def expected_argv(image: str, run_id: str, attempt: str, platform: str = "linux/amd64") -> list:
    return ["docker", "run", "--pull=never", "--platform", platform, "--name", f"pdr-candidate-{run_id}-{attempt}", *CR.CONTAINER_FLAGS, image]


def check_command(folder: Path, want: list) -> None:
    c = load(folder / "container-command.json", CN.COMMAND_SCHEMA, {"schema", "argv", "argv_sha256", "host_enforces"})
    if c["argv"] != want:
        at = next((i for i, (a, b) in enumerate(zip(c["argv"], want)) if a != b), "length") if isinstance(c["argv"], list) else "type"
        raise Problem(NOT_APPLIED, "command_differs", f"argument {at}")
    if c["argv_sha256"] != hashlib.sha256(json.dumps(want).encode()).hexdigest() or c["host_enforces"] != ["memory", "swap", "pids"]:
        raise unclear("file_malformed", "container-command.json does not agree with itself")


def check_output(folder: Path) -> dict:
    o = load(folder / "container-output.json", CN.OUTPUT_SCHEMA, {"schema", "returncode", "ended", "complete", "streams"})
    if o["ended"] != "exited" or o["complete"] is not True or type(o["returncode"]) is not int:
        raise unclear("output_incomplete", f"ended {str(o['ended'])[:20]}")
    s = o["streams"]
    if not isinstance(s, dict) or set(s) != {"stdout", "stderr"}:
        raise unclear("file_malformed", "streams")
    for name, x in s.items():
        if not isinstance(x, dict) or not isinstance(x.get("lines"), list) or not all(isinstance(v, str) for v in x["lines"]):
            raise unclear("file_malformed", name)
        if (x.get("truncated"), x.get("withheld")) != (False, False) or [x.get(k) for k in ("bytes_dropped", "lines_omitted", "lines_cut")] != [0] * 3:
            raise unclear("output_cut", name)
        if x.get("bytes_total") != sum(len(v) + 1 for v in x["lines"]):
            raise unclear("output_changed", f"{name}: the size does not match the lines")
    if s["stderr"]["lines"]:
        raise unclear("unexpected_errors", "the probe writes nothing to its error output")
    return o


def check_log(log: str, want: list, o: dict) -> None:
    """The log and the files come from the same process by two ways; they must agree."""
    lines = [_PREFIX.sub("", x) for x in log.replace("\r\n", "\n").split("\n")]
    if [x for x in lines if x.startswith("container command: ")] != [f"container command: {json.dumps(want)}"]:
        raise unclear("log_differs", "command")
    if [x.removeprefix("container stdout | ") for x in lines if x.startswith("container stdout")] != o["streams"]["stdout"]["lines"]:
        raise unclear("log_differs", "output")
    if any(x.startswith("container stderr") for x in lines):
        raise unclear("log_differs", "error output")
    ends = [m.groups() for m in map(_RESULT.fullmatch, lines) if m]
    if ends != [("pass" if o["returncode"] == 0 else "fail", str(o["returncode"]), "published")]:
        raise unclear("log_differs", "result")


def text_of(path: Path) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        raise unclear("file_absent", path.name) from None
    if len(data) > MAX_FILE:
        raise unclear("file_malformed", path.name)
    return data.decode("utf-8", "replace")


def part(text: str, name: str) -> list:
    """The part about the image, once, whole."""
    lines = text.split("\n")
    if lines.count(FIRST) != 1 or lines.count(LAST) != 1 or lines.index(LAST) < lines.index(FIRST):
        raise unclear("text_malformed", name)
    return lines[lines.index(FIRST):lines.index(LAST) + 1]


def forms(value: str) -> list:
    """How a value could appear without being readable at once. Base64 of the text alone and after one or two more bytes."""
    raw = value.encode()
    b64 = [base64.b64encode(b"\0" * n + raw)[4 if n else 0:-4].decode() for n in range(3)]
    return [value.casefold(), value[::-1].casefold(), raw.hex(), *(x.casefold() for x in b64)]


def check_shown(folder: Path, summary: Path | None, image: str, log: str, inside: dict) -> dict:
    """HC.2, EV.1 and EV.2, each with a control: the text must be of this very image, and the same in both jobs; the variable must really have
    been in the container, with that value (IS.11); and the exact command, with the health check off, must have been the one executed (IS.10)."""
    if summary is None:
        raise unclear("file_absent", "summary.txt of the build job")
    before, after = text_of(summary), part(text_of(folder / "what-runs.txt"), "what-runs.txt")
    if part(before, "summary.txt") != after:
        raise unclear("texts_differ", "the text approved and the one of the execution")
    try:
        r = strict((folder / "record.json").read_bytes())
        a, sg3 = r["artifact"], r["evidence"]["stages"]["SG3"]["results_sha256"]
        same = a["image_id"] == image and a["build"]["dockerfile_sha256"] == RECIPE_SHA256 and len(sg3) == 1
        header = f"Image ID: {image}  Config: {a['config_digest']}  SG3 result: {sg3[0]}"
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError):
        raise unclear("file_malformed", "record.json") from None
    if not same or after[1] != header:
        raise unclear("other_image", "the record, the recipe or the text is of another image")
    rest = after[2:]
    if len(rest) != len(OTHER_LINES) + len(SAFE_LINES) + 2 or [x for x in rest if x in OTHER_LINES] != OTHER_LINES:
        raise unclear("text_differs", "a line not about these criteria, or their number")
    res = {}
    for name, ok, cause, control in (("HC.2", rest.count(HEALTH_LINE) == 1, "health_check_shown_otherwise", "IS.10"),
                                     ("EV.1", rest.count(HIDDEN_LINE) == 1, "variable_shown_otherwise", "IS.11"),
                                     ("EV.2", sorted(x for x in rest if x in SAFE_LINES) == sorted(SAFE_LINES), "safe_value_shown_otherwise", "IS.11")):
        if not ok:
            res[name] = {"result": NOT_APPLIED, "cause": cause, "detail": ""}
        elif inside[control]["result"] != APPLIED:
            res[name] = {"result": INCONCLUSIVE, "cause": "control_failed", "detail": control}
        else:
            res[name] = {"result": APPLIED}
    # the value itself, in everything published. The same search must find a value that is shown, or it proves nothing
    texts = {"the log": log, "summary.txt": before, **{p.name: text_of(p) for p in sorted(folder.iterdir()) if p.is_file()}}
    where = lambda v: [n for n, t in texts.items() if any(f in t.casefold() for f in forms(v))]  # noqa: E731
    if where(HIDDEN_VALUE):
        res["EV.1"] = {"result": NOT_APPLIED, "cause": "value_published", "detail": ", ".join(where(HIDDEN_VALUE))[:300]}
    elif res["EV.1"]["result"] == APPLIED and not {"summary.txt", "what-runs.txt"} <= set(where("/etc/ssl/certs/ca-certificates.crt")):
        res["EV.1"] = {"result": INCONCLUSIVE, "cause": "control_failed", "detail": "the search does not find a value that is shown"}
    return res


def check_lines(o: dict, version: int = VERSION) -> dict:
    """The probe's lines: every criterion once, in order, in the known form, and a summary and an exit code that say the same."""
    try:
        got = [strict(x) for x in o["streams"]["stdout"]["lines"]]
    except (ValueError, RecursionError):
        raise unclear("lines_malformed", "not JSON") from None
    if not all(isinstance(x, dict) for x in got) or [x.get("criterion") for x in got[:-1]] != inside_of(version):
        raise unclear("lines_malformed", "criteria absent, repeated or out of order")
    res = {}
    for x in got[:-1]:
        ok = set(x) == {"criterion", "result", "detail"} and x["result"] == APPLIED and isinstance(x["detail"], dict) and x["detail"]
        bad = set(x) == {"criterion", "result", "detail", "cause"} and x["result"] in (NOT_APPLIED, INCONCLUSIVE)
        if not (ok or bad):
            raise unclear("lines_malformed", x["criterion"])
        res[x["criterion"]] = {"result": x["result"], **({"cause": str(x["cause"])[:40], "detail": str(x["detail"])[:300]} if bad else {})}
    results = {k: v["result"] for k, v in res.items()}
    if got[-1] != {"probe": "pdr-probe-b2", "version": version, "result": worst(results.values()), "criteria": results}:
        raise unclear("lines_malformed", "summary")
    if o["returncode"] != EXIT[worst(results.values())]:
        raise unclear("exit_code_differs", str(o["returncode"]))
    return res


def inside_of(version: int) -> list:
    return INSIDE_4 if version >= 4 else INSIDE


def worst(results) -> str:
    results = list(results)
    return next((r for r in (NOT_APPLIED, INCONCLUSIVE) if r in results), APPLIED)


def check(folder: Path, *, image: str, run_id: str, attempt: str, log: str, compare: Path | None = None, version: int = VERSION,
          summary: Path | None = None) -> dict:
    shown = SHOWN if version >= 4 else []
    res = {k: {"result": INCONCLUSIVE, "cause": "not_checked", "detail": ""} for k in (*inside_of(version), *shown)}
    res["IS.10"] = {"result": APPLIED}
    try:
        if not CN._IMAGE.fullmatch(image) or not CN._NAME.fullmatch(f"pdr-candidate-{run_id}-{attempt}"):
            raise unclear("arguments", "image, run or attempt")
        want = expected_argv(image, run_id, attempt)
        check_command(folder, want)
        o = check_output(folder)
        check_log(log, want, o)
        res |= check_lines(o, version)
        if compare is not None and check_output(compare)["streams"]["stdout"]["lines"] != o["streams"]["stdout"]["lines"]:
            raise unclear("executions_differ", "rule 5 of doc 89")
    except Problem as e:
        res["IS.10"] = dict(zip(("result", "cause", "detail"), e.args))
    if shown:
        try:
            res |= check_shown(folder, summary, image, log, res)
        except Problem as e:
            res |= {k: dict(zip(("result", "cause", "detail"), e.args)) for k in shown}
    return {"schema": "pdr.probe-check/1.0", "result": worst(v["result"] for v in res.values()), "criteria": res}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--evidence", type=Path, required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--attempt", required=True)
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--compare", type=Path)
    ap.add_argument("--summary", type=Path)
    ap.add_argument("--version", type=int, choices=(2, 3, VERSION), default=VERSION)
    a = ap.parse_args(argv)
    try:
        log = a.log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        log = ""
    res = check(a.evidence, image=a.image, run_id=a.run_id, attempt=a.attempt, log=log, compare=a.compare, version=a.version, summary=a.summary)
    print(json.dumps(res, indent=1, sort_keys=True))
    return EXIT[res["result"]]


if __name__ == "__main__":
    sys.exit(main())

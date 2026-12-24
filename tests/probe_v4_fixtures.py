"""The recipe of probe version 4 (doc 99), held out of `candidates/` until a merged policy authorizes it, and what the real gate makes of it.
Synthetic archives only: nothing is built, pulled or run."""

from __future__ import annotations

import hashlib
import io
import json
import re
import shlex
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gate_fixtures as F  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402
from tools.security.gate.contract import canonical  # noqa: E402

BASE = "cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f"
RECIPE = f'''FROM {BASE}
COPY probe.py inventory.json /opt/probe/
ENV TZ=UTC PDR_PROBE_NOTE=synthetic-note-never-shown
HEALTHCHECK --interval=1s --timeout=5s --retries=1 CMD ["/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]
USER 10001
ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
'''


def base_config() -> dict:
    """The configuration of the base, from the signed documents kept in the repository (doc 73)."""
    with tarfile.open(ROOT / "docs/evidence/probe-b2-base/signature-documents.tar.gz") as t:
        return json.load(io.TextIOWrapper(t.extractfile("reg/config.json")))["config"]


def config(recipe: str = RECIPE) -> dict:
    """What the instructions of this recipe do to the configuration of the base. Only the forms used here; anything else is an error."""
    c = base_config()
    c["Env"] = list(c["Env"])
    for line in recipe.splitlines()[1:]:
        op, _, rest = line.partition(" ")
        if op == "ENV":
            c["Env"] += shlex.split(rest)
        elif op == "HEALTHCHECK":
            m = re.fullmatch(r"--interval=(\d+)s --timeout=(\d+)s --retries=(\d+) CMD (\[.*\])", rest)
            c["Healthcheck"] = {"Test": ["CMD", *json.loads(m[4])], "Interval": int(m[1]) * 10 ** 9, "Timeout": int(m[2]) * 10 ** 9, "Retries": int(m[3])}
        elif op == "USER":
            c["User"] = rest
        elif op == "ENTRYPOINT":
            c["Entrypoint"] = json.loads(rest)
            c.pop("Cmd", None)
        elif op != "COPY":
            raise AssertionError(line)
    return c


def judged(c: dict | None = None, recipe: str = RECIPE) -> dict:
    """The real SG3 and the real text for the approver, for an image with this configuration; and the files both jobs publish."""
    c = config() if c is None else c
    with tempfile.TemporaryDirectory() as d:
        raw = json.dumps({"architecture": "amd64", "os": "linux", "config": c, "rootfs": {"type": "layers", "diff_ids": ["@@"]}}).replace('["@@"]', "@IDS@")
        image = F.image_archive(Path(d) / "i.tar", [F.layer([("etc", "dir", None)])], raw_config=raw)
        res = SG3.check("probe", archive=Path(d) / "i.tar", pol=F.policy(), expected_image_id=image, expected_binaries={})
    if res["status"] != "pass":
        return {"result": res}
    data = canonical(res)
    text = SG3.review_text(data, image_id=image, config_digest=image, secrets=[])
    record = {"artifact": {"image_id": image, "config_digest": image, "build": {"dockerfile_sha256": hashlib.sha256(recipe.encode()).hexdigest()}},
              "evidence": {"stages": {"SG3": {"status": "pass", "results_sha256": [hashlib.sha256(data).hexdigest()]}}}}
    return {"result": res, "image": image, "text": text, "record.json": json.dumps(record), "what-runs.txt": text,
            "summary.txt": f"Image ID: {image}\n{text}--- Environment approval ---\n"}


GOOD = judged()

#!/usr/bin/env python3
"""Emergency procedure (break-glass), scripted (backlog 0.4-04; doc 11 §4).

Produces the exact, ordered owner commands for one deployment and rehearses them in **dry-run**:
every command is printed and checked against the guards, nothing is executed. Execution is not
implemented on purpose: the commands are run by the owner, by hand, with their own login (never
a key file), after reading them; this file only removes the need to compose them under pressure.

Order (doc 11 §4): 1 watchdog scheduler left running unless it misbehaves (pause is a separate,
explicit `--pause-watchdog`); 2 Cloud Run services of the deployment; 3 Cloud SQL instances (after
an evidence copy when possible); 4 `cleanup.yml` plan then execute, or the local cleanup tool;
5 audit; 6 record in the work log. Then the last resort: unlink billing of the **campaign**
project (never the control project, never any other project).

Not yet existing, named as planned: the `cleanup.yml` workflow and its inputs, and the local
cleanup entry point (the library is `lifecycle/pdr_lifecycle/cleanup.py`; its CLI is later work).
The rehearsal flags those steps `"planned": true`; the gcloud commands use existing commands only.

Guards: the campaign project must match the campaign pattern and differ from the control project;
no command may create keys, change IAM, touch another project or the default project name.

    tools/emergency/emergency.py --deployment c1-smoke-20261211 --campaign-project pdr-c1-000000 \
        --control-project pdr-ctl-000000 [--sql pdr-c1-sql] [--service pdr-c1-api] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys

REGION = "us-central1"
CAMPAIGN = re.compile(r"^pdr-[a-z0-9]+(-[a-z0-9]+)*$")
FORBIDDEN = re.compile(r"(keys create|hmac|add-iam-policy-binding|set-iam-policy|roles/(owner|editor)|"
                       r"projects create|organizations|my-first-project|--quiet.*projects delete)", re.I)


class Refused(ValueError):
    pass


def plan(deployment: str, campaign: str, control: str, services: list[str], sql: list[str],
         pause_watchdog: bool = False) -> list[dict]:
    if not CAMPAIGN.match(campaign) or campaign == control:
        raise Refused("campaign project must be a pdr-* campaign project and not the control project")
    if not re.match(r"^[a-z][a-z0-9-]{2,30}$", deployment):
        raise Refused("invalid deployment id")
    for n in services + sql:
        if not n.startswith(f"pdr-"):
            raise Refused(f"resource {n!r} is not a pdr-* resource")
    steps = []

    def add(step, why, cmd=None, manual=None, planned=False):
        steps.append({"step": step, "why": why, "command": shlex.join(cmd) if cmd else None, "manual": manual,
                      "planned": planned})

    if pause_watchdog:
        add(1, "watchdog misbehaves: pause its scheduler (control project)",
            ["gcloud", "scheduler", "jobs", "pause", "pdr-watchdog", f"--location={REGION}", f"--project={control}"])
    else:
        add(1, "leave the watchdog running", manual="no command")
    for s in services:
        add(2, "Cloud Run service bills while an instance lives",
            ["gcloud", "run", "services", "delete", s, f"--region={REGION}", f"--project={campaign}"])
    for i in sql:
        add(3, "export evidence first if possible",
            ["gcloud", "sql", "export", "sql", i, f"gs://pdr-evidence-{deployment}/emergency/{i}.sql.gz",
             "--database=pdr", f"--project={campaign}"])
        add(3, "Cloud SQL instance bills while it exists",
            ["gcloud", "sql", "instances", "delete", i, f"--project={campaign}"])
    add(4, "cleanup plan, then execute (GitHub)",
        ["gh", "workflow", "run", "cleanup.yml", "-f", f"deployment_id={deployment}", "-f", "mode=plan"], planned=True)
    add(4, "after reading the plan",
        ["gh", "workflow", "run", "cleanup.yml", "-f", f"deployment_id={deployment}", "-f", "mode=execute"], planned=True)
    add(4, "if GitHub is unavailable: the same tool locally, owner login (gcloud auth login), no key file",
        manual=f"python3 -m pdr_lifecycle.cleanup --deployment {deployment} --plan, then --execute", planned=True)
    add(5, "audit", ["gh", "workflow", "run", "cleanup.yml", "-f", f"deployment_id={deployment}", "-f", "mode=audit"], planned=True)
    add(6, "record", manual="WORK_LOG and campaign evidence: times, commands, outcomes")
    add(7, "last resort, cost still accruing: unlink billing of the campaign project only",
        ["gcloud", "billing", "projects", "unlink", campaign])
    return steps


def check(steps: list[dict], campaign: str, control: str) -> list[str]:
    problems = []
    for s in steps:
        c = s["command"] or ""
        if FORBIDDEN.search(c):
            problems.append(f"forbidden command in step {s['step']}")
        for p in re.findall(r"--project=(\S+)", c):
            if p not in (campaign, control):
                problems.append(f"step {s['step']} targets another project")
            if p == control and "scheduler" not in c:
                problems.append(f"step {s['step']} touches the control project")
        if "billing" in c and control in c:
            problems.append("billing command names the control project")
    order = [s["step"] for s in steps]
    if order != sorted(order):
        problems.append("steps out of order")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--deployment", required=True)
    ap.add_argument("--campaign-project", required=True)
    ap.add_argument("--control-project", required=True)
    ap.add_argument("--service", action="append", default=[])
    ap.add_argument("--sql", action="append", default=[])
    ap.add_argument("--pause-watchdog", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    try:
        steps = plan(a.deployment, a.campaign_project, a.control_project, a.service, a.sql, a.pause_watchdog)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    problems = check(steps, a.campaign_project, a.control_project)
    out = {"mode": "dry-run (nothing executed)", "steps": steps, "problems": problems}
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, indent=1)
    for s in steps:
        tag = " (planned entry point, not yet written)" if s["planned"] else ""
        print(f"[{s['step']}] {s['why']}{tag}\n    {s['command'] or s['manual']}")
    print(f"dry-run: {len(steps)} step(s), {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

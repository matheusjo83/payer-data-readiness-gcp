#!/usr/bin/env python3
"""Fake gcloud for the S-02B watcher and cleanup tests. State in $FAKE_GCLOUD_DIR, one file per value:
  state (project lifecycle; absent = no answer), label, parent, instances (one per line), fail (substring of commands that fail).
Every call goes to calls.log. Nothing reaches the network."""
import os
import sys
from pathlib import Path

D = Path(os.environ["FAKE_GCLOUD_DIR"])
args = sys.argv[1:]
line = " ".join(args)
with open(D / "calls.log", "a") as fh:
    fh.write(line + "\n")


def rd(name):
    f = D / name
    return f.read_text().strip() if f.exists() else ""


if any(x and x in line for x in rd("fail").split("\n")):
    sys.exit(1)
fmt = next((a.split("=", 1)[1] for a in args if a.startswith("--format=")), "")
if args[:2] == ["projects", "describe"]:
    if not rd("state"):
        sys.exit(1)
    print({"value(lifecycleState)": rd("state"), "value(labels.pdr-spike)": rd("label"), "value(parent.id)": rd("parent")}.get(fmt, ""))
elif args[:2] == ["projects", "delete"]:
    (D / "state").write_text("DELETE_REQUESTED")
elif args[:3] == ["sql", "instances", "list"]:
    print(rd("instances"))
elif args[:3] == ["sql", "instances", "delete"]:
    (D / "instances").write_text("\n".join(n for n in rd("instances").splitlines() if n != args[3]))
elif args[:3] == ["billing", "budgets", "list"]:
    print("billingAccounts/x/budgets/b1")

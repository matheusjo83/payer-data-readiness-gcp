#!/usr/bin/env python3
"""Fake gcloud for the S-02 cleanup and watcher tests. State lives in $FAKE_GCLOUD_DIR:
  state      project lifecycle (ACTIVE, DELETE_REQUESTED; absent = not visible)
  label      project label pdr-spike;  parent: parent id (empty = none)
  instances  one instance name per line;  ilabel: instance label pdr-spike
  fail       optional: substring of a command that must fail (rc 1)
Every call is appended to calls.log. Nothing reaches the network."""
import os
import sys
from pathlib import Path

D = Path(os.environ["FAKE_GCLOUD_DIR"])
args = sys.argv[1:]
line = " ".join(args)
with open(D / "calls.log", "a") as fh:
    fh.write(line + "\n")


def rd(name, default=""):
    f = D / name
    return f.read_text().strip() if f.exists() else default


if rd("fail") and rd("fail") in line:
    sys.exit(1)
fmt = next((a.split("=", 1)[1] for a in args if a.startswith("--format=")), "")
if args[:2] == ["projects", "describe"]:
    st = rd("state")
    if not st:
        sys.exit(1)
    print({"value(lifecycleState)": st, "value(labels.pdr-spike)": rd("label"), "value(parent.id)": rd("parent")}.get(fmt, ""))
elif args[:2] == ["projects", "delete"]:
    (D / "state").write_text("DELETE_REQUESTED")
elif args[:3] == ["sql", "instances", "list"]:
    print(rd("instances"))
elif args[:3] == ["sql", "instances", "describe"]:
    print(rd("ilabel"))
elif args[:3] == ["sql", "instances", "delete"]:
    names = [n for n in rd("instances").splitlines() if n and n != args[3]]
    (D / "instances").write_text("\n".join(names))
elif args[:3] == ["billing", "budgets", "list"]:
    print("billingAccounts/x/budgets/b1")
elif args[:3] == ["billing", "projects", "describe"]:
    print("False")
sys.exit(0)

"""Optional extension `extensions.engineering_process` (A-14 §14): AI-assisted engineering
measures that come from version control and recorded decisions only.

Built from `git log` of the repository and an optional, human-written record of decisions,
authorizations and interventions. Rules:
- times nobody recorded are `not_collected`. Commit timestamps are not working time;
- no transcript, prompt, credential or agent memory is read or stored;
- commit counts, changed lines and tokens are context, not productivity measures, and the
  extension says so;
- attribution is limited: a co-author trailer says a commit was produced with an agent's help,
  not how much of the work the agent did.
"""

from __future__ import annotations

import re
import subprocess

from eef.core.status import V, not_collected

ATTRIBUTION_LIMITS = [
    "Commit counts, changed lines and tokens are not productivity measures on their own.",
    "A Co-Authored-By trailer says an agent took part in a commit, not what share of the work it did.",
    "Human time, agent time and test time are not collected unless a person or a tool recorded them; commit timestamps are not working time.",
    "No transcript, prompt, credential or agent memory is read.",
]


def git_facts(repo: str, rev_range: str) -> dict:
    """Counts from `git log` over `rev_range` (for example `v0.3.0..v0.4.0`)."""
    fmt = "%H%x1f%aI%x1f%s%x1f%b%x1e"
    out = subprocess.run(["git", "-C", repo, "log", "--no-merges", f"--format={fmt}", "--shortstat", rev_range],
                         check=True, capture_output=True, text=True).stdout
    commits, agent, added, removed = 0, 0, 0, 0
    first = last = None
    for chunk in out.split("\x1e"):
        chunk = chunk.strip("\n")
        if not chunk:
            continue
        parts = chunk.split("\x1f")
        if len(parts) >= 4:
            commits += 1
            when = parts[1]
            first = when if first is None or when < first else first
            last = when if last is None or when > last else last
            if re.search(r"(?im)^co-authored-by: claude", parts[3]):
                agent += 1
        m = re.search(r"(\d+) insertions?", chunk)
        added += int(m.group(1)) if m else 0
        m = re.search(r"(\d+) deletions?", chunk)
        removed += int(m.group(1)) if m else 0
    return {"commits": commits, "agent_coauthored_commits": agent, "lines_added": added, "lines_removed": removed,
            "first_commit_at": first, "last_commit_at": last}


def extension(facts: dict, rev_range: str, decisions: list[dict] | None = None) -> dict:
    src = f"git log {rev_range}"
    rec = decisions or []
    by_kind: dict[str, int] = {}
    for d in rec:
        by_kind[d["kind"]] = by_kind.get(d["kind"], 0) + 1

    def counted(kind: str):
        return V(by_kind[kind], "observed", unit="count", source="human-written decision record") if kind in by_kind else \
            not_collected("no decision record supplied", unit="count")
    return {
        "schema": "pdr.eef-engineering-process/1.0",
        "range": rev_range,
        "commits": V(facts["commits"], "observed", unit="count", source=src),
        "agent_coauthored_commits": V(facts["agent_coauthored_commits"], "observed", unit="count", source=src,
                                      note="trailer present; share of work not measured"),
        "lines_added": V(facts["lines_added"], "observed", unit="count", source=src, note="context only"),
        "lines_removed": V(facts["lines_removed"], "observed", unit="count", source=src, note="context only"),
        "human_time": not_collected("not recorded", unit="h"),
        "agent_time": not_collected("not recorded", unit="h"),
        "test_time": not_collected("not recorded", unit="h"),
        "decisions": counted("decision"),
        "authorizations": counted("authorization"),
        "interventions": counted("intervention"),
        "scope_changes": counted("scope_change"),
        "regressions": counted("regression"),
        "fixes": counted("fix"),
        "attribution_limits": ATTRIBUTION_LIMITS,
    }

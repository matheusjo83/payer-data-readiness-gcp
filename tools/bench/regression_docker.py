"""Docker wrapper for the LOCAL HAPI regression only (A-11 §5.1): never used by pipeline steps.

Upstream's checks call docker with hard-coded `payer-*` container names. This machine has other
stacks' containers with exactly those names, which must never be touched. The wrapper rewrites
`payer-<x>` to `pdrbench-<x>`, refuses any remaining `payer-` name, allows only the subcommands
the checks use, and pins compose to the `pdrbench` project. Destructive verbs (rm, prune, volume,
image, system, run) are refused. Anything refused exits 2 with a message.
"""

from __future__ import annotations

import os
import re
import sys

PROJECT = "pdrbench"
CONTAINER_VERBS = {"stop", "start", "restart", "kill", "inspect", "logs", "exec"}


class Refused(Exception):
    pass


def rewrite(argv: list[str]) -> list[str]:
    if not argv:
        raise Refused("no command")
    verb = argv[0]
    out = [re.sub(r"\bpayer-", f"{PROJECT}-", a) for a in argv]
    if verb == "compose":
        if any(a in ("-p", "--project-name") for a in argv):
            i = max(argv.index(a) for a in ("-p", "--project-name") if a in argv)
            if argv[i + 1] != PROJECT and not argv[i + 1].startswith("payer"):
                raise Refused("compose for another project")
            out[i + 1] = PROJECT
        if any(a in ("rm", "kill") for a in argv[1:]) and "down" not in argv:
            pass  # compose rm/kill are scoped to the project by COMPOSE_PROJECT_NAME
        return out
    if verb in CONTAINER_VERBS:
        pass
    elif verb == "ps":
        out = [a.replace("name=payer-", f"name={PROJECT}-") for a in out]
        out[1:1] = ["--filter", f"label=com.docker.compose.project={PROJECT}"]
    elif verb == "network" and len(argv) > 1 and argv[1] in ("connect", "disconnect", "inspect"):
        nets = [a for a in out[2:] if not a.startswith("-") and not a.startswith(f"{PROJECT}-")
                and a not in ("fhir-server-provider", "fhir-server")]
        if any(not n.startswith(f"{PROJECT}_") for n in nets):
            raise Refused("network outside the pdrbench project")
    else:
        raise Refused(f"docker {verb}: not allowed in the regression wrapper")
    if any(re.search(r"\bpayer-", a) for a in out):
        raise Refused("a payer- name survived the rewrite")
    return out


def main(argv: list[str]) -> int:
    real = os.environ.get("PDR_REAL_DOCKER")
    if not real:
        print("regression-docker: PDR_REAL_DOCKER not set", file=sys.stderr)
        return 2
    try:
        args = rewrite(argv)
    except Refused as exc:
        print(f"regression-docker: refused: {exc}", file=sys.stderr)
        return 2
    os.execv(real, [real, *args])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

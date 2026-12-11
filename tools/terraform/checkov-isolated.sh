#!/usr/bin/env bash
# Checkov in isolation (SD-02, third brief §4): hash-locked install, then the scan runs with no
# network (a new network namespace) and no credentials in its environment. Isolation is verified,
# not assumed: a connection attempt must fail inside the namespace. If no isolation method works,
# the scan still runs and a warning says so (never silently).
#
#   tools/terraform/checkov-isolated.sh            # install into .tools/checkov-venv, then scan
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VENV="$ROOT/.tools/checkov-venv"
if [[ ! -x "$VENV/bin/checkov" ]]; then
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet --disable-pip-version-check --require-hashes --no-deps \
    -r "$ROOT/tools/requirements/checkov.txt"
fi
"$VENV/bin/pip" check >/dev/null

SCAN=(env -i "PATH=/usr/bin:/bin" "HOME=$ROOT/.tools" "$VENV/bin/checkov" -d "$ROOT/infra/terraform"
      --framework terraform --compact --quiet --skip-download)
PROBE=(python3 -I -c 'import socket,sys
try:
    socket.create_connection(("pypi.org", 443), timeout=3); sys.exit(1)
except OSError:
    sys.exit(0)')

isolated() { # runner prefix...
  "$@" "${PROBE[@]}" 2>/dev/null || return 1
  echo "network: none inside the scan namespace (verified)"
  "$@" "${SCAN[@]}"
}

if unshare -rn true 2>/dev/null; then
  isolated unshare -rn
elif sudo -n true 2>/dev/null; then
  isolated sudo -n unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --
else
  echo "::warning::network isolation unavailable on this runner; Checkov ran with network (SD-02)"
  "${SCAN[@]}"
fi

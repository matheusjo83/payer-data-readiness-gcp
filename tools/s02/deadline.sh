#!/usr/bin/env bash
# Independent deadline watcher for S-02 (A-11 §3.5; doc 33 §3). Started with setsid before the first
# resource; writes T0 and does not depend on the agent session or spike.py. spike.py refuses
# provisioning after T0+25 min and new cases after T0+75 min; the watcher marks the planned cleanup
# start at +80, runs cleanup.sh at +90 unless cleanup finished, and retries cleanup only (never
# cases) until +150 min. Past the 2 h window (+120) any remaining resource is an incident.
#
#   setsid nohup tools/s02/deadline.sh <project-id> [<billing-account>] &
set -u
P="${1:?project id}"; BA="${2:-}"
[[ "$P" =~ ^pdr-s02-[0-9a-f]{6}$ ]] || { echo "refused: not an S-02 project id" >&2; exit 2; }
CFG="${PDR_S02_CONFIG:-$HOME/.config/pdr-s02-gcloud}"
HERE="$(cd "$(dirname "$0")" && pwd)"
GCLOUD="${PDR_S02_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
# Rehearsal hooks (tests): PDR_S02_DEADLINE_DIV divides every deadline by an integer >= 1, so it
# can only bring them earlier; PDR_S02_TICK is the poll interval (1..30 s).
div="${PDR_S02_DEADLINE_DIV:-1}"; tick="${PDR_S02_TICK:-30}"
[[ "$div" =~ ^[1-9][0-9]*$ ]] || { echo "refused: PDR_S02_DEADLINE_DIV must be an integer >= 1" >&2; exit 2; }
[[ "$tick" =~ ^[0-9]+$ ]] && (( tick >= 1 && tick <= 30 )) || { echo "refused: PDR_S02_TICK must be 1..30" >&2; exit 2; }
cleanup_start=$((4800 / div)); watcher_cleanup=$((5400 / div)); window=$((7200 / div)); emergency_end=$((9000 / div))
retry=$((900 / div))
mkdir -p "$CFG"
T0="$(date +%s)"
[[ -e "$CFG/t0" ]] && T0="$(cat "$CFG/t0")" || echo "$T0" >"$CFG/t0"
echo $$ >"$CFG/deadline.pid"
log() { echo "[$(date -u +%FT%TZ)] $*" >>"$CFG/deadline.log"; }
state() { CLOUDSDK_CONFIG="$CFG" "$GCLOUD" projects describe "$P" --format='value(lifecycleState)' 2>/dev/null; }
log "watching $P from $(date -u -d @"$T0" +%FT%TZ): cleanup start +80, automatic cleanup +90, window +120, emergency end +150 min"
warned=0; runs=0; last=0; inc=0
while :; do
  [[ -e "$CFG/cleanup-done-$P" ]] && [[ "$(state)" != "ACTIVE" ]] && { log "cleanup done; watcher exits"; exit 0; }
  el=$(( $(date +%s) - T0 ))
  if (( el >= cleanup_start && warned == 0 )); then log "planned cleanup start (+80 min)"; warned=1; touch "$CFG/cleanup-start-$P"; fi
  if (( el >= watcher_cleanup )) && (( el - last >= retry || runs == 0 )) && (( el < emergency_end )); then
    runs=$((runs + 1)); last=$el
    log "automatic cleanup run $runs (cleanup only)"; "$HERE/cleanup.sh" "$P" $BA >>"$CFG/deadline.log" 2>&1; log "cleanup rc=$?"
  fi
  if (( el >= window && inc == 0 )); then log "WINDOW PASSED (+120 min) with the project still $(state): incident, cleanup continues"; inc=1; fi
  if (( el >= emergency_end )); then
    log "EMERGENCY END (+150 min): project state $(state || echo unknown); manual action required"; exit 1
  fi
  sleep "$tick"
done

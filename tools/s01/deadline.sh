#!/usr/bin/env bash
# Independent deadline watcher for S-01 (A-09 §5.4; doc 28 §5). A separate process started with
# setsid before the first resource; it writes T0 (the start of the 2 h window) and does not depend
# on the agent session or spike.py. spike.py refuses provisioning after T0+20 min and new tests
# after T0+80 min; the watcher warns at +85 (planned cleanup start) and runs cleanup.sh at
# +95 min unless cleanup finished; if the project is still not DELETE_REQUESTED it retries cleanup
# (cleanup only, never tests) until the emergency end at +150 min, then logs an alarm.
#
#   setsid nohup tools/s01/deadline.sh <project-id> [<billing-account>] &
set -u
P="$1"; BA="${2:-}"
CFG="${PDR_S01_CONFIG:-$HOME/.config/pdr-s01-gcloud}"
HERE="$(cd "$(dirname "$0")" && pwd)"
GCLOUD="${PDR_S01_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
cleanup_start=5100; watcher_cleanup=5700; cleanup_done_planned=6300; window=7200; emergency_end=9000
T0="$(date +%s)"
[[ -e "$CFG/t0" ]] && T0="$(cat "$CFG/t0")" || echo "$T0" >"$CFG/t0"
echo $$ >"$CFG/deadline.pid"
log() { echo "[$(date -u +%FT%TZ)] $*" >>"$CFG/deadline.log"; }
state() { CLOUDSDK_CONFIG="$CFG" "$GCLOUD" projects describe "$P" --format='value(lifecycleState)' 2>/dev/null; }
log "watching $P from $(date -u -d @"$T0" +%FT%TZ): cleanup start +85, automatic cleanup +95, planned end +105, window +120, emergency end +150 min"
warned=0; runs=0; last=0
while :; do
  [[ -e "$CFG/cleanup-done-$P" ]] && [[ "$(state)" != "ACTIVE" ]] && { log "cleanup done; watcher exits"; exit 0; }
  el=$(( $(date +%s) - T0 ))
  if (( el >= cleanup_start && warned == 0 )); then log "planned cleanup start (+85 min)"; warned=1; touch "$CFG/cleanup-start-$P"; fi
  if (( el >= watcher_cleanup )) && (( el - last >= 1800 || runs == 0 )) && (( el < emergency_end )); then
    runs=$((runs + 1)); last=$el
    log "automatic cleanup run $runs (cleanup only)"; "$HERE/cleanup.sh" "$P" $BA >>"$CFG/deadline.log" 2>&1; log "cleanup rc=$?"
  fi
  if (( el >= emergency_end )); then
    log "EMERGENCY END (+150 min): project state $(state || echo unknown); manual action required (doc 28 §8)"; exit 1
  fi
  sleep 30
done

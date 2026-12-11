#!/usr/bin/env bash
# Independent deadline watcher for the G-08 spike (fifth brief §2.4): a separate process, started
# with setsid before the first resource, that does not depend on the agent session or spike.py.
# At T+105 min it writes a warning; at T+150 min (hard stop, doc 24 §8.9) it runs cleanup.sh
# unless cleanup already finished. T is the start epoch passed in.
#
#   setsid nohup tools/g08/deadline.sh <project-id> <start-epoch> [<billing-account>] &
set -u
P="$1"; T0="$2"; BA="${3:-}"
CFG="${PDR_G08_CONFIG:-$HOME/.config/pdr-g08-gcloud}"
HERE="$(cd "$(dirname "$0")" && pwd)"
echo $$ >"$CFG/deadline.pid"
log() { echo "[$(date -u +%FT%TZ)] $*" >>"$CFG/deadline.log"; }
log "watching $P from $(date -u -d @"$T0" +%FT%TZ): warning at +105 min, hard stop at +150 min"
warned=0
while :; do
  [[ -e "$CFG/cleanup-done-$P" ]] && { log "cleanup done; watcher exits"; exit 0; }
  el=$(( $(date +%s) - T0 ))
  if (( el >= 6300 && warned == 0 )); then log "WARNING: 105 min elapsed: start cleanup now"; warned=1; touch "$CFG/deadline-warning-$P"; fi
  if (( el >= 9000 )); then log "HARD STOP: running cleanup"; "$HERE/cleanup.sh" "$P" $BA >>"$CFG/deadline.log" 2>&1; log "cleanup rc=$?"; exit 0; fi
  sleep 30
done

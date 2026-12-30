#!/usr/bin/env bash
# S-02B watcher on the workstation (doc 108). NOT AUTHORIZED to run against GCP before G-14; tested with a fake gcloud. Same deadlines as
# tools/s02/deadline.sh: planned cleanup +80, automatic cleanup +90, window +120, last automatic retry +150 min. Differences:
#   - it leaves with 0 only when cleanup.sh confirmed the deletion; a read without an answer never counts as deleted;
#   - it writes a heartbeat, so that its loss can be seen (control.py stops the campaign after 5 min without one);
#   - only one runs at a time, and one started again (crash, reboot) goes on from the first T0. An unreadable or future T0 means: clean now.
# It dies with this machine. The stopper jobs in the cloud (control.py `stopper_jobs`) do not.
#
#   setsid nohup tools/s02b/deadline.sh <project-id> [<billing-account>] &
set -u
P="${1:?project id}"; BA="${2:-}"
[[ "$P" =~ ^pdr-s02b-[0-9a-f]{6}$ ]] || { echo "refused: not an S-02B project id" >&2; exit 2; }
CFG="${PDR_S02B_CONFIG:-$HOME/.config/pdr-s02b-gcloud}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# Rehearsal hooks: they can only bring the deadlines earlier.
div="${PDR_S02B_DEADLINE_DIV:-1}"; tick="${PDR_S02B_TICK:-30}"
[[ "$div" =~ ^[1-9][0-9]*$ ]] || { echo "refused: PDR_S02B_DEADLINE_DIV must be an integer >= 1" >&2; exit 2; }
[[ "$tick" =~ ^[1-9][0-9]?$ ]] && (( tick <= 30 )) || { echo "refused: PDR_S02B_TICK must be 1..30" >&2; exit 2; }
cleanup_start=$((4800 / div)); automatic=$((5400 / div)); window=$((7200 / div)); emergency_end=$((9000 / div)); retry=$((300 / div))
mkdir -p "$CFG"
exec 9>"$CFG/deadline.lock"; flock -n 9 || { echo "refused: a watcher is already running" >&2; exit 2; }
log() { echo "[$(date -u +%FT%TZ)] $*" >>"$CFG/deadline.log"; }
now="$(date +%s)"
if [[ -e "$CFG/t0" ]]; then
  T0="$(cat "$CFG/t0")"
  if ! [[ "$T0" =~ ^[1-9][0-9]{9}$ ]] || (( T0 > now )); then log "T0 unreadable or in the future: cleaning now"; T0=$((now - automatic)); fi
else
  T0="$now"; echo "$T0" >"$CFG/t0"
fi
log "watching $P from $(date -u -d @"$T0" +%FT%TZ)"
warned=0; runs=0; last=0; inc=0
while :; do
  date +%s >"$CFG/heartbeat"
  [[ -e "$CFG/cleanup-done-$P" ]] && { log "cleanup confirmed; watcher exits"; exit 0; }
  el=$(( $(date +%s) - T0 ))
  if (( el >= cleanup_start && warned == 0 )); then log "planned cleanup start (+80 min)"; warned=1; touch "$CFG/cleanup-start-$P"; fi
  if (( el >= automatic )) && (( runs == 0 || (el - last >= retry && el < emergency_end) )); then
    runs=$((runs + 1)); last=$el
    log "automatic cleanup run $runs"; "$HERE/cleanup.sh" "$P" $BA >>"$CFG/deadline.log" 2>&1 9>&-; log "cleanup rc=$?"
    [[ -e "$CFG/cleanup-done-$P" ]] && continue
  fi
  if (( el >= window && inc == 0 )); then log "WINDOW PASSED (+120 min): incident, cleanup continues"; inc=1; fi
  if (( el >= emergency_end )); then log "EMERGENCY END (+150 min): deletion not confirmed; the owner acts now"; exit 1; fi
  sleep "$tick"
done

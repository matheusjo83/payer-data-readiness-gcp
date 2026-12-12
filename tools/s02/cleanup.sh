#!/usr/bin/env bash
# S-02 cleanup (A-11 §3.7, §3.8), independent of spike.py: takes only the project id (and optionally
# the billing account for the budget). Refuses any project that is not an S-02 project of this
# campaign (id pattern, label pdr-spike=s02, no parent). Before the destructive calls it records
# an intent and re-checks the instance's identity (exact name, label pdr-spike=s02, only instance in
# the project). Cloud SQL deletes take no precondition (no etag/generation): between the check
# and the delete a residual window remains; project isolation bounds what it can reach.
# Order: local proxy and catalog container -> instance (wait for the operation) -> backups check ->
# service accounts -> budget -> pgpass file -> project deletion -> inventory. Every step tolerates
# "already gone". Cleanup is never skipped for budget reasons.
#
#   tools/s02/cleanup.sh <project-id> [<billing-account>]
set -uo pipefail
P="${1:?project id}"; BA="${2:-}"
I=pdr-s02-pg
GCLOUD="${PDR_S02_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${PDR_S02_CONFIG:-$HOME/.config/pdr-s02-gcloud}" CLOUDSDK_CORE_DISABLE_PROMPTS=1
unset GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CORE_PROJECT
LOG="$CLOUDSDK_CONFIG/cleanup-$(date -u +%Y%m%dT%H%M%SZ).log"
g() { echo "[$(date -u +%FT%TZ)] gcloud $*" >>"$LOG"; "$GCLOUD" "$@" >>"$LOG" 2>&1; local rc=$?; echo "  rc=$rc" >>"$LOG"; return $rc; }
intent() { echo "{\"at\":\"$(date -u +%FT%TZ)\",\"intent\":\"$1\"}" >>"$CLOUDSDK_CONFIG/cleanup-intents.jsonl"; }

[[ "$P" =~ ^pdr-s02-[0-9a-f]{6}$ ]] || { echo "refused: not an S-02 project id" >&2; exit 2; }
desc() { "$GCLOUD" projects describe "$P" --format="value($1)" 2>/dev/null; }
# local resources first (ours only, by exact name and pid file)
[[ -f "$CLOUDSDK_CONFIG/proxy.pid" ]] && kill "$(cat "$CLOUDSDK_CONFIG/proxy.pid")" 2>/dev/null
"${PDR_S02_DOCKER:-docker}" rm -f pdrs02-lakehouse-catalog >/dev/null 2>&1
st="$(desc lifecycleState)"
if [[ -z "$st" || "$st" == "DELETE_REQUESTED" ]]; then
  echo "project ${st:-not visible}"; rm -f "$CLOUDSDK_CONFIG/pgpass"; touch "$CLOUDSDK_CONFIG/cleanup-done-$P"; exit 0
fi
[[ "$(desc labels.pdr-spike)" == "s02" ]] || { echo "refused: label pdr-spike=s02 missing" >&2; exit 2; }
[[ -z "$(desc parent.id)" ]] || { echo "refused: the project has a parent" >&2; exit 2; }
echo "cleanup of the S-02 project started $(date -u +%FT%TZ); log $LOG" | tee -a "$LOG"

names="$("$GCLOUD" sql instances list --project="$P" --format='value(name)' 2>>"$LOG")"
if [[ -n "$names" ]]; then
  if [[ "$names" != "$I" ]]; then echo "refused: unexpected instances in the project: $(echo "$names" | wc -l)" | tee -a "$LOG"; exit 3; fi
  lab="$("$GCLOUD" sql instances describe "$I" --project="$P" --format='value(settings.userLabels.pdr-spike)' 2>>"$LOG")"
  [[ "$lab" == "s02" ]] || { echo "refused: instance label mismatch" | tee -a "$LOG"; exit 3; }
  intent "delete sql instance $I (checked: only instance, label s02)"
  g sql instances delete "$I" --project="$P" --quiet || true   # waits for the operation (not --async)
fi
left="$("$GCLOUD" sql instances list --project="$P" --format='value(name)' 2>>"$LOG")"
echo "instances left: ${left:-none}" | tee -a "$LOG"
g sql backups list --instance="$I" --project="$P" || true     # expected: instance gone, nothing listed
for sa in pdr-s02-admin pdr-s02-client; do
  intent "delete service account $sa"
  g iam service-accounts delete "$sa@$P.iam.gserviceaccount.com" --project="$P" --quiet || true
done
if [[ -n "$BA" ]]; then
  for b in $("$GCLOUD" billing budgets list --billing-account="$BA" --billing-project="$P" \
             --filter='displayName=pdr-s02-spike' --format='value(name)' 2>>"$LOG"); do
    g billing budgets delete "$b" --billing-project="$P" --quiet || true
  done
fi
rm -f "$CLOUDSDK_CONFIG/pgpass"
intent "delete project (DELETE_REQUESTED is not final deletion)"
g projects delete "$P" --quiet || true
echo "--- inventory after cleanup" | tee -a "$LOG"
"$GCLOUD" projects describe "$P" --format='value(lifecycleState)' 2>&1 | tee -a "$LOG"
"$GCLOUD" billing projects describe "$P" --format='value(billingEnabled)' 2>&1 | tee -a "$LOG"
[[ "$(desc lifecycleState)" != "ACTIVE" ]] && touch "$CLOUDSDK_CONFIG/cleanup-done-$P"
echo "cleanup finished $(date -u +%FT%TZ)"

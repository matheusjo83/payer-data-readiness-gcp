#!/usr/bin/env bash
# S-02B cleanup (doc 108). NOT AUTHORIZED to run against GCP before G-14; tested with a fake gcloud. Same order and refusals as
# tools/s02/cleanup.sh, which stays as the record of S-02. Differences:
#   - "done" needs a positive answer: the project read as DELETE_REQUESTED. In S-02 an unanswered read (no network, expired login) also
#     counted as done, and the watcher left with the instance alive;
#   - a pid file is trusted only if the process is really the proxy (pids are reused, for example after a reboot);
#   - it also removes the two extra identities, the custom roles and the stopper jobs; there is no container.
# The stopper jobs go last before the project: until then they are the second way to delete the instance.
#
#   tools/s02b/cleanup.sh <project-id> [<billing-account>]     exit 0 done; 2, 3 refused; 4 not confirmed, run again
set -uo pipefail
P="${1:?project id}"; BA="${2:-}"
I=pdr-s02b-pg
[[ "$P" =~ ^pdr-s02b-[0-9a-f]{6}$ ]] || { echo "refused: not an S-02B project id" >&2; exit 2; }
GCLOUD="${PDR_S02B_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${PDR_S02B_CONFIG:-$HOME/.config/pdr-s02b-gcloud}" CLOUDSDK_CORE_DISABLE_PROMPTS=1
unset GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CORE_PROJECT
mkdir -p "$CLOUDSDK_CONFIG"
LOG="$CLOUDSDK_CONFIG/cleanup-$(date -u +%Y%m%dT%H%M%SZ).log"
g() { echo "[$(date -u +%FT%TZ)] gcloud $*" >>"$LOG"; "$GCLOUD" "$@" >>"$LOG" 2>&1; local rc=$?; echo "  rc=$rc" >>"$LOG"; return $rc; }
intent() { echo "{\"at\":\"$(date -u +%FT%TZ)\",\"intent\":\"$1\"}" >>"$CLOUDSDK_CONFIG/cleanup-intents.jsonl"; }
desc() { "$GCLOUD" projects describe "$P" --format="value($1)" 2>>"$LOG"; }
finish() {
  rm -f "$CLOUDSDK_CONFIG/pgpass"
  if [[ "$(desc lifecycleState)" == "DELETE_REQUESTED" ]]; then
    touch "$CLOUDSDK_CONFIG/cleanup-done-$P"; echo "cleanup done: project read as DELETE_REQUESTED"; exit 0
  fi
  echo "NOT CONFIRMED: the project was not read as DELETE_REQUESTED; run again" | tee -a "$LOG"; exit 4
}

if [[ -f "$CLOUDSDK_CONFIG/proxy.pid" ]]; then
  pid="$(cat "$CLOUDSDK_CONFIG/proxy.pid")"
  if [[ "$pid" =~ ^[0-9]+$ && "$(cat "/proc/$pid/comm" 2>/dev/null)" == cloud-sql-prox* ]]; then kill "$pid" 2>/dev/null; fi
fi
st="$(desc lifecycleState)"
[[ "$st" == "DELETE_REQUESTED" ]] && finish
[[ -n "$st" ]] || { echo "NOT CONFIRMED: no answer about the project; nothing was deleted; run again" | tee -a "$LOG"; exit 4; }
[[ "$(desc labels.pdr-spike)" == "s02b" ]] || { echo "refused: label pdr-spike=s02b missing" >&2; exit 2; }
parent="$(desc parent.id)" || { echo "NOT CONFIRMED: the parent could not be read" >&2; exit 4; }
[[ -z "$parent" ]] || { echo "refused: the project has a parent" >&2; exit 2; }
echo "cleanup of the S-02B project started $(date -u +%FT%TZ)" | tee -a "$LOG"

names="$("$GCLOUD" sql instances list --project="$P" --format='value(name)' 2>>"$LOG")"
if [[ -n "$names" ]]; then
  if [[ "$names" != "$I" ]]; then echo "refused: unexpected instances in the project: $(echo "$names" | wc -l)" | tee -a "$LOG"; exit 3; fi
  # no label check here: an instance interrupted before its labels were set must still be deleted; project, name and count identify it
  intent "delete sql instance $I (checked: only instance of the campaign project)"
  g sql instances delete "$I" --project="$P" --quiet || true
fi
for sa in pdr-s02b-admin pdr-s02b-client pdr-s02b-evidence; do
  intent "delete service account $sa"
  g iam service-accounts delete "$sa@$P.iam.gserviceaccount.com" --project="$P" --quiet || true
done
g iam roles delete pdrS02bEvidenceReader --project="$P" --quiet || true
if [[ -n "$BA" ]]; then
  for b in $("$GCLOUD" billing budgets list --billing-account="$BA" --billing-project="$P" \
             --filter='displayName=pdr-s02b' --format='value(name)' 2>>"$LOG"); do
    g billing budgets delete "$b" --billing-project="$P" --quiet || true
  done
fi
left="$("$GCLOUD" sql instances list --project="$P" --format='value(name)' 2>>"$LOG")" || left="unknown"
echo "instances left: ${left:-none}" | tee -a "$LOG"
if [[ -z "$left" ]]; then   # the stopper is removed only when there is nothing left for it to stop
  for j in pdr-s02b-stop-1 pdr-s02b-stop-2; do g scheduler jobs delete "$j" --location=us-central1 --project="$P" --quiet || true; done
  g projects remove-iam-policy-binding "$P" --member="serviceAccount:pdr-s02b-stopper@$P.iam.gserviceaccount.com" \
    --role="projects/$P/roles/pdrS02bStopper" --all --quiet || true   # --all: whatever its condition
  g iam service-accounts delete "pdr-s02b-stopper@$P.iam.gserviceaccount.com" --project="$P" --quiet || true
  g iam roles delete pdrS02bStopper --project="$P" --quiet || true
fi
intent "delete project (DELETE_REQUESTED is not final deletion)"
g projects delete "$P" --quiet || true
"$GCLOUD" billing projects describe "$P" --format='value(billingEnabled)' >>"$LOG" 2>&1
finish

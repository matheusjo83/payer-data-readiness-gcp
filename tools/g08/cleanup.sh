#!/usr/bin/env bash
# G-08 spike cleanup (doc 24 §8.10), independent of spike.py and of its state: it takes only the
# project id (and, optionally, the billing account to remove the spike's budget). It refuses any
# project that is not a spike project created by this campaign (id pattern, label, no parent).
# Order: impersonation grants → service accounts → custom roles → Firestore database → bucket
# (objects and versions, then the bucket) → audit log config → budget → project deletion.
# Every step tolerates "already gone"; the final inventory says what is left.
#
#   tools/g08/cleanup.sh <project-id> [<billing-account>] [--no-project-delete]
set -uo pipefail
P="${1:?project id}"; BA="${2:-}"; KEEP_PROJECT="${3:-}"
[[ "$BA" == --* ]] && { KEEP_PROJECT="$BA"; BA=""; }
GCLOUD="${PDR_G08_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${PDR_G08_CONFIG:-$HOME/.config/pdr-g08-gcloud}" CLOUDSDK_CORE_DISABLE_PROMPTS=1
unset GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CORE_PROJECT
LOG="$CLOUDSDK_CONFIG/cleanup-$(date -u +%Y%m%dT%H%M%SZ).log"
g() { echo "[$(date -u +%FT%TZ)] gcloud $*" >>"$LOG"; "$GCLOUD" "$@" >>"$LOG" 2>&1; local rc=$?; echo "  rc=$rc" >>"$LOG"; return $rc; }

[[ "$P" =~ ^pdr-g08-[0-9a-f]{6}$ ]] || { echo "refused: $P is not a spike project id" >&2; exit 2; }
desc() { "$GCLOUD" projects describe "$P" --format="value($1)" 2>/dev/null; }
state="$(desc lifecycleState)"
if [[ -z "$state" ]]; then echo "project $P not visible (already deleted or never created)"; exit 0; fi
if [[ "$state" == "DELETE_REQUESTED" ]]; then echo "project $P already DELETE_REQUESTED"; exit 0; fi
[[ "$(desc labels.pdr-spike)" == "g08" ]] || { echo "refused: $P lacks label pdr-spike=g08" >&2; exit 2; }
# a project without organization or folder has no parent (Q-03); a spike project never has one
[[ -z "$(desc parent.id)" ]] || { echo "refused: $P has a parent" >&2; exit 2; }
echo "cleanup of $P started $(date -u +%FT%TZ); log $LOG"
B="pdr-g08-lease-${P: -6}"

for sa in pdr-g08-holder pdr-g08-auditor; do
  email="$sa@$P.iam.gserviceaccount.com"
  g iam service-accounts delete "$email" --project="$P" --quiet || true
done
for r in pdrG08Holder pdrG08Genesis pdrG08Lister pdrG08AuditorGcs pdrG08FsHolder pdrG08AuditorFs; do
  g iam roles delete "$r" --project="$P" --quiet || true
done
g firestore databases delete --database=pdr-g08-leases --project="$P" --quiet || true
g storage rm --recursive --all-versions "gs://$B" --project="$P" || true
g storage buckets delete "gs://$B" --project="$P" || true
if [[ -n "$BA" ]]; then
  for b in $("$GCLOUD" billing budgets list --billing-account="$BA" --billing-project="$P" \
             --filter='displayName=pdr-g08-spike' --format='value(name)' 2>>"$LOG"); do
    g billing budgets delete "$b" --billing-project="$P" --quiet || true
  done
fi
if [[ "$KEEP_PROJECT" != "--no-project-delete" ]]; then
  g projects delete "$P" --quiet || true
fi
echo "--- inventory after cleanup" | tee -a "$LOG"
"$GCLOUD" projects describe "$P" --format='value(lifecycleState)' 2>&1 | tee -a "$LOG"
touch "$CLOUDSDK_CONFIG/cleanup-done-$P"
echo "cleanup of $P finished $(date -u +%FT%TZ)"

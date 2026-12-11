#!/usr/bin/env bash
# S-01 cleanup (A-09 §5.7; doc 28 §7), independent of spike.py: it takes only the project id (and,
# optionally, the billing account for the spike budget). It refuses any project that is not an S-01
# project of this campaign (id pattern, label pdr-spike=s01, no parent) and touches nothing else.
# Order: incomplete multipart uploads (listed, then aborted) → objects → bucket → impersonation
# grants (with the service accounts) → custom roles → budget → project deletion → inventory.
# Every step tolerates "already gone". Cleanup is never skipped for budget reasons.
#
#   tools/s01/cleanup.sh <project-id> [<billing-account>]
set -uo pipefail
P="${1:?project id}"; BA="${2:-}"
GCLOUD="${PDR_S01_GCLOUD:-$HOME/.local/opt/pdr-gcloud/google-cloud-sdk/bin/gcloud}"
export CLOUDSDK_CONFIG="${PDR_S01_CONFIG:-$HOME/.config/pdr-s01-gcloud}" CLOUDSDK_CORE_DISABLE_PROMPTS=1
unset GOOGLE_APPLICATION_CREDENTIALS CLOUDSDK_CORE_PROJECT
LOG="$CLOUDSDK_CONFIG/cleanup-$(date -u +%Y%m%dT%H%M%SZ).log"
g() { echo "[$(date -u +%FT%TZ)] gcloud $*" >>"$LOG"; "$GCLOUD" "$@" >>"$LOG" 2>&1; local rc=$?; echo "  rc=$rc" >>"$LOG"; return $rc; }

[[ "$P" =~ ^pdr-s01-[0-9a-f]{6}$ ]] || { echo "refused: $P is not an S-01 project id" >&2; exit 2; }
desc() { "$GCLOUD" projects describe "$P" --format="value($1)" 2>/dev/null; }
st="$(desc lifecycleState)"
if [[ -z "$st" ]]; then echo "project $P not visible (already deleted or never created)"; touch "$CLOUDSDK_CONFIG/cleanup-done-$P"; exit 0; fi
if [[ "$st" == "DELETE_REQUESTED" ]]; then echo "project $P already DELETE_REQUESTED"; touch "$CLOUDSDK_CONFIG/cleanup-done-$P"; exit 0; fi
[[ "$(desc labels.pdr-spike)" == "s01" ]] || { echo "refused: $P lacks label pdr-spike=s01" >&2; exit 2; }
[[ -z "$(desc parent.id)" ]] || { echo "refused: $P has a parent" >&2; exit 2; }
echo "cleanup of $P started $(date -u +%FT%TZ); log $LOG" | tee -a "$LOG"
B="pdr-s01-data-${P: -6}"

# incomplete multipart uploads: list (XML API), record, abort. The token stays in this process.
TOKEN="$("$GCLOUD" auth print-access-token 2>>"$LOG")"
if [[ -n "$TOKEN" ]]; then
  python3 -I - "$B" >>"$LOG" 2>&1 <<'PY' 3<<<"$TOKEN"
import os, re, sys, urllib.parse, urllib.request
b = sys.argv[1]; tok = os.fdopen(3).read().strip()
def call(method, url):
    req = urllib.request.Request(url, method=method, headers={"Authorization": "Bearer " + tok})
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode(errors="replace")
code, body = call("GET", f"https://storage.googleapis.com/{b}?uploads")
ups = re.findall(r"<Key>(.*?)</Key>.*?<UploadId>(.*?)</UploadId>", body, re.S)
print(f"multipart uploads listed: HTTP {code}, {len(ups)} incomplete")
for key, uid in ups:
    c, _ = call("DELETE", f"https://storage.googleapis.com/{b}/{urllib.parse.quote(key)}?uploadId={urllib.parse.quote(uid)}")
    print(f"abort {key[-60:]}: HTTP {c}")
PY
fi
unset TOKEN
g storage rm --recursive --all-versions "gs://$B/**" --project="$P" || true
g storage buckets delete "gs://$B" --project="$P" || true
for sa in pdr-s01-writer pdr-s01-reader pdr-s01-denied; do
  g iam service-accounts delete "$sa@$P.iam.gserviceaccount.com" --project="$P" --quiet || true
done
for r in pdrS01Writer pdrS01Reader; do g iam roles delete "$r" --project="$P" --quiet || true; done
if [[ -n "$BA" ]]; then
  for b in $("$GCLOUD" billing budgets list --billing-account="$BA" --billing-project="$P" \
             --filter='displayName=pdr-s01-spike' --format='value(name)' 2>>"$LOG"); do
    g billing budgets delete "$b" --billing-project="$P" --quiet || true
  done
fi
g projects delete "$P" --quiet || true
echo "--- inventory after cleanup" | tee -a "$LOG"
"$GCLOUD" projects describe "$P" --format='value(lifecycleState)' 2>&1 | tee -a "$LOG"
"$GCLOUD" billing projects describe "$P" --format='value(billingEnabled)' 2>&1 | tee -a "$LOG"
[[ "$(desc lifecycleState)" != "ACTIVE" ]] && touch "$CLOUDSDK_CONFIG/cleanup-done-$P"
echo "cleanup of $P finished $(date -u +%FT%TZ)"

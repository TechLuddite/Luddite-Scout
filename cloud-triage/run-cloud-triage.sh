#!/usr/bin/env bash
set -euo pipefail

# Execute the Cloud Run Job for one GitHub owner/repo and download artifacts locally
# for human review outside privileged coding-agent sessions.

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <owner/repo> [mode: markdown-skills|full] [local-out-dir]" >&2
  exit 2
fi

REPO="$1"
MODE="${2:-markdown-skills}"
OUT_DIR="${3:-./triage-${REPO//\//_}}"

PROJECT_ID="${GCP_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"
if [[ -z "$PROJECT_ID" ]]; then
  echo "Set GCP_PROJECT or configure a default gcloud project." >&2
  exit 2
fi
REGION="${GCP_REGION:-us-central1}"
JOB_NAME="${CLOUD_RUN_JOB:-luddite-scout-triage}"
BUCKET_NAME="${GCS_BUCKET:-${PROJECT_ID}-scout-triage}"
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
GCS_PREFIX="gs://${BUCKET_NAME}/${REPO//\//_}/${RUN_STAMP}"

gcloud run jobs execute "$JOB_NAME" \
  --project "$PROJECT_ID" \
  --region "$REGION" \
  --wait \
  --args="${REPO},--mode,${MODE},--gcs-prefix,${GCS_PREFIX}"

mkdir -p "$OUT_DIR"
gcloud storage cp \
  "${GCS_PREFIX}/review-sheet.md" \
  "${GCS_PREFIX}/allowlist-manifest.json" \
  "${OUT_DIR}/"

echo "Downloaded review artifacts to ${OUT_DIR}/"
echo "Inspect ${OUT_DIR}/review-sheet.md before setting human_approved=true in ${OUT_DIR}/allowlist-manifest.json."

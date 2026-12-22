#!/usr/bin/env bash
set -euo pipefail

# Idempotent deployment for Luddite Scout Cloud Run Job + minimal IAM + GCS bucket.
# Uses GCP_PROJECT (or active gcloud default project). Supports --dry-run.

export CLOUDSDK_CORE_DISABLE_PROMPTS=1

DRY_RUN=0
ENABLE_APIS=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --enable-apis) ENABLE_APIS=1 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] [--enable-apis]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

PROJECT_ID="${GCP_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"
if [[ -z "$PROJECT_ID" ]]; then
  echo "Set GCP_PROJECT or configure a default gcloud project." >&2
  exit 2
fi
REGION="${GCP_REGION:-us-central1}"
VERTEX_LOCATION="${VERTEX_LOCATION:-global}"
AR_REPO="${AR_REPO:-luddite-scout}"
JOB_NAME="${CLOUD_RUN_JOB:-luddite-scout-triage}"
SA_NAME="${SA_NAME:-luddite-scout-triage}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
BUCKET_NAME="${GCS_BUCKET:-${PROJECT_ID}-scout-triage}"
IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/triage:latest"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

if [[ "$ENABLE_APIS" -eq 1 ]]; then
  run gcloud services enable \
    --project "$PROJECT_ID" \
    cloudresourcemanager.googleapis.com \
    iam.googleapis.com \
    run.googleapis.com \
    aiplatform.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
    storage.googleapis.com
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  run gcloud iam service-accounts create "$SA_NAME" \
    --project "$PROJECT_ID" \
    --display-name "Luddite Scout Cloud Triage"
else
  if ! gcloud iam service-accounts describe "$SA_EMAIL" --project "$PROJECT_ID" >/dev/null 2>&1; then
    gcloud iam service-accounts create "$SA_NAME" \
      --project "$PROJECT_ID" \
      --display-name "Luddite Scout Cloud Triage"
  fi
fi

run gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member "serviceAccount:${SA_EMAIL}" \
  --role "roles/aiplatform.user" \
  --condition=None

if [[ "$DRY_RUN" -eq 1 ]]; then
  run gcloud storage buckets create "gs://${BUCKET_NAME}" \
    --project "$PROJECT_ID" \
    --location "$REGION" \
    --uniform-bucket-level-access
else
  if ! gcloud storage buckets describe "gs://${BUCKET_NAME}" --project "$PROJECT_ID" >/dev/null 2>&1; then
    gcloud storage buckets create "gs://${BUCKET_NAME}" \
      --project "$PROJECT_ID" \
      --location "$REGION" \
      --uniform-bucket-level-access
  fi
fi

run gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member "serviceAccount:${SA_EMAIL}" \
  --role "roles/storage.objectCreator"

if [[ "$DRY_RUN" -eq 1 ]]; then
  run gcloud artifacts repositories create "$AR_REPO" \
    --project "$PROJECT_ID" \
    --location "$REGION" \
    --repository-format docker
else
  if ! gcloud artifacts repositories describe "$AR_REPO" --project "$PROJECT_ID" --location "$REGION" >/dev/null 2>&1; then
    gcloud artifacts repositories create "$AR_REPO" \
      --project "$PROJECT_ID" \
      --location "$REGION" \
      --repository-format docker
  fi
fi

# Cloud Build expects a Dockerfile in the build context; use a temporary cloudbuild config
# referencing cloud-triage/Dockerfile from the repo root.
CLOUDBUILD_YAML=$(mktemp "${TMPDIR:-/tmp}/luddite-scout-cloudbuild.XXXXXX.yaml")
trap 'rm -f "$CLOUDBUILD_YAML"' EXIT
cat > "$CLOUDBUILD_YAML" <<EOF
steps:
  - name: gcr.io/cloud-builders/docker
    args: ["build", "-f", "cloud-triage/Dockerfile", "-t", "${IMAGE_URI}", "."]
images:
  - "${IMAGE_URI}"
EOF

run gcloud builds submit "$REPO_ROOT" \
  --project "$PROJECT_ID" \
  --config "$CLOUDBUILD_YAML"

run gcloud run jobs deploy "$JOB_NAME" \
  --project "$PROJECT_ID" \
  --region "$REGION" \
  --image "$IMAGE_URI" \
  --service-account "$SA_EMAIL" \
  --max-retries 0 \
  --task-timeout 10m \
  --memory 512Mi \
  --cpu 1 \
  --set-env-vars "GCP_PROJECT=${PROJECT_ID},GCP_LOCATION=${VERTEX_LOCATION}"

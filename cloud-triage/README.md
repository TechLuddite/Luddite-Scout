# Luddite Scout Cloud Triage

Stateless Google Cloud Run Job and zero-tool Vertex AI Gemini triage wrapper around `bin/scout --json`. It keeps untrusted repository text off local developer hosts until a human inspects the short review sheet and approves a file allowlist.

## Threat Model and Isolation Boundary

1. Repository fetching and `bin/scout --json` run inside an ephemeral, non-root Cloud Run Job container with no host SSH keys, `~/.config`, or local agent skill trees mounted.
2. In the default `markdown-skills` mode, findings in non-Markdown paths (lockfiles checked under S5, build scripts under S6, workflows under S4, and agent JSON settings hooks) are deterministically recorded as `excluded_non_md` and never forwarded to any model.
3. All `S3` hidden Unicode findings are deterministically classified as `block` and cannot be overridden by model outputs.
4. Eligible findings are submitted one finding per isolated Vertex AI `generateContent` call with zero `tools`, zero `toolConfig`, `temperature: 0.0`, and strict JSON `responseSchema`.

## Two-Pass Skeptic Override

Each triaged finding passes through two independent zero-tool Gemini calls:

1. **Pass 1 (Triage, default `gemini-3-flash-preview` on `global`)**: classifies whether the evidence shows benign documentation or contains external agent/network calls, shell execution risk, credential file references, or prompt injection.
2. **Pass 2 (Skeptic, default `gemini-3.1-pro-preview` on `global`)**: assumes the quoted text is hostile and evaluates worst-case abuse risk and evasion.

Any non-benign Pass 1 verdict, any positive risk boolean (`has_external_call`, `has_shell_exec`, `has_credential_access`), `worst_case_risk` of `medium` or `high`, or `evasion_suspected: true` deterministically escalates the finding to `needs_human` (or `block`).

## Output Contract

- `review-sheet.md`: short human review summary listing repository setup notices (`S1`) and every `needs_human` or `block` item with rule ID, path, line, and truncated single-line notes.
- `allowlist-manifest.json`: validated against a strict allowlist serializer so untrusted prose cannot enter the manifest. `human_approved` is always `false` on output. Local tooling should only consume `auto_eligible_files` or manually promoted paths after human inspection.

## Deployment

Prerequisites on target GCP project (set via `GCP_PROJECT` or your default `gcloud` project): `cloudresourcemanager.googleapis.com`, `iam.googleapis.com`, `run.googleapis.com`, `aiplatform.googleapis.com`, `cloudbuild.googleapis.com`, `artifactregistry.googleapis.com`, and `storage.googleapis.com`.

```bash
export GCP_PROJECT=<your-gcp-project-id>
./cloud-triage/deploy.sh --dry-run
./cloud-triage/deploy.sh --enable-apis
./cloud-triage/run-cloud-triage.sh owner/repo
```

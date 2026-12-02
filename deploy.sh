#!/usr/bin/env bash
# Deploy the customer governance console (caps-dashboard) to Cloud Run in YOUR OWN project, pointing at YOUR OWN
# gcp-ai-usage-caps-api deployment. Nothing here defaults to any shared or vendor environment.
#
#   PROJECT_ID=<console-project> CAPS_API_BASE_URL=<your Caps API URL> HUB_PROJECT=<hub> \
#   SPOKE_PROJECTS=<spoke-a,spoke-b> CAPS_API_PROJECT=<project running the Caps API> \
#   bash deploy.sh
#
# Settings (environment, else .env for the non-secret ones). Required unless marked optional:
#   PROJECT_ID          project the console is deployed to (usually your hub project)
#   CAPS_API_BASE_URL   your Caps API URL (printed by gcp-ai-usage-caps-api scripts/deploy.sh)
#   HUB_PROJECT         your hub project ID
#   SPOKE_PROJECTS      optional, comma-separated spoke project IDs (as many as you manage)
#   REGION              optional, default asia-northeast3 (use the region of your Caps API)
#   SERVICE_NAME        optional, default caps-dashboard
#   WORKER_POOL         optional, Cloud Build private pool projects/P/locations/R/workerPools/W. Required when the
#                       organization policy cloudbuild.allowedWorkerPools blocks the default pool (or under VPC-SC)
#
# API key - the console needs a scoped key issued by YOUR Caps API (each customer issues its own keys):
#   CAPS_API_KEY        an existing key (env; .env is used on the first deploy only), or
#   CAPS_API_PROJECT    the project where your Caps API runs: the script reads that API's bootstrap admin key from its
#                       Secret Manager (<CAPS_API_SERVICE>-bootstrap-key) and issues a new least-privilege key for the
#                       console via POST /v1/admin/api-keys. The key is never printed.
#   CAPS_API_SERVICE    optional, Caps API Cloud Run service name, default gcp-ai-usage-caps-api
#   ROTATE_API_KEY=1    issue a new console key even if caps-dashboard-api-key already exists (re-runs reuse it)
#
# Secrets go to Secret Manager and are mounted as env vars; nothing secret is printed or baked into the image:
#   caps-dashboard-api-key         CAPS_API_KEY (scoped Caps API key)
#   caps-dashboard-session-secret  DASHBOARD_SESSION_SECRET (>= 32 chars)      generated once if missing
#   caps-dashboard-admin-hash      DASHBOARD_ADMIN_PASSWORD_HASH (scrypt$...)  from .local_admin_hash (same password
#                                                                              as the local console)
# The service runs as a dedicated service account whose only permission is reading those three secrets:
# the console talks to the Caps REST API and never calls Google Cloud APIs itself.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$HERE/.env"

dotenv() {  # dotenv KEY -> value from .env (parsed, never sourced)
  [[ -f "$ENV_FILE" ]] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" | tail -1 | sed -e "s/^['\"]//" -e "s/['\"]$//"
}

PROJECT_ID="${PROJECT_ID:-$(dotenv PROJECT_ID)}"
REGION="${REGION:-asia-northeast3}"
SERVICE_NAME="${SERVICE_NAME:-caps-dashboard}"
CAPS_API_BASE_URL="${CAPS_API_BASE_URL:-$(dotenv CAPS_API_BASE_URL)}"
HUB_PROJECT="${HUB_PROJECT:-$(dotenv HUB_PROJECT)}"
SPOKE_PROJECTS="${SPOKE_PROJECTS:-$(dotenv SPOKE_PROJECTS)}"
# Key precedence: explicit CAPS_API_KEY env > the key this deployed console already uses (Secret Manager) > .env
# (first deploy only) > a new key issued via CAPS_API_PROJECT. The .env key is your LOCAL console's key: it must not
# silently replace the deployed console's key on a re-deploy.
DOTENV_API_KEY="$(dotenv CAPS_API_KEY)"
CAPS_API_KEY="${CAPS_API_KEY:-}"
CAPS_API_PROJECT="${CAPS_API_PROJECT:-$(dotenv CAPS_API_PROJECT)}"
CAPS_API_SERVICE="${CAPS_API_SERVICE:-gcp-ai-usage-caps-api}"
WORKER_POOL="${WORKER_POOL:-$(dotenv WORKER_POOL)}"

: "${PROJECT_ID:?PROJECT_ID is required (the project to deploy the console to)}"
: "${CAPS_API_BASE_URL:?CAPS_API_BASE_URL is required (URL of YOUR gcp-ai-usage-caps-api deployment)}"
: "${HUB_PROJECT:?HUB_PROJECT is required (your hub project ID)}"
[[ "$CAPS_API_BASE_URL" == https://* ]] || { echo "CAPS_API_BASE_URL must start with https://" >&2; exit 1; }
if [[ -n "$WORKER_POOL" ]]; then
  [[ "$WORKER_POOL" =~ ^projects/[^/]+/locations/[a-z0-9-]+/workerPools/[A-Za-z0-9_-]+$ ]] \
    || { echo "WORKER_POOL must look like projects/P/locations/R/workerPools/W" >&2; exit 1; }
fi
SA_ID="${SERVICE_NAME}-sa"
SA_EMAIL="${SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
G=(gcloud --project "$PROJECT_ID" --quiet)

log() { echo "==> $*" >&2; }

log "1/5 enable APIs"
"${G[@]}" services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com >&2

log "2/5 service account $SA_EMAIL"
"${G[@]}" iam service-accounts describe "$SA_EMAIL" >/dev/null 2>&1 ||
  "${G[@]}" iam service-accounts create "$SA_ID" --display-name "Caps dashboard (Cloud Run)" >&2

read_secret() {  # read_secret NAME -> newest ENABLED version ("latest" fails when the newest one is disabled/destroyed)
  local name="$1" ver
  ver="$("${G[@]}" secrets versions list "$name" --filter 'state=ENABLED' --sort-by '~createTime' --limit 1 \
    --format 'value(name)' 2>/dev/null || true)"
  [[ -n "$ver" ]] || return 0
  "${G[@]}" secrets versions access "$ver" --secret "$name" 2>/dev/null || true
}

put_secret() {  # put_secret NAME (value on stdin); adds a version only when the value changed
  local name="$1" value current
  value="$(cat)"
  if ! "${G[@]}" secrets describe "$name" >/dev/null 2>&1; then
    "${G[@]}" secrets create "$name" --replication-policy automatic >&2
  fi
  current="$("${G[@]}" secrets versions access latest --secret "$name" 2>/dev/null || true)"
  if [[ "$current" != "$value" ]]; then
    printf '%s' "$value" | "${G[@]}" secrets versions add "$name" --data-file=- >&2
  fi
  "${G[@]}" secrets add-iam-policy-binding "$name" --member "serviceAccount:$SA_EMAIL" \
    --role roles/secretmanager.secretAccessor >/dev/null
}

log "3/5 secrets"
if [[ "${ROTATE_API_KEY:-0}" == "1" ]]; then
  [[ -n "$CAPS_API_PROJECT" ]] || { echo "ROTATE_API_KEY=1 needs CAPS_API_PROJECT (to issue the new key)" >&2; exit 1; }
  CAPS_API_KEY=""
fi
if [[ -z "$CAPS_API_KEY" && "${ROTATE_API_KEY:-0}" != "1" ]]; then
  # Re-run: keep the key this console already uses (set ROTATE_API_KEY=1 to issue a fresh one).
  CAPS_API_KEY="$(read_secret caps-dashboard-api-key)"
  [[ -n "$CAPS_API_KEY" ]] && log "    reusing the existing caps-dashboard-api-key secret"
  if [[ -z "$CAPS_API_KEY" && -n "$DOTENV_API_KEY" ]]; then
    CAPS_API_KEY="$DOTENV_API_KEY"
    log "    first deploy: using CAPS_API_KEY from .env"
  fi
fi
if [[ -z "$CAPS_API_KEY" && -n "$CAPS_API_PROJECT" ]]; then
  # Issue a dedicated key for this console from the customer's own Caps API (bootstrap admin key never leaves this
  # shell; the new key goes straight into Secret Manager and is never printed).
  log "    issuing a console API key from ${CAPS_API_BASE_URL} (bootstrap key: ${CAPS_API_SERVICE}-bootstrap-key in ${CAPS_API_PROJECT})"
  BOOT_KEY="$(gcloud secrets versions access latest --secret "${CAPS_API_SERVICE}-bootstrap-key" \
    --project "$CAPS_API_PROJECT" 2>/dev/null)" \
    || { echo "Cannot read ${CAPS_API_SERVICE}-bootstrap-key in ${CAPS_API_PROJECT} (need roles/secretmanager.secretAccessor)." >&2; exit 1; }
  CAPS_API_KEY="$(BOOT_KEY="$BOOT_KEY" CAPS_API_BASE_URL="$CAPS_API_BASE_URL" KEY_NAME="${SERVICE_NAME}@${PROJECT_ID}" python3 - <<'PY'
import json, os, sys, urllib.request
body = json.dumps({"name": os.environ["KEY_NAME"][:120], "scopes": [
    "usage:read", "caps:read", "caps:write", "users:write", "models:read", "models:write"]}).encode()
req = urllib.request.Request(os.environ["CAPS_API_BASE_URL"].rstrip("/") + "/v1/admin/api-keys", data=body,
                             method="POST", headers={"Authorization": "Bearer " + os.environ["BOOT_KEY"],
                                                     "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        key = json.load(resp).get("key") or ""
except Exception as err:  # noqa: BLE001
    sys.exit("API key issuance failed: %s" % err)
if not key.startswith("gcpai_"):
    sys.exit("API key issuance returned no key")
print(key, end="")
PY
)"
  unset BOOT_KEY
fi
[[ -n "$CAPS_API_KEY" ]] || {
  echo "CAPS_API_KEY is required: pass a key issued by YOUR Caps API, or set CAPS_API_PROJECT to issue one." >&2; exit 1; }
printf '%s' "$CAPS_API_KEY" | put_secret caps-dashboard-api-key
if "${G[@]}" secrets versions access latest --secret caps-dashboard-session-secret >/dev/null 2>&1; then
  "${G[@]}" secrets versions access latest --secret caps-dashboard-session-secret | put_secret caps-dashboard-session-secret
else
  python3 -c 'import secrets; print(secrets.token_hex(32), end="")' | put_secret caps-dashboard-session-secret
fi
if [[ -n "${DASHBOARD_ADMIN_PASSWORD_HASH:-}" ]]; then
  printf '%s' "$DASHBOARD_ADMIN_PASSWORD_HASH" | put_secret caps-dashboard-admin-hash
elif [[ -f "$HERE/.local_admin_hash" ]]; then
  tr -d '\n' < "$HERE/.local_admin_hash" | put_secret caps-dashboard-admin-hash
else
  echo "Set DASHBOARD_ADMIN_PASSWORD_HASH (see README) or create the local admin password first." >&2; exit 1
fi

log "4/5 cloud run deploy $SERVICE_NAME ($REGION)"
BUILD_POOL_FLAGS=()
if [[ -n "$WORKER_POOL" ]]; then
  BUILD_POOL_FLAGS=(--build-worker-pool "$WORKER_POOL")
  log "    building in the private pool $WORKER_POOL"
elif "${G[@]}" org-policies describe constraints/cloudbuild.allowedWorkerPools --project "$PROJECT_ID" --effective \
    --format json 2>/dev/null | grep -q '"allowedValues"\|"deniedValues"\|"denyAll"'; then
  # The default pool is refused here; gcloud would only report a misleading 503 after several minutes.
  echo "Organization policy cloudbuild.allowedWorkerPools restricts Cloud Build in ${PROJECT_ID}: set" \
       "WORKER_POOL=projects/P/locations/R/workerPools/W (an allowed private pool) and re-run." >&2
  exit 1
fi
# New projects do not let Cloud Build run as the Compute Engine default service account any more
# ("...-compute@developer.gserviceaccount.com does not have storage.objects.get access"), so the source build runs as
# a dedicated build service account with the Cloud Run Builder role only.
BUILD_SA_ID="${SERVICE_NAME}-build"
BUILD_SA="${BUILD_SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
"${G[@]}" iam service-accounts describe "$BUILD_SA" >/dev/null 2>&1 ||
  "${G[@]}" iam service-accounts create "$BUILD_SA_ID" --display-name "Caps dashboard (source build)" >&2
for _ in 1 2 3 4 5 6; do
  "${G[@]}" projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$BUILD_SA" \
    --role roles/run.builder --condition None >/dev/null 2>&1 && break
  sleep 10
done
deployed=0
for attempt in 1 2 3; do
  if "${G[@]}" run deploy "$SERVICE_NAME" --source "$HERE" --region "$REGION" \
      --service-account "$SA_EMAIL" --build-service-account "projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}" \
      ${BUILD_POOL_FLAGS[@]+"${BUILD_POOL_FLAGS[@]}"} \
      --allow-unauthenticated \
      --cpu 1 --memory 512Mi --min-instances 0 --max-instances 3 --concurrency 40 \
      --set-env-vars "^@^CAPS_API_BASE_URL=${CAPS_API_BASE_URL}@HUB_PROJECT=${HUB_PROJECT}@SPOKE_PROJECTS=${SPOKE_PROJECTS}" \
      --set-secrets "CAPS_API_KEY=caps-dashboard-api-key:latest,DASHBOARD_SESSION_SECRET=caps-dashboard-session-secret:latest,DASHBOARD_ADMIN_PASSWORD_HASH=caps-dashboard-admin-hash:latest" >&2; then
    deployed=1; break
  fi
  log "    deploy attempt ${attempt} failed (IAM propagation can take a minute; under a Cloud Build worker-pool policy set WORKER_POOL); retrying"
  sleep 30
done
[[ "$deployed" == "1" ]] || { echo "Cloud Run deploy failed" >&2; exit 1; }

# --allow-unauthenticated is only a request: a domain restricted sharing organization policy silently refuses the
# allUsers binding and every request then gets Google's 403 page. The console authenticates users itself (admin
# password + CSRF + session cookie), so fall back to disabling the invoker IAM check, which needs no allUsers binding.
if ! "${G[@]}" run services get-iam-policy "$SERVICE_NAME" --region "$REGION" --format json 2>/dev/null \
    | grep -q '"allUsers"'; then
  log "    allUsers invoker binding refused (organization policy); using --no-invoker-iam-check"
  "${G[@]}" run services update "$SERVICE_NAME" --region "$REGION" --no-invoker-iam-check >&2 \
    || { echo "Could not make the console reachable: allow allUsers or --no-invoker-iam-check for ${SERVICE_NAME}," \
              "or put it behind IAP / a load balancer." >&2; exit 1; }
fi
URL="$("${G[@]}" run services describe "$SERVICE_NAME" --region "$REGION" --format 'value(status.url)')"
for _ in 1 2 3 4 5 6; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$URL/api/auth/status" || true)"
  [[ "$code" == "200" ]] && break
  sleep 10
done
[[ "$code" == "200" ]] || { echo "Console deployed but $URL/api/auth/status returned HTTP $code" >&2; exit 1; }

log "5/5 done"
echo "$URL"

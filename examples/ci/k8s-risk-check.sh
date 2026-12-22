#!/usr/bin/env sh
# CI check for the Deployment Risk Intelligence Platform.
# Fails (non-zero exit) on verdict BLOCK, NOT_EVALUATED (by default),
# authentication error, API error, invalid JSON, or timeout.
#
# Usage:
#   K8S_RISK_URL=http://127.0.0.1:3000 \
#   K8S_RISK_TEAM=team-a \
#   K8S_VERSION=1.32 \
#   K8S_RISK_TIMEOUT=15 \
#   FAIL_ON_NOT_EVALUATED=true \
#   ./examples/ci/k8s-risk-check.sh path/to/manifest.yaml
#
# Auth options when OIDC is enabled on the server:
#   - K8S_RISK_BEARER_TOKEN=<jwt>
#   - OR OIDC_TOKEN_URL + OIDC_CLIENT_ID + OIDC_CLIENT_SECRET (client_credentials grant)
#   - OR K8S_RISK_COOKIE="JSESSIONID=..."

set -eu

MANIFEST="${1:-}"
if [ -z "$MANIFEST" ] || [ ! -f "$MANIFEST" ]; then
  echo "Usage: $0 <manifest.yaml>" >&2
  exit 2
fi

API_URL="${K8S_RISK_URL:-http://127.0.0.1:3000}"
TEAM="${K8S_RISK_TEAM:-}"
K8S_VERSION="${K8S_VERSION:-1.32}"
TIMEOUT="${K8S_RISK_TIMEOUT:-15}"
FAIL_ON_NOT_EVALUATED="${FAIL_ON_NOT_EVALUATED:-true}"
NAME="${K8S_RISK_NAME:-$(basename "$MANIFEST")}"
BEARER="${K8S_RISK_BEARER_TOKEN:-}"

COOKIE_JAR="$(mktemp)"
RESP_FILE="$(mktemp)"
trap 'rm -f "$COOKIE_JAR" "$RESP_FILE"' EXIT

# Probe /api/auth/me to get CSRF cookie and detect whether OIDC is required.
if ! ME_JSON="$(curl -sS --fail --max-time "$TIMEOUT" -c "$COOKIE_JAR" "${API_URL}/api/auth/me")"; then
  echo "ERROR: failed to reach ${API_URL}/api/auth/me (timeout or API error)" >&2
  exit 3
fi

OIDC_ENABLED="$(printf '%s' "$ME_JSON" | python3 -c "import sys,json; print('true' if json.load(sys.stdin).get('oidcEnabled') else 'false')")"
XSRF="$(awk '/XSRF-TOKEN/ {print $7}' "$COOKIE_JAR" | tail -n 1)"

if [ -z "$BEARER" ] && [ -n "${OIDC_TOKEN_URL:-}" ] && [ -n "${OIDC_CLIENT_ID:-}" ] && [ -n "${OIDC_CLIENT_SECRET:-}" ]; then
  if ! TOKEN_RESP="$(curl -sS --fail --max-time "$TIMEOUT" -X POST "${OIDC_TOKEN_URL}" \
    -d "grant_type=client_credentials" \
    --data-urlencode "client_id=${OIDC_CLIENT_ID}" \
    --data-urlencode "client_secret=${OIDC_CLIENT_SECRET}")"; then
    echo "ERROR: failed to obtain OIDC access token from OIDC_TOKEN_URL" >&2
    exit 4
  fi
  BEARER="$(printf '%s' "$TOKEN_RESP" | python3 -c "import sys,json; tok=json.load(sys.stdin).get('access_token',''); print(tok)")"
  if [ -z "$BEARER" ]; then
    echo "ERROR: OIDC token response missing access_token" >&2
    exit 4
  fi
fi

if [ "$OIDC_ENABLED" = "true" ] && [ -z "$BEARER" ] && [ -z "${K8S_RISK_COOKIE:-}" ]; then
  echo "ERROR: OIDC is enabled on ${API_URL}. Set K8S_RISK_BEARER_TOKEN, OIDC_TOKEN_URL+OIDC_CLIENT_ID+OIDC_CLIENT_SECRET, or K8S_RISK_COOKIE." >&2
  exit 4
fi

PAYLOAD="$(python3 - "$NAME" "$K8S_VERSION" "$TEAM" "$MANIFEST" <<'PY'
import json, sys
name, k8s_version, team, path = sys.argv[1:5]
with open(path, "r", encoding="utf-8") as f:
    yaml_text = f.read()
body = {"name": name, "k8sVersion": k8s_version, "yaml": yaml_text}
if team:
    body["team"] = team
print(json.dumps(body))
PY
)"

AUTH_ARGS=""
if [ -n "$BEARER" ]; then
  AUTH_ARGS="Authorization: Bearer ${BEARER}"
fi

if [ -n "$BEARER" ]; then
  HTTP_CODE="$(curl -sS --max-time "$TIMEOUT" \
    -H "Content-Type: application/json" \
    -H "$AUTH_ARGS" \
    -o "$RESP_FILE" -w "%{http_code}" \
    -X POST "${API_URL}/api/analyses" \
    --data-binary "$PAYLOAD")" || {
      echo "ERROR: analysis request timed out or failed to connect" >&2
      exit 3
    }
elif [ -n "${K8S_RISK_COOKIE:-}" ]; then
  HTTP_CODE="$(curl -sS --max-time "$TIMEOUT" \
    -H "Content-Type: application/json" \
    -H "Cookie: ${K8S_RISK_COOKIE}" \
    ${XSRF:+-H "X-XSRF-TOKEN: $XSRF"} \
    -o "$RESP_FILE" -w "%{http_code}" \
    -X POST "${API_URL}/api/analyses" \
    --data-binary "$PAYLOAD")" || {
      echo "ERROR: analysis request timed out or failed to connect" >&2
      exit 3
    }
else
  HTTP_CODE="$(curl -sS --max-time "$TIMEOUT" -b "$COOKIE_JAR" \
    -H "Content-Type: application/json" \
    ${XSRF:+-H "X-XSRF-TOKEN: $XSRF"} \
    -o "$RESP_FILE" -w "%{http_code}" \
    -X POST "${API_URL}/api/analyses" \
    --data-binary "$PAYLOAD")" || {
      echo "ERROR: analysis request timed out or failed to connect" >&2
      exit 3
    }
fi

if [ "$HTTP_CODE" -lt 200 ] || [ "$HTTP_CODE" -ge 300 ]; then
  echo "ERROR: API returned HTTP ${HTTP_CODE}" >&2
  exit 4
fi

VERDICT="$(python3 - "$RESP_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception as exc:
    print(f"INVALID_JSON:{exc}", file=sys.stderr)
    sys.exit(5)
verdict = data.get("verdict")
if not isinstance(verdict, str):
    print("INVALID_RESPONSE:missing verdict", file=sys.stderr)
    sys.exit(5)
print(f"Analysis {data.get('id')} verdict={verdict} score={data.get('score')} k8s={data.get('k8sVersion')}", file=sys.stderr)
print(verdict)
PY
)"

case "$VERDICT" in
  BLOCK)
    echo "FAIL: deployment verdict is BLOCK" >&2
    exit 1
    ;;
  NOT_EVALUATED)
    if [ "$FAIL_ON_NOT_EVALUATED" = "true" ]; then
      echo "FAIL: deployment verdict is NOT_EVALUATED (FAIL_ON_NOT_EVALUATED=true)" >&2
      exit 1
    fi
    echo "WARN: some checks were Not evaluated" >&2
    exit 0
    ;;
  PASS|WARN)
    exit 0
    ;;
  *)
    echo "ERROR: unexpected verdict '${VERDICT}'" >&2
    exit 5
    ;;
esac

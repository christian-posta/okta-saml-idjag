#!/usr/bin/env bash
# Launch the ENTERPRISE agentgateway build with the crossAppAccess SAML config,
# deriving its environment from the demo's .env (single source of truth).
#
# This is run.sh pointed at agentgateway-enterprise instead of the local
# `saml-idjag` fork, using gateway-enterprise.yaml (which renames the fork's
# `tokenEndpointPath:` to the enterprise field name `path:`).
#
# Usage (from anywhere):  ./agentgateway/run-enterprise.sh
# Override the binary:    AGENTGATEWAY_BIN=/path/to/agentgateway ./agentgateway/run-enterprise.sh
# Override the config:    GATEWAY_CONFIG=agentgateway/gateway-enterprise-localkc.yaml ./agentgateway/run-enterprise.sh
# Config check only:      VALIDATE_ONLY=1 ./agentgateway/run-enterprise.sh
# Verbose leg tracing:    RUST_LOG=agentgateway=trace ./agentgateway/run-enterprise.sh
set -euo pipefail

# Which config to load. The -localkc variant dials Keycloak on localhost for
# leg 3 instead of looping back through the ngrok tunnel — use it on a slow or
# lossy link, where the ngrok edge drops the gateway's first TLS connection.
GATEWAY_CONFIG="${GATEWAY_CONFIG:-agentgateway/gateway-enterprise.yaml}"

cd "$(dirname "$0")/.."   # demo repo root, so ./saml/*.pem paths resolve

# The enterprise build. SAML ID-JAG landed in agentgateway-enterprise as commit
# 7376b4c7e ("id-jag: SAML support (#7603)"), so no fork is needed anymore.
AGENTGATEWAY_BIN="${AGENTGATEWAY_BIN:-$HOME/rust/agentgateway-enterprise/target/quick-release/agentgateway}"
if [[ ! -x "$AGENTGATEWAY_BIN" ]]; then
  echo "agentgateway binary not found at $AGENTGATEWAY_BIN" >&2
  echo "build it:" >&2
  echo "  cd ~/rust/agentgateway-enterprise" >&2
  echo "  CARGO_NET_GIT_FETCH_WITH_CLI=true cargo build --profile quick-release --bin agentgateway" >&2
  exit 1
fi

# Pull single-line KEY=VALUE entries out of .env (multi-line values like the
# SAML cert never match '^KEY=' on their continuation lines, so this is safe).
env_get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2- | tr -d '"' ; }

require() {
  local val
  val="$(env_get "$1")"
  [[ -n "$val" ]] || { echo ".env is missing $1" >&2; exit 1; }
  printf '%s' "$val"
}

# Okta (legs 1+2)
OKTA_ORG_URL="$(require OKTA_ORG_URL)"
export OKTA_DOMAIN="${OKTA_ORG_URL#http://}"; OKTA_DOMAIN="${OKTA_DOMAIN#https://}"; OKTA_DOMAIN="${OKTA_DOMAIN%/}"
export OKTA_XAA_CLIENT_ID="$(require OKTA_XAA_CLIENT_ID)"
export OKTA_XAA_PRIVATE_KEY_FILE="$(require OKTA_XAA_PRIVATE_KEY_FILE)"
export OKTA_XAA_KID="$(require OKTA_XAA_KID)"

# Keycloak (leg 3)
KEYCLOAK_TOKEN_URL="$(require KEYCLOAK_TOKEN_URL)"
kc_no_scheme="${KEYCLOAK_TOKEN_URL#https://}"
export KEYCLOAK_HOST="${kc_no_scheme%%/*}"
export KEYCLOAK_TOKEN_PATH="/${kc_no_scheme#*/}"
export KEYCLOAK_CLIENT_ID="$(require KEYCLOAK_CLIENT_ID)"
export KEYCLOAK_CLIENT_SECRET="$(require KEYCLOAK_CLIENT_SECRET)"
export RESOURCE_AS_ISSUER="$(require RESOURCE_AS_ISSUER)"

# Downstream resource (host only; the app calls the gateway with the path)
RESOURCE_URL="$(require RESOURCE_URL)"
res_no_scheme="${RESOURCE_URL#https://}"
export RESOURCE_HOST="${res_no_scheme%%/*}"

if [[ -n "${VALIDATE_ONLY:-}" ]]; then
  echo "validating $GATEWAY_CONFIG (no ports bound)"
  exec "$AGENTGATEWAY_BIN" -f "$GATEWAY_CONFIG" --validate-only
fi

echo "agentgateway(enterprise) :3141 -> okta=$OKTA_DOMAIN kc=$KEYCLOAK_HOST resource=$RESOURCE_HOST"
echo "  config: $GATEWAY_CONFIG"
exec "$AGENTGATEWAY_BIN" -f "$GATEWAY_CONFIG"

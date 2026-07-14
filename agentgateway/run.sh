#!/usr/bin/env bash
# Launch agentgateway with the crossAppAccess SAML config, deriving its
# environment from the demo's .env (single source of truth).
#
# Usage (from anywhere):  ./agentgateway/run.sh
# Override the binary:    AGENTGATEWAY_BIN=/path/to/agentgateway ./agentgateway/run.sh
set -euo pipefail

cd "$(dirname "$0")/.."   # demo repo root, so ./saml/*.pem paths resolve

# Using a fork build of the SAML support for right now. The SAML support will likley 
# be on Enterprise builds (as of now, may change)
AGENTGATEWAY_BIN="${AGENTGATEWAY_BIN:-$HOME/rust/agentgateway-idjag/target/release/agentgateway}"
if [[ ! -x "$AGENTGATEWAY_BIN" ]]; then
  echo "agentgateway binary not found at $AGENTGATEWAY_BIN" >&2
  echo "build it:  cd ~/rust/agentgateway-idjag && cargo build --release --bin agentgateway" >&2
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

echo "agentgateway :3141 -> okta=$OKTA_DOMAIN kc=$KEYCLOAK_HOST resource=$RESOURCE_HOST"
exec "$AGENTGATEWAY_BIN" -f agentgateway/gateway.yaml

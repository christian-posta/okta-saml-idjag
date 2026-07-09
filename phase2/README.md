# Phase 2 — Keycloak consumes the ID-JAG

Keycloak acts as the **resource authorization server**. It receives the ID-JAG
from Phase 1 via the **JWT Authorization Grant** (RFC 7523 `jwt-bearer`, GA in
Keycloak 26.6 — exactly the ID-JAG second leg), mints its own access token, and
we call a downstream "MCP tool" (an echo endpoint) with that token.

```
Flask app (Phase 1)                     Keycloak realm: idjag-resource
  local-minted ID-JAG  ──jwt-bearer──▶  jwt-authorization-grant IdP "local-idjag"
   iss=http://localhost:4141             trusts iss + JWKS (host.docker.internal:4141)
   aud=<realm issuer>                     validates sig, aud, resolves user by
   sub=idjag-demo-user                    federated identity (local-idjag, sub)
                          ◀──access_token──  mints Keycloak access token
  GET <RESOURCE_URL>  ──Bearer <access_token>──▶  resource echoes it back
```

## What Keycloak validates (from Keycloak `main` source)
- `iss` selects the IdP (`JWTAuthorizationGrantType.process`) — must equal the IdP `issuer`.
- Signature via the IdP `jwksUrl` (`validateSignature=true`).
- `aud` ∈ `{realm issuer, token endpoint}` (`getAllowedAudienceForJWTGrant`).
- Calling client is **confidential** with `oauth2.jwt.authorization.grant.enabled=true`
  and lists the IdP in `oauth2.jwt.authorization.grant.idp`.
- **User must pre-exist**, linked by federated identity `(idp alias, sub)` — else `User not found`.

All of this is baked into [`keycloak/idjag-resource-realm.json`](keycloak/idjag-resource-realm.json).

## Run

```bash
# 1. Start Keycloak (imports the realm, enables the jwt-authorization-grant feature)
docker compose -f phase2/docker-compose.yaml up -d
# wait until ready:
curl -sf http://localhost:8080/realms/idjag-resource/.well-known/openid-configuration >/dev/null && echo ready

# 2. Run the Flask app so Keycloak can fetch the JWKS at host.docker.internal:4141
flask --app app.server run --port 4141
```

Then in the browser: **Login → Get ID-JAG → "Exchange at Keycloak → call resource"**.
Dashboard panels 4 and 5 show the Keycloak exchange and the resource response.

Admin console: http://localhost:8080/admin (admin / admin).

## Config (in the project `.env`)
| Var | Value | Why |
|-----|-------|-----|
| `XAA_MODE` | `local` | mint the ID-JAG locally (Phase 1) |
| `RESOURCE_AS_ISSUER` | `http://localhost:8080/realms/idjag-resource` | ID-JAG `aud` = the Keycloak realm issuer |
| `LOCAL_ISSUER` | `http://localhost:4141` | ID-JAG `iss` = the IdP `issuer` in the realm |
| `LOCAL_SUB` | `idjag-demo-user` | matches the pre-provisioned KC user's federated id |
| `KEYCLOAK_CLIENT_ID` / `_SECRET` | `idjag-demo-client` / `idjag-demo-secret` | client auth for the exchange |
| `RESOURCE_URL` | echo endpoint | the "MCP tool" stand-in the token is used against |

> **Resource note:** the intended stand-in is `https://httpbin.org/bearer`, but
> httpbin.org was returning 503 during testing, so the default is set to
> `https://postman-echo.com/get` (also echoes the `Authorization` header). Flip
> `RESOURCE_URL` back to httpbin when it's healthy.

## Notes / follow-ups
- `sub` is a stable demo value (`LOCAL_SUB`) so Keycloak always resolves the same
  pre-provisioned user; the **real SAML identity still rides in the ID-JAG `sub_id`**.
  Mapping the real per-user `sub` to a Keycloak user (JIT provisioning or one user
  per tester) is a natural next step.
- Keycloak issues no refresh token for this grant (by design).
- Teardown: `docker compose -f phase2/docker-compose.yaml down`.

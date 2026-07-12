# Keycloak setup: the ID-JAG resource authorization server

Keycloak is the **resource AS**. It receives the ID-JAG via the **JWT
Authorization Grant** (RFC 7523 `jwt-bearer`, GA in Keycloak 26.6 — the grant
that consumes an ID-JAG), validates it against Okta, and mints its own access
token. It must be reachable at a **public https issuer** so Okta can register it
as the resource and validate its RFC 8414 metadata — we use **ngrok**.

> Substitute your ngrok domain (`ceposta-keycloak.ngrok.io`), your Okta org
> (`integrator-8312080.okta.com`), and the user's Okta `sub` (`00u1504qv9fI0ne7m698`).

---

## 1. Expose Keycloak publicly (ngrok)

Okta must reach the Keycloak realm issuer over https. With a reserved ngrok
domain:

```bash
ngrok http --url=ceposta-keycloak.ngrok.io 8080
```

Leave it running. (A reserved domain is important so the issuer URL is stable —
if it changes you must re-register the Okta Resource app.)

> ⚠️ This exposes your demo Keycloak (admin/admin) to the internet. Fine for a
> short session; don't leave it up.

---

## 2. Run Keycloak (`docker-compose.yaml`)

Keycloak 26.6 with the `jwt-authorization-grant` feature, told to advertise the
**ngrok issuer** (so tokens/discovery use https, not `localhost`):

```yaml
services:
  keycloak:
    image: quay.io/keycloak/keycloak:26.6
    command: [start-dev, --import-realm, --features=jwt-authorization-grant]
    environment:
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin
      KC_HOSTNAME: https://ceposta-keycloak.ngrok.io   # advertise the ngrok issuer
      KC_HOSTNAME_STRICT: "false"
      KC_PROXY_HEADERS: xforwarded
    ports: ["8080:8080"]
    volumes: ["./keycloak:/opt/keycloak/data/import:ro"]
```

```bash
docker compose up -d
# verify the issuer is the https ngrok URL:
curl -s https://ceposta-keycloak.ngrok.io/realms/idjag-resource/.well-known/openid-configuration \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['issuer'])"
# -> https://ceposta-keycloak.ngrok.io/realms/idjag-resource
```

> Re-importing after editing the realm JSON: `start-dev` keeps an ephemeral H2 DB
> inside the container, and `--import-realm` only imports when the realm is absent.
> To pick up realm edits, recreate the container:
> `docker compose up -d --force-recreate`.

---

## 3. The realm (`keycloak/idjag-resource-realm.json`)

Three things make it work: a **jwt-authorization-grant IdP trusting Okta**, a
**confidential client** allowed to use that grant, and a **user linked by the
Okta `sub`**.

### 3a. Identity Provider — trust Okta
```jsonc
{
  "alias": "okta-idjag",
  "providerId": "jwt-authorization-grant",
  "enabled": true, "trustEmail": true, "storeToken": false,
  "config": {
    "issuer": "https://integrator-8312080.okta.com",              // = ID-JAG `iss`
    "jwksUrl": "https://integrator-8312080.okta.com/oauth2/v1/keys", // Okta org JWKS
    "useJwksUrl": "true",
    "validateSignature": "true",
    "jwtAuthorizationGrantEnabled": "true"
  }
}
```
Keycloak selects the IdP by matching the ID-JAG's `iss`, then verifies the
signature against `jwksUrl`. (The Okta org JWKS contains the `kid` that signs the
ID-JAG — verify with `curl https://<org>/oauth2/v1/keys`.)

*(This repo also keeps a second `local-idjag` IdP pointing at the app's local
JWKS, so `XAA_MODE=local` still works for a no-Okta demo.)*

### 3b. Client — the one that presents the ID-JAG
```jsonc
{
  "clientId": "idjag-demo-client",
  "secret": "idjag-demo-secret",
  "publicClient": false,
  "standardFlowEnabled": false,
  "serviceAccountsEnabled": true,
  "attributes": {
    "oauth2.jwt.authorization.grant.enabled": "true",
    "oauth2.jwt.authorization.grant.idp": "local-idjag##okta-idjag"
  }
}
```
- `client_id` **must equal** the ID-JAG's `client_id` claim (the "Client ID at
  resource" you set on the Okta agent connection).
- `oauth2.jwt.authorization.grant.idp` lists the **allowed IdPs**; multiple values
  are joined with **`##`** (Keycloak's `CFG_DELIMITER`), **not** commas. A comma
  gives `invalid_grant: Identity Provider is not allowed for the client`.

### 3c. User — resolved by the Okta `sub`
Keycloak resolves the user by **federated identity `(idp alias, sub)`** and throws
`User not found` if absent. The ID-JAG's `sub` is the Okta user id, so:
```jsonc
{
  "username": "mcpuser",
  "email": "mcpuser@example.org",
  "emailVerified": true,
  "federatedIdentities": [
    { "identityProvider": "okta-idjag",
      "userId": "00u1504qv9fI0ne7m698",   // = ID-JAG `sub`
      "userName": "mcpuser" }
  ]
}
```
> In production you wouldn't hardcode one `sub`. Provision users into the resource's
> directory out-of-band (e.g. SCIM from Okta for lifecycle), and resolve the ID-JAG to
> a local user either by a federated-identity link keyed on the Okta `sub`, or by
> matching a stable claim like `email` (the ID-JAG carries it). Note: this grant is
> non-interactive, so Keycloak's first-broker-login JIT flow does not run — the user
> must already exist.

---

## 4. Redeem the ID-JAG (RFC 7523 jwt-bearer)

```bash
curl -s https://ceposta-keycloak.ngrok.io/realms/idjag-resource/protocol/openid-connect/token \
  -u "idjag-demo-client:idjag-demo-secret" \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d assertion="$ID_JAG"
# -> { "access_token": "...", "token_type": "Bearer", "expires_in": 300, ... }
```

Keycloak: matches `iss`→`okta-idjag`, verifies signature via Okta JWKS, checks
`aud` == the realm issuer, checks the ID-JAG `client_id` == the authenticating
client (`idjag-demo-client`), resolves the user by `(okta-idjag, sub)`, and issues
its own access token. The app (`app/keycloak.py`) then calls the downstream
resource (`RESOURCE_URL`) with that Bearer token.

---

## 5. Gotchas

- **`KC_HOSTNAME` = the https ngrok URL.** Without it Keycloak advertises
  `http://…` (ngrok terminates TLS and forwards plain HTTP), and Okta won't accept
  an `http` audience / RFC 8414 metadata.
- **Multi-IdP client attribute uses `##`**, not commas.
- **Pre-provision the user** with a federated identity whose `userId` = the ID-JAG
  `sub`, or you get `User not found`.
- Keycloak 26.6's `jwt-authorization-grant` accepts the `typ: oauth-id-jag+jwt`
  header as-is (26.7 adds a dedicated `id-jag` feature).
- The ID-JAG lives **300s** — redeem promptly.

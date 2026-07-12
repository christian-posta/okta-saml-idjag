# Okta setup: SAML → ID-JAG (Cross App Access) from scratch


This guide onfigures Okta so a SAML-authenticated user can be exchanged for an **ID-JAG**
(`draft-ietf-oauth-identity-assertion-authz-grant`). Every step here was verified
working on a **free Okta Integrator org** (July 2026); where the public/Okta docs
are silent, these are the exact clicks and values that worked.

> Substitute your own values for: the org (`integrator-8312080.okta.com`), the
> resource issuer (`https://ceposta-keycloak.ngrok.io/realms/idjag-resource`), and
> IDs like the agent `client_id` and the user's Okta `sub`.

> **Screenshots:** placeholders below read `![…](screenshots/xxx.png)`. Drop the
> matching screenshots in `docs/screenshots/` (you already have most of them).

---

## 0. The objects and how they link

Okta needs **three objects** plus **one local key**. This linkage is the whole
trick — get it wrong and you get `actor_token missing` or `invalid_target`.

```
                         ┌─────────────────────────────┐
  user logs in ─SAML SSO▶│ SAML app  (requesting app)  │
                         │  "idjagsamldemo"            │
                         └──────────────┬──────────────┘
                                        │ Delegation: "User sign-on" caller
                                        ▼
                         ┌─────────────────────────────┐    Credentials: your
                         │ AI Agent  "test-id jag-agent"│◀── public JWK (RS256)
                         │  = the OAuth client that     │    → agent client_id
                         │    calls /oauth2/v1/token    │      (wlp…)
                         └──────────────┬──────────────┘
                                        │ Resource connection (Application)
                                        ▼
                         ┌─────────────────────────────┐
                         │ Resource app (OIDC)          │  Resource Server tab:
                         │  "idjag-oidc-token-exchange" │  Enable XAA + Issuer URL
                         │  Issuer = Keycloak realm     │  → becomes the ID-JAG `aud`
                         └─────────────────────────────┘
```

| Okta object | Role | Key fields |
|---|---|---|
| **SAML app** | the app the user signs into (SSO). Its assertion is the subject of leg 1. | ACS, Audience, NameID=email |
| **AI Agent** | the **OAuth client** that authenticates the token exchange (via `private_key_jwt`). **Not** a normal OIDC app. | Credentials (your public key), Delegation (→ SAML app), Resource connection (→ resource app) |
| **Resource app** (OIDC) | defines the resource being accessed; its **Resource Server** issuer URL becomes the ID-JAG **`aud`**. | Resource Server tab: Enable XAA + Issuer URL |
| **local RSA keypair** | signs the agent's `client_assertion`. Public half registered on the agent's Credentials. | `kid=okta-xaa-1` |

**Prerequisite:** the resource issuer must be a **real, reachable, distinct
authorization server** (not Okta's org AS). We use Keycloak exposed via ngrok —
set that up **first** (see [keycloak-setup.md](keycloak-setup.md)), because Okta
validates the issuer's RFC 8414 metadata when you save the Resource app.

If you want to use a Keycloak that you control, and can expose on the internet, 
or otherwise expose it so Okta can reach it (ie, maybe you publish the discovery
and jwks information in S3 or something), then you can do that also. 

---

## 1. Generate the agent signing key (local)

The AI Agent authenticates to Okta's token endpoint with `private_key_jwt`. You
hold the private key; Okta holds the public key.

```bash
# from the repo root, with the venv active
python3 - <<'PY'
import base64, json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
kid = "okta-xaa-1"
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
Path("saml").mkdir(exist_ok=True)
Path("saml/okta_xaa_private_key.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
b64u = lambda n: base64.urlsafe_b64encode(n.to_bytes((n.bit_length()+7)//8,"big")).decode().rstrip("=")
n = key.public_key().public_numbers()
jwk = {"kty":"RSA","use":"sig","alg":"RS256","kid":kid,"n":b64u(n.n),"e":b64u(n.e)}
Path("saml/okta_xaa_public.jwk.json").write_text(json.dumps(jwk, indent=2))
print(json.dumps(jwk, indent=2))
PY
```

This is exactly what the app uses (`app/localjag.py` has the same routine). Keep
`saml/okta_xaa_private_key.pem` local (git-ignored); you'll paste
`saml/okta_xaa_public.jwk.json` into the agent in step 3.

---

## 2. SAML app — the requesting / SSO app

**Applications → Create App Integration → SAML 2.0.**

| Field | Value |
|---|---|
| Single sign-on URL (ACS) | `http://localhost:4141/saml/acs` |
| Audience URI (SP Entity ID) | `http://localhost:4141/saml/metadata` |
| Name ID format | **EmailAddress** |
| Application username | **Email** |

Finish, then:
- **Assignments** → assign your test user (this becomes the SAML NameID, e.g. `mcpuser@example.org`).
- **Sign On → SAML Signing Certificates / View setup instructions** → copy into the app's `.env`:
  - Identity Provider Single Sign-On URL → `OKTA_SAML_SSO_URL`
  - Identity Provider Issuer (e.g. `http://www.okta.com/exk1504jzfaqQpAnn698`) → `OKTA_SAML_IDP_ISSUER`
  - X.509 Certificate → `OKTA_SAML_IDP_X509_CERT`

Confirm SSO works before continuing: run the app, click **Login**, land on the dashboard.

---

## 3. AI Agent — the OAuth client that performs the exchange

**Directory → AI Agents → Create (manually register an agent).** Name it
`test-id jag-agent`. Work down its checklist:

![AI Agent detail / checklist](screenshots/okta-ai-agent-overview.png)

1. **Profile** (required) — name + description.
2. **Owners** (required) — assign an owner (yourself).
3. **Credentials** — *"Unique identifier used to verify this agent's identity as
   an OAuth client."* Add a public key and **paste `saml/okta_xaa_public.jwk.json`**
   (`kid=okta-xaa-1`). Saving this makes the agent an OAuth client and yields its
   **`client_id`** (looks like `wlp154iz5g2lP3mDB698`). **Copy that client_id** →
   it's `OKTA_XAA_CLIENT_ID` in `.env`.
   ![Agent Credentials](screenshots/okta-ai-agent-credentials.png)
4. **Delegations** — *"who or what can call this agent."* Choose **User sign-on**
   (a user authenticates through an app; the agent acts on their behalf) →
   **+ Add caller** → select your **SAML app** (`idjagsamldemo`). This is the
   "SAML app linked for SSO to the AI Agent."
   ![Agent Delegations](screenshots/okta-ai-agent-delegations.png)
5. **Resource connections** — do this in step 5 (needs the Resource app first).
6. **Activate** the agent: **Actions → Activate** (it starts `STAGED`; a staged
   agent won't work).

---

## 4. Resource app — defines the audience

The ID-JAG `audience` must be a **distinct resource AS issuer** (RFC 8414),
reachable by Okta. We represent it with an OIDC app whose **Resource Server** tab
carries the Keycloak realm issuer.

1. **Applications → Create App Integration → OIDC → (any type; we don't log in
   with it).** Name it `idjag-oidc-token-exchange`.
2. Open it → **Resource Server** tab → **Enable XAA**, and set **Issuer URL** to
   your Keycloak realm issuer:
   `https://ceposta-keycloak.ngrok.io/realms/idjag-resource`
   Okta validates this by fetching `<issuer>/.well-known/openid-configuration`, so
   Keycloak + ngrok must be up first.
   ![Resource app Resource Server tab](screenshots/okta-resource-app-resource-server.png)

> ⚠️ **This is the value that broke us for a long time.** The `audience` cannot be
> Okta's own org AS (`…/oauth2/v1`) in any form — Okta rejects `invalid_target:
> must include a valid audience of the authorization server`. It must be a *different
> trust domain's* AS issuer (per the spec §4.5). Hence a real, reachable Keycloak.

---

## 5. Link the agent to the resource

Back on the **AI Agent → Resource connections → Add resource connection**:

- Resource type: **Application**
- **Connect to: Applications** (an app already in your org) — **not** "Custom
  resource server" (that path uses Directory → Resource Servers and does *not*
  produce a valid audience here).
- **Application instance:** `idjag-oidc-token-exchange`
- **Client ID at resource:** `idjag-demo-client` — the OAuth client the agent
  presents *at Keycloak*; becomes the ID-JAG **`client_id`** claim. Must match a
  real client in the Keycloak realm.
- **AI agent scopes:** Scope condition **Allow all** (`*`).
- **Add.**
  ![Resource connection → Application](screenshots/okta-ai-agent-resource-connection.png)

Confirm the connection shows **ACTIVE**, and the agent's checklist is all ✓, and
the agent is **Activated**.

---

## 6. The token exchange (what the app sends)

All calls go to the **org authorization server** token endpoint:
`https://integrator-8312080.okta.com/oauth2/v1/token`, authenticated as the
**AI Agent** with **`private_key_jwt`** (`client_assertion` signed by
`okta-xaa-1`, `iss`=`sub`=agent `client_id`, `aud`=the token endpoint).

**Leg 1 — SAML assertion → refresh token**
```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:refresh_token
subject_token_type=urn:ietf:params:oauth:token-type:saml2
subject_token=<the SAML Assertion, STANDARD base64 (not base64url)>
scope=openid offline_access email
client_id=<agent client_id>
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<private_key_jwt>
```
→ `{ "issued_token_type": "...:refresh_token", "access_token": "<refresh token>", "token_type": "N_A", ... }`

**Leg 2 — refresh token → ID-JAG**
```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:id-jag
subject_token_type=urn:ietf:params:oauth:token-type:refresh_token
subject_token=<the refresh token from leg 1>
audience=https://ceposta-keycloak.ngrok.io/realms/idjag-resource
scope=demo:read demo:write
client_id=<agent client_id>
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<private_key_jwt>
```
→ `{ "issued_token_type": "...:id-jag", "access_token": "<ID-JAG JWT>", "token_type": "N_A", "expires_in": 300 }`

**Do NOT send a `resource` parameter** — Okta rejects it here
(`'resource' is invalid or not supported`).

This is implemented in `app/xaa.py` (`XAA_MODE=two_leg`,
`SAML_TO_REFRESH_GRANT=token_exchange`, `XAA_CLIENT_AUTH=private_key_jwt`,
`ASSERTION_B64URL=0`).

---

## 7. The resulting ID-JAG (real example)

```jsonc
// header
{ "alg": "RS256", "kid": "h3kes2Cz…", "typ": "oauth-id-jag+jwt" }
// claims
{
  "iss": "https://integrator-8312080.okta.com",                 // your Okta org
  "aud": "https://ceposta-keycloak.ngrok.io/realms/idjag-resource", // resource app issuer
  "client_id": "idjag-demo-client",                              // "Client ID at resource"
  "sub": "00u1504qv9fI0ne7m698",                                 // Okta user id
  "email": "mcpuser@example.org",                                // the SAML user
  "sub_profile": "user",
  "act": { "sub": "wlp154iz5g2lP3mDB698", "sub_profile": "ai_agent" }, // the agent
  "scope": "demo:read demo:write",
  "jti": "IDAAG.…", "iat": …, "exp": …                           // 300s lifetime
}
```

**No `sub_id`:** the `saml-nameid` `sub_id` block is emitted **only when the
resource app is a SAML app**. Ours is OIDC, so identity is conveyed via `sub` +
`email`. That's expected, not an error.

---

## 8. Gotchas that cost us the most time

- The requesting **client is the AI Agent**, authenticated with **`private_key_jwt`**
  (public key on the agent's Credentials). A normal OIDC app (Web/API-Services)
  hits `actor_token missing` — Okta routes it into On-Behalf-Of, not the
  identity-assertion flow. App type does **not** change that; the **AI-Agent
  registration + delegation + resource connection** is what routes it correctly.
- **`audience` = a distinct, reachable resource AS issuer** (RFC 8414). Never
  Okta's own org AS. This is why Keycloak must be publicly reachable (ngrok).
- **No `resource` param** to Okta.
- **SAML assertion is standard base64** (not base64url) as the `subject_token`.
- The flow is **two legs**: SAML→refresh, then refresh→ID-JAG. Okta accepts a SAML
  assertion (soon ID tokens) as the *first* input token only; the ID-JAG's subject
  is the **refresh token**.
- The ID-JAG lifetime is **300s** — exchange it at the resource promptly.

See [okta-idjag-findings.md](okta-idjag-findings.md) for the full trail of what we
ruled out and why.

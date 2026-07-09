# okta-saml-idjag

A working demo of the **MCP Enterprise Managed Auth** pattern using **ID-JAG**
([draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)):
a user signs in with **SAML (Okta)**, the app turns that identity into an
**ID-JAG**, exchanges the ID-JAG at **Keycloak** for an access token, and calls a
protected resource with it — the whole enterprise-managed cross-app access flow,
end to end, on a laptop.

## The flow

```
Browser ──login──▶ Okta (SAML SSO) ──signed assertion──▶ Flask app
                                                            │  capture assertion
                                                            ▼
                                                      obtain ID-JAG
                                              (typ=oauth-id-jag+jwt, sub_id=saml-nameid)
                                                            │  grant_type=jwt-bearer
                                                            ▼
                                            Keycloak (JWT Authorization Grant, RFC 7523)
                                              validates iss→JWKS→sig, aud, resolves user
                                                            │  access_token
                                                            ▼
                                              call protected resource with Bearer token
```

The dashboard shows every hop: the SAML identity, the ID-JAG request + decoded
token, the Keycloak exchange, and the resource response.

## Prerequisites
- An **Okta Integrator** org with a SAML app (walkthrough: **[docs/okta-saml-setup.md](docs/okta-saml-setup.md)**)
- **Docker** (runs Keycloak), **Python 3.11+**, and **xmlsec1** (for `python3-saml`)

## Setup

```bash
# 1. System dependency for python3-saml
brew install libxmlsec1 pkg-config libxml2

# 2. Python env
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. Configure Okta + fill in .env  (see docs/okta-saml-setup.md)
cp .env.example .env

# 4. Start Keycloak (imports the realm, enables the jwt-authorization-grant feature)
docker compose up -d
curl -sf http://localhost:8080/realms/idjag-resource/.well-known/openid-configuration >/dev/null && echo "keycloak ready"

# 5. Run the app  (Keycloak fetches its JWKS from the app at host.docker.internal:4141)
flask --app app.server run --port 4141
```

## Run the demo

Open `http://localhost:4141` and click through:

1. **Login** → authenticate at Okta → land on the dashboard.
2. **Get ID-JAG** → the app produces an ID-JAG from your SAML identity (Panel 2 = the
   request, Panel 3 = the decoded token: `typ=oauth-id-jag+jwt`, `aud`, `sub_id`).
3. **Exchange at Keycloak → call resource** → Keycloak validates the ID-JAG and issues
   an access token (Panel 4), which is used to call the resource (Panel 5).

## How each hop works

| Hop | Mechanism |
|-----|-----------|
| **SAML SSO** | `python3-saml` SP; validates Okta's signed assertion, preserves the raw assertion (`app/saml.py`) |
| **ID-JAG** | `app/xaa.py` — see `XAA_MODE` below |
| **Keycloak** | RFC 7523 **JWT Authorization Grant** (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<ID-JAG>`), GA in Keycloak 26.6 (`app/keycloak.py`) |
| **Resource** | the access token is sent as a `Bearer` to an echo endpoint (MCP-tool stand-in) |

### `XAA_MODE` — how the ID-JAG is obtained
- **`local`** (default) — mint a spec-correct ID-JAG signed by a local key; the real
  `sub_id` comes from your SAML login. A JWKS is served at `/.well-known/jwks.json` so
  Keycloak validates it exactly as it would a real issuer's.
- **`saml_direct`** / **`two_leg`** — the real Okta token exchange. Gated on Okta's
  SAML Cross-App-Access (XAA) beta federation being enabled on the org; until then the
  exchange returns an Okta error (shown in Panel 3) and `local` is used for the demo.

Keycloak trusts whichever issuer is configured in `keycloak/idjag-resource-realm.json`
(`local-idjag` IdP → `http://localhost:4141` + its JWKS). Point that at Okta once the
XAA beta is live and the same downstream flow works with a real Okta-minted ID-JAG.

## Configuration (`.env`)

| Var | Purpose |
|-----|---------|
| `OKTA_SAML_*`, `SP_*` | SAML SP ↔ Okta IdP trust (from the Okta app's Sign On tab) |
| `XAA_MODE` | `local` \| `saml_direct` \| `two_leg` |
| `RESOURCE_AS_ISSUER` | the ID-JAG `aud` — the Keycloak realm issuer (`http://localhost:8080/realms/idjag-resource`) |
| `LOCAL_ISSUER` / `LOCAL_SUB` / `LOCAL_CLIENT_ID` | claims for the local mint (must line up with the Keycloak realm) |
| `KEYCLOAK_CLIENT_ID` / `_SECRET` | client auth for the Keycloak exchange |
| `RESOURCE_URL` | the resource the access token is used against |
| `OKTA_XAA_*` | OAuth client used for the real Okta exchange |

## Layout

```
app/
  server.py      Flask routes: login → dashboard → Get ID-JAG → Exchange/call resource
  saml.py        SAML SP (AuthnRequest, ACS validation, assertion preservation)
  xaa.py         ID-JAG: local mint + real Okta token exchange
  localjag.py    local ID-JAG minter + JWKS
  keycloak.py    ID-JAG → Keycloak access token → resource call
  config.py      all env config + protocol constants
docker-compose.yaml            Keycloak 26.6 (jwt-authorization-grant)
keycloak/idjag-resource-realm.json   realm: jwt-authz-grant IdP, client, federated user
docs/okta-saml-setup.md        Okta SAML app + XAA configuration walkthrough
```

## Notes / caveats
- **Okta SAML-XAA is Early Access / closed beta.** The real `saml_direct`/`two_leg`
  exchange needs Okta to enable the SAML-app↔client federation on the org; `local` mode
  produces an equivalent ID-JAG so the rest of the flow is fully exercisable today.
- **`sub` is a stable demo value** (`LOCAL_SUB`) so Keycloak resolves the pre-provisioned
  user by federated identity; the real SAML identity still rides in `sub_id`. Per-user
  (JIT) provisioning is a natural next step.
- **`RESOURCE_URL`** defaults to `https://postman-echo.com/get` (echoes the `Authorization`
  header). The intended stand-in is `https://httpbin.org/bearer` — flip back when httpbin
  is healthy.
- Secrets (`subject_token`, `client_secret`, tokens) are redacted in the UI panels.
- Teardown: `docker compose down`.

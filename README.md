# Okta + Keycloak IDJAG demo using SAML Login

A **working, end-to-end** demo of cross-app access with Okta and Keycloak and
**ID-JAG** ([draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)):
a user signs in with **SAML (Okta)**, the app exchanges that identity for an
**ID-JAG** via an Okta **AI Agent / Cross App Access**, redeems the ID-JAG at
**Keycloak** (RFC 7523 JWT Authorization Grant) for an access token, and calls a
protected resource with it.

The Okta half (AI Agent + Cross App Access) is **beta and subject to change**;
the setup I used here is the exact, verified configuration that works. See
**[docs/okta-setup.md](docs/okta-setup.md)**.

## The flow

```
Browser ─login─▶ Okta (SAML SSO) ─signed assertion─▶ Flask app
                                                        │
   ┌────────────────────────────────────────────────────┘
   ▼  (authenticated as an Okta AI Agent, private_key_jwt)
 Okta org token endpoint
   1. SAML assertion  → refresh token   (token-exchange)
   2. refresh token   → ID-JAG          (token-exchange, aud = Keycloak realm)
   │
   ▼  grant_type=jwt-bearer, assertion=<ID-JAG>
 Keycloak (resource AS, via ngrok)  → access token
   │
   ▼  Authorization: Bearer <access token>
 protected resource (echo endpoint / MCP tool)
```

## Demo video

[![Watch the demo](https://img.youtube.com/vi/bwUbtXhUtDE/maxresdefault.jpg)](https://youtu.be/bwUbtXhUtDE)

The dashboard shows every hop: SAML identity, the ID-JAG request + decoded token,
the Keycloak exchange, and the resource response.

## Prerequisites
- An **Okta Integrator** org with **AI Agents / Cross App Access** available
  (Directory → AI Agents present).
- **Docker** — runs Keycloak (the resource authorization server).
- **ngrok with a reserved (stable) domain** — Keycloak runs locally, but Okta must
  reach its realm issuer over public **https** to validate it when you register the
  Okta Resource app. ngrok tunnels `localhost:8080` to a public https URL; a reserved
  domain keeps that URL stable (it's baked into both the Okta Resource app and
  Keycloak's `KC_HOSTNAME`).
- **Python 3.11+** — runs the Flask app.
- **xmlsec1** — native dependency of `python3-saml` (`brew install libxmlsec1`).

## Setup (order matters)

```bash
# 1. System dep for python3-saml + Python env
brew install libxmlsec1 pkg-config libxml2
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Keycloak + ngrok — the resource AS must be reachable BEFORE Okta setup
#    (Okta validates the resource issuer when you register the Resource app)
#    → follow docs/keycloak-setup.md   (ngrok, docker compose up -d)

# 3. Okta — SAML app, AI Agent, Resource app, and the token flow
#    → follow docs/okta-setup.md   (this is the hard part; step by step)

# 4. Configure the app
cp .env.example .env   # fill in the values from steps 2–3

# 5. Run
flask --app app.server run --port 4141   # open http://localhost:4141
```

Then: **Login** → **Get ID-JAG** → **Exchange at Keycloak → call resource**.

## `XAA_MODE` — real Okta vs. local
- **`two_leg`** (the real thing): SAML assertion → refresh token → ID-JAG, minted by
  Okta, authenticated as the AI Agent. Requires the full Okta setup.
- **`local`**: mint a spec-correct ID-JAG with a local key (no Okta AI Agent needed) —
  a quick, offline way to exercise the Keycloak→resource half. A JWKS is served at
  `/.well-known/jwks.json`; point Keycloak's `local-idjag` IdP at it.

## agentgateway mode

[agentgateway](https://github.com/agentgateway/agentgateway) Enterprise can run this whole
token dance *instead of the app*: its `backendAuth.crossAppAccess` policy accepts the base64
SAML assertion in a header and performs SAML→refresh-token→ID-JAG→access-token, then forwards
to the resource with the Bearer token attached (and caches it). Proved out with **standalone
agentgateway Enterprise** (a local binary + YAML config), not the Kubernetes/Helm deployment.

```bash
# 1. Start the gateway (derives its config from this repo's .env)
./agentgateway/run-enterprise.sh

# 2. In the dashboard, use "Call resource via agentgateway"
#    — one request; no xaa.py/keycloak.py exchanges in the app.
```

Full walkthrough (build, config, smoke tests, troubleshooting):
**[agentgateway/ENTERPRISE.md](agentgateway/ENTERPRISE.md)**. The config lives in
[`agentgateway/gateway-enterprise.yaml`](agentgateway/gateway-enterprise.yaml); the app-side
client is [`app/gateway.py`](app/gateway.py) (~30 lines: send the assertion header, show the
response).

## Documentation
- **[docs/okta-setup.md](docs/okta-setup.md)** — Okta from scratch: SAML app, AI Agent
  (Credentials / Delegations / Resource connections), Resource app, and the exact
  token-exchange requests. **Start here for the Okta half.**
- **[docs/keycloak-setup.md](docs/keycloak-setup.md)** — Keycloak as the resource AS:
  docker + ngrok, the realm (IdP trusting Okta, client, federated user), and redeeming
  the ID-JAG.
- **[docs/okta-idjag-findings.md](docs/okta-idjag-findings.md)** — troubleshooting: every
  error we hit and its root cause (handy, since Okta's docs don't cover this yet).

## Layout

```
app/
  server.py      Flask routes: login → dashboard → Get ID-JAG → Exchange/call resource
  saml.py        SAML SP (AuthnRequest, ACS validation, assertion preservation)
  xaa.py         ID-JAG: two-leg Okta token exchange (+ local mint) + debug probes
  keycloak.py    ID-JAG → Keycloak access token → resource call
  localjag.py    local ID-JAG minter + JWKS (XAA_MODE=local)
  config.py      all env config + protocol constants
docker-compose.yaml            Keycloak 26.6 (jwt-authorization-grant), KC_HOSTNAME=ngrok
keycloak/idjag-resource-realm.json   realm: jwt-authz-grant IdPs, client, federated users
docs/                          setup + troubleshooting guides
```

## Notes
- The requesting "client" is an **Okta AI Agent** authenticated with `private_key_jwt`
  (public key on the agent's Credentials) — not a normal OIDC app.
- The ID-JAG `aud` must be a **distinct, reachable resource AS issuer** (the Keycloak
  realm via ngrok), never Okta's own org AS.
- Secrets (`subject_token`, `client_assertion`, tokens) are redacted in the UI panels.
- Teardown: `docker compose down`; stop the ngrok tunnel.

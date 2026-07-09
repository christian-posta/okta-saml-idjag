# okta-saml-idjag — Phase 1

A sample app that implements the first half of the **MCP Enterprise Managed Auth /
Okta Cross App Access (XAA)** flow using **ID-JAG**
([draft-ietf-oauth-identity-assertion-authz-grant-04](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)):

1. Sign in with **Okta via SAML** (SP-initiated).
2. Land on a **dashboard**.
3. Click **Get ID-JAG** → the app exchanges the SAML identity at Okta's org token
   endpoint for an **ID-JAG** and **prints the decoded token** on screen.

Phase 2 (not built yet): present the ID-JAG to a Keycloak-protected resource via
`jwt-bearer` to get an access token and call an MCP tool.

## Flow

```
Browser ──Login──▶ /login ──SP AuthnRequest──▶ Okta (SAML SSO)
       ◀─signed SAMLResponse (POST)─ /saml/acs   [validate + keep raw assertion]
       ──▶ /dashboard  (Panel 1: identity)
       ──Get ID-JAG──▶ /xaa/id-jag ──token-exchange──▶ Okta /oauth2/v1/token
                                                        (SAML → refresh → ID-JAG)
       ◀── /dashboard  (Panel 2: request · Panel 3: decoded ID-JAG)
```

## Layout

| Path | Purpose |
|------|---------|
| `app/config.py` | all env config + the RFC 8693 / ID-JAG URN constants (the one place beta wire details live) |
| `app/saml.py` | python3-saml SP: AuthnRequest, ACS validation, **preserves the raw assertion** |
| `app/xaa.py` | ID-JAG exchange client — `two_leg` / `saml_direct`, captures request+response |
| `app/server.py` | Flask routes + the login→dashboard→button flow |
| `app/templates/` | `index.html` (login), `dashboard.html` (3 panels) |
| `docs/okta-saml-setup.md` | **Okta configuration walkthrough (real docs + links)** |

## Setup

### 1. System dependency (python3-saml needs xmlsec1)
```bash
brew install libxmlsec1 pkg-config libxml2
```

### 2. Python env
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Okta
Follow **[docs/okta-saml-setup.md](docs/okta-saml-setup.md)** to create the SAML app,
(optionally) enable XAA, and create the OAuth client. Then:
```bash
cp .env.example .env   # fill in the values from Okta
```

### 4. Run
```bash
flask --app app.server run --port 4141
# open http://localhost:4141
```

## Milestones
- **M1** SAML SSO works — dashboard Panel 1 shows NameID + attributes + assertion captured.
- **M2** XAA enabled on the SAML app (resource-AS issuer set). *(beta-gated)*
- **M3** `Get ID-JAG` returns an ID-JAG (Okta `saml_direct`/`two_leg`, or `local` mint).
- **M4** Decoded ID-JAG shows `typ=oauth-id-jag+jwt`, correct `aud`, and `sub_id.format=saml-nameid`.

## ID-JAG modes (`XAA_MODE`)
- `saml_direct` / `two_leg` — real Okta exchange (gated on the SAML-XAA beta federation).
- `local` — mint a spec-correct ID-JAG with a local key (real `sub_id` from your SAML login).
  Unblocks Phase 2 while the Okta connection is finalized; a JWKS is served at
  `/.well-known/jwks.json`.

## Phase 2 — Keycloak resource AS
Keycloak 26.6 consumes the ID-JAG via the **JWT Authorization Grant** (RFC 7523 `jwt-bearer`)
and issues an access token, which is used to call a downstream resource. See
**[phase2/README.md](phase2/README.md)**. Verified end-to-end with `XAA_MODE=local`.

## Notes
- Uses Okta's **org** authorization server (`/oauth2/v1/token`) — required for ID-JAG.
- SAML + XAA is Okta **Early Access / closed beta**; M2–M4 may require Okta enablement.
  M1 and the exchange code are fully exercisable regardless (errors surface in Panel 3).
- Secrets (`subject_token`, `client_secret`, tokens) are redacted in the UI panels.

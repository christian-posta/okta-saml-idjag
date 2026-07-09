# Okta setup: SAML app + Cross App Access (XAA) for the ID-JAG demo

This walks through configuring your **free Okta Integrator org** so the Phase 1
demo app (`http://localhost:4141`) can (a) sign a user in via SAML and (b) exchange
that identity for an **ID-JAG** at Okta's org authorization server.

> **Reality check (July 2026).** SAML + Cross App Access is **Early Access / closed
> beta**. Steps 1–2 (SAML SSO) work on any Integrator org today. Step 3 (Enable XAA)
> and the token exchange (Step 4) depend on your org having XAA enabled by Okta —
> the Claude Enterprise-Managed Auth beta is *"intended only for Okta customers who
> are approved participants in the Anthropic Enterprise-Managed Auth beta."* If the
> **Resource Server** tab or **Enable XAA** control isn't present, you're blocked at
> the Okta side, not in this app — you can still complete Steps 1–2 and exercise the
> exchange code against the real endpoint (expect an error response, which the UI shows).

All steps and field names below are taken from the current Okta docs linked in each section.

---

## 1. Create the SAML app integration

Docs: <https://developer.okta.com/docs/guides/create-an-app-integration/saml2/main/>

1. Sign in to your Okta org → **Admin** (upper right).
2. **Applications → Applications → Create App Integration**.
3. **Sign-in method** → select **SAML 2.0** → **Next**.
4. **General Settings**: give it a name (e.g. `idjag-saml-demo`) → **Next**.
5. **Configure SAML** — set these fields:

   | Field | Value |
   |-------|-------|
   | **Single sign-on URL** (ACS) | `http://localhost:4141/saml/acs` |
   | **Audience URI (SP Entity ID)** | `http://localhost:4141/saml/metadata` |
   | **Name ID format** | **EmailAddress** |
   | **Application username** | **Email** |

   Optionally add **Attribute Statements** (e.g. `email`, `firstName`, `lastName`)
   — the demo displays whatever attributes come back.
6. **Preview the SAML Assertion** to sanity-check, then **Next** → **Finish**.

### Grab the IdP values for `.env`

On the app's **Sign On** tab, click **View SAML setup instructions** (or **More
details**) and copy into your `.env`:

| Okta value | `.env` var |
|------------|-----------|
| Identity Provider Single Sign-On URL | `OKTA_SAML_SSO_URL` |
| Identity Provider Issuer | `OKTA_SAML_IDP_ISSUER` |
| X.509 Certificate (PEM) | `OKTA_SAML_IDP_X509_CERT` (or `..._FILE`) |

(The **Sign On** tab also exposes a **Metadata URL** if you prefer to pull these
programmatically later.)

### Assign your test user

**Assignments** tab → **Assign → Assign to People** → pick your user → **Save**.
On the Integrator free plan you have up to ~10 active users; one is enough.

> Test SSO now: sign in to the Okta end-user dashboard and click the app tile, **or**
> just run the demo (below) and click **Login** — SP-initiated login should round-trip.

---

## 2. Fill in `.env` and verify SAML login (Milestone 1)

Copy `.env.example` → `.env`, set the SAML values from Step 1, and a random
`FLASK_SECRET_KEY`. Start the app and click **Login**. Success = you land on
`/dashboard` with **Panel 1** populated (NameID, attributes, "raw assertion
captured ✅"). No token exchange has run yet — that's the button.

---

## 3. Enable Cross App Access (XAA) on the SAML app

Docs: <https://developer.okta.com/blog/2026/07/03/cross-app-access-saml> ·
Beta guide: <https://support.okta.com/help/s/article/claude-enterprise-managed-auth-with-okta-cross-app-access-xaa-beta-participation-guide>

1. **Prerequisite — NameID must be email.** Confirm **General → SAML Settings →
   Name ID format = EmailAddress**, and **Sign On → Application username format**
   resolves to the same email identifier. (Okta's SAML XAA guide requires the
   federated app to receive the email address as the SAML NameID.)
2. Select the app → **Resource Server** tab.
3. Check **Enable XAA**.
4. **Issuer URL**: enter your resource authorization server's issuer. For this demo
   that's your (future) Keycloak realm, e.g. `http://localhost:8080/realms/idjag-resource`
   — set the **same** value as `RESOURCE_AS_ISSUER` in `.env`.
   > ⚠️ This becomes the ID-JAG **`aud`** claim and **cannot be changed without
   > deleting and recreating the connection.** Set it deliberately.
5. **Save**.

> If the **Resource Server** tab or **Enable XAA** checkbox is absent, XAA isn't
> enabled on your tenant yet — that's the beta gate. Contact Okta (the beta guide
> references `xaa@okta.com`) or proceed knowing Step 4 will return an error.

---

## 4. Create the OAuth client (token-endpoint authentication)

The requesting app authenticates to Okta's token endpoint with its own OAuth
client credentials — this is **separate** from the SAML app. Use an **API
Services** app: it's a confidential client for backend token exchange and, unlike
a Web app, **does not require a sign-in redirect URI** (Web apps force the
Authorization Code grant, which is what makes a redirect URI mandatory — we don't
use it here). Per Okta's own token-exchange guide.

1. **Applications → Create App Integration → API Services → Next**. Name it
   (e.g. `idjag-xaa-client`).
   - No redirect URI to enter — API Services apps don't have one.
2. On the app's **General** tab → **General Settings → Edit**. Under **Grant type**,
   click **Advanced** and enable **both**:
   - **SAML 2.0 Assertion** — leg 1 turns the SAML assertion into a refresh token
     via the `saml2-bearer` grant.
   - **Token Exchange** — leg 2 exchanges the refresh token for the ID-JAG.
   - (also **JWT Bearer** if you want to reuse this client in Phase 2.)
   → **Save**.
3. **Client authentication** stays **Client secret** (default for API Services).
   This matches our `client_secret_basic` (Base64 `client_id:client_secret` in the
   Authorization header).
   - **Disable DPoP:** in the same **General Settings**, find **Proof of possession**
     and **uncheck** *Require Demonstrating Proof of Possession (DPoP) header in token
     requests* → **Save**. Otherwise Okta rejects our token calls with
     `invalid_dpop_proof` (this client doesn't send a DPoP proof).
4. Copy **Client ID / Client secret** into `.env`:
   - `OKTA_XAA_CLIENT_ID`, `OKTA_XAA_CLIENT_SECRET`
   - `XAA_CLIENT_AUTH=client_secret_basic`
5. Token endpoint = the **org** authorization server only (auto-derived from
   `OKTA_ORG_URL` if you leave `OKTA_TOKEN_ENDPOINT` unset):
   `https://<your-org>.okta.com/oauth2/v1/token`
   (Custom authorization servers do **not** issue ID-JAGs.)

> API Services apps have no user **Assignments** tab — that's expected. The user
> identity for the exchange comes from the SAML subject token, not from an app
> assignment on this client.

> `private_key_jwt` is also supported — set `XAA_CLIENT_AUTH=private_key_jwt`,
> register a public key (JWKS) on the client, and set `OKTA_XAA_PRIVATE_KEY_FILE`
> / `OKTA_XAA_KID`.

---

## 5. Get the ID-JAG (Milestones 3–4)

Back on `/dashboard`, click **Get ID-JAG**. The app runs the configured exchange
against `OKTA_TOKEN_ENDPOINT`:

- `XAA_MODE=two_leg` (default, per ID-JAG draft-04 for SAML clients):
  1. SAML assertion → `refresh_token` (`subject_token_type=…:saml2`,
     `requested_token_type=…:refresh_token`)
  2. `refresh_token` → **ID-JAG** (`requested_token_type=…:id-jag`,
     `audience=<RESOURCE_AS_ISSUER>`)
- `XAA_MODE=saml_direct`: a single SAML-assertion → ID-JAG exchange, in case Okta's
  beta accepts that shorter path.

**Panel 2** shows the exact request(s); **Panel 3** shows the decoded ID-JAG. Success
criteria: header `typ = oauth-id-jag+jwt`, `aud` = your resource issuer, and a
`sub_id` block with `format: "saml-nameid"` carrying your NameID.

> If `two_leg` errors, flip `XAA_MODE=saml_direct` and retry — the error body is
> shown in Panel 3. Because this is beta, cross-check exact parameter names against
> the beta participation guide; the URNs and endpoint are all in `app/config.py`.

---

## Reference URLs
- Create a SAML app integration — <https://developer.okta.com/docs/guides/create-an-app-integration/saml2/main/>
- Cross App Access SAML guide — <https://developer.okta.com/blog/2026/07/03/cross-app-access-saml>
- Build a XAA resource app — <https://developer.okta.com/blog/2026/02/17/xaa-resource-app>
- Cross App Access overview (blog) — <https://developer.okta.com/blog/2025/09/03/cross-app-access>
- Claude EMA / XAA beta participation guide — <https://support.okta.com/help/s/article/claude-enterprise-managed-auth-with-okta-cross-app-access-xaa-beta-participation-guide>
- ID-JAG spec (IETF draft-04) — <https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/>

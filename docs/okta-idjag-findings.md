# Okta SAML → ID-JAG: troubleshooting trail (RESOLVED)

> ✅ **This is solved.** For the working setup, follow **[okta-setup.md](okta-setup.md)**.
> This file records the dead ends and the exact errors that map to each root cause —
> keep it as a troubleshooting companion, because Okta's own docs don't cover this yet.

**What it turned out to be:** the requesting client must be an **Okta AI Agent**
(authenticated with `private_key_jwt`), SSO-delegated to the SAML app, and connected
to a **Resource app** whose Resource Server issuer is a **distinct, reachable AS**
(a real Keycloak, not Okta's org AS). Miss any of those and you get the errors below.

| Symptom | Root cause | Fix |
|---|---|---|
| `actor_token' is missing` | Client is a plain OIDC app (Web/API-Services) → Okta uses On-Behalf-Of, not the identity-assertion flow | Use an **AI Agent** + delegation + resource connection |
| `invalid_client` (before the above) | Wrong client auth | Register the agent's **public key**; auth with `private_key_jwt` |
| `invalid_target: valid audience of the authorization server` | `audience` = Okta's own org AS (any URL form) | `audience` = a **distinct resource AS issuer** (reachable Keycloak) |
| `'resource' is invalid or not supported` | Sent a `resource` param | Omit `resource` |
| `'assertion' is not a valid SAML 2.0 Assertion` | Tried the `saml2-bearer` grant (wrong mechanism) | Use `token-exchange` with `subject_token_type=saml2` |
| `Identity Provider is not allowed for the client` (Keycloak) | Multi-IdP client attr used commas | Join allowed IdPs with **`##`** |

---

## Original goal + trail (for reference)

Goal: get Okta to mint an **ID-JAG** for a SAML-authenticated user via the two-leg
flow from `draft-ietf-oauth-identity-assertion-authz-grant-04` §4.5:

1. **SAML assertion → refresh token** (RFC 8693 token-exchange)
2. **refresh token → ID-JAG** (token-exchange, `requested_token_type=id-jag`)

The trail below documents the blockers on **leg 1** (then leg 2's audience), all
against a free **Integrator org** (`integrator-8312080`).

## Setup in place
- SAML SSO into a custom SAML app — **works** (real signed assertion validated).
- Requesting OAuth client (**API Services**, `0oa150zo9597zVzwp698`): grants
  `[token-exchange, client_credentials]`; client auth switched to **Public key /
  Private key** (`private_key_jwt`, `kid=okta-xaa-1`).
- Resource Server / XAA issuer on the SAML app = the org AS issuer.

## Leg-1 request (verbatim per the draft)
```
POST https://integrator-8312080.okta.com/oauth2/v1/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:refresh_token
subject_token_type=urn:ietf:params:oauth:token-type:saml2
subject_token=<base64 SAML assertion>
scope=openid offline_access email
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<private_key_jwt>
```

## Results matrix (leg 1)
| Variant | Request | Okta response |
|---|---|---|
| A/B/C | `grant_type=saml2-bearer`, assertion (b64url / std-b64 / full Response) | `unauthorized_client` — grant not configured for client |
| D | token-exchange, `saml2`→`refresh_token`, subject b64url | `invalid_request: 'actor_token' is missing` |
| E | token-exchange, `saml2`→`refresh_token`, subject **std-b64** (draft's example) | `invalid_request: 'actor_token' is missing` |
| F | token-exchange, `saml2`→`access_token` | `invalid_request: 'actor_token' is missing` |
| G0 | `client_credentials` (to obtain an `actor_token`) | `invalid_scope: cannot request 'openid' via client credentials` |

## Interpretation
- **`private_key_jwt` client auth works** — we get past `invalid_client` into grant processing.
- The request shape matches the draft exactly; **encoding is irrelevant** (D vs E identical).
- Okta is handling `token-exchange` with a `saml2` subject via its **On-Behalf-Of (OBO)**
  path, which mandates `actor_token`. The **XAA identity-assertion** path (SAML assertion
  as subject, *no* `actor_token`) is not being selected.

## App type is not the differentiator (tested both)
Ran the same leg-1 matrix on two requesting clients:
- **API Services** (`0oa150zo…`, grants `[token-exchange, client_credentials]`)
- **Native** (`0oa1510m…`, grants `[authorization_code, refresh_token, saml2-bearer, token-exchange]`)

`token-exchange` + `saml2` subject → `refresh_token`/`access_token` returns
**`actor_token' is missing` on BOTH**. So the OBO routing is not app-type-specific.
(On the Native app `saml2-bearer` is an accepted grant, so it fails later with
`'assertion' is not a valid SAML 2.0 Assertion` — the inbound-federation grant
rejecting Okta's own outbound assertion; still the wrong path.)

## Adding explicit `client_id` (per Okta contact) — necessary, not sufficient
The `private_key_jwt` request originally sent no top-level `client_id` (the client
was identified only via the `client_assertion`). Added an explicit `client_id`
form parameter. Client auth still succeeds, but leg 1 **still returns
`invalid_request: 'actor_token' is missing`**. So `client_id` was genuinely
missing but did not by itself route the request to the XAA identity-assertion flow.

Current leg-1 request (now with client_id):
```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:refresh_token
subject_token_type=urn:ietf:params:oauth:token-type:saml2
subject_token=<base64 SAML assertion>
scope=openid offline_access email
client_id=0oa1510mflpHe343Y698
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<private_key_jwt>
```
→ `invalid_request: 'actor_token' is missing`

## The open question for Okta
> With `private_key_jwt` client auth, `token-exchange` + `subject_token_type=saml2` +
> `requested_token_type=refresh_token` returns `invalid_request: 'actor_token' is missing`
> — it's using the OBO handler. **What makes Okta route this request to the XAA
> identity-assertion flow instead of OBO?** Specifically:
> 1. Must the requesting client be registered as an **AI Agent** (public-key creds) and
>    added as a **delegated caller** with a **Resource Connection** before the SAML→refresh
>    exchange is accepted without `actor_token`?
> 2. Is there an org/app **feature flag** for the identity-assertion / identity-chaining
>    token-exchange?
> 3. Is the free Integrator org expected to support this leg today, or is it gated?

## Meanwhile
The demo runs end-to-end with `XAA_MODE=local` (locally-minted, spec-correct ID-JAG →
Keycloak → resource). Switching to the real Okta path is a config flip once the routing
question above is resolved.

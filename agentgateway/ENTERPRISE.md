# Running this demo through agentgateway Enterprise (standalone)

agentgateway Enterprise can run the whole token dance *instead of the Flask app*:
its `backendAuth.crossAppAccess` policy accepts the base64 SAML assertion in a
header and performs **SAML → refresh token → ID-JAG → access token**, then forwards
to the resource with the Bearer token attached (and caches it).

> **This was proved out with _standalone_ agentgateway Enterprise** — a local
> binary reading a YAML config — **not** the Kubernetes / Helm deployment. Everything
> below assumes you run the binary directly on your machine.

Nothing about the Okta / Keycloak / ngrok setup changes: same `.env`, same Flask app,
same `x-saml-assertion` header, same three legs, same port `:3141`.

> **No license key is needed for standalone.** Enterprise licensing lives in the Go
> controller and Helm chart (the Kubernetes path). The standalone Rust dataplane has
> no activation check and the SAML code isn't behind a cargo feature flag, so a local
> YAML config just works.

## Files

- `agentgateway/gateway-enterprise.yaml` — the gateway config. The token-endpoint
  field is **`path:`** (under `backendAuth.crossAppAccess`).
- `agentgateway/run-enterprise.sh` — launcher; derives its config from this repo's `.env`.

## 1. Build the binary (one time)

```bash
cd ~/rust/agentgateway-enterprise
CARGO_NET_GIT_FETCH_WITH_CLI=true cargo build --profile quick-release --bin agentgateway
```

Produces `~/rust/agentgateway-enterprise/target/quick-release/agentgateway`, which is
where `run-enterprise.sh` looks by default.

Use `quick-release`, not `--release`: the release profile sets `lto = true` and
`codegen-units = 1` and takes far longer for no benefit here. Plain `cargo build`
(debug) also works if you prefer.

### If the build fails fetching git dependencies

If your global gitconfig rewrites HTTPS GitHub URLs to SSH:

```
[url "git@github.com:"]
	insteadOf = https://github.com/
```

…and there's no GitHub key in your ssh-agent (`ssh -T git@github.com` →
*Permission denied (publickey)*), cargo can't fetch git deps like `async-openai` and
`rquickjs`. Three ways out, pick one:

```bash
# a) neuter the rewrite for this one command (nothing persists)
GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_GIT_FETCH_WITH_CLI=true cargo fetch --locked

# b) drop the rewrite permanently — these deps are public over HTTPS
git config --global --unset url."git@github.com:".insteadOf

# c) load a GitHub SSH key
eval "$(ssh-agent -s)" && ssh-add ~/.ssh/id_rsa
```

After a successful `cargo fetch`, the build itself needs no network.

## 2. Sanity-check the config (no ports bound, no Okta calls)

```bash
cd ~/python/okta-saml-idjag
VALIDATE_ONLY=1 ./agentgateway/run-enterprise.sh
```

This catches `.env` gaps and any config-shape mistake before you involve Okta.

## 2b. Smoke-test leg 1 without a browser login (optional)

Handy for confirming the plumbing — Okta reachability, the `x-saml-assertion`
header wiring, and that your `private_key_jwt` client auth is accepted — without
doing the SAML SSO dance. Start the gateway (step 4), then:

```bash
FAKE=$(printf '<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x" IssueInstant="2026-07-28T00:00:00Z" Version="2.0"><Issuer>http://www.okta.com/exk1504jzfaqQpAnn698</Issuer></Assertion>' | base64)
curl -si --max-time 45 http://localhost:3141/get -H "x-saml-assertion: $FAKE" | head -5
```

Expected: **HTTP 400** with `invalid request`, and in the gateway log:

```
oauth token exchange rejected by authorization server  status=400
  error=token exchange returned status 400 Bad Request:
  {"error":"invalid_request","error_description":"'subject_token' is invalid."}
```

That is the *good* outcome. It means the gateway extracted the header, ran the
bootstrap exchange against `https://<org>.okta.com/oauth2/v1/token`, and Okta got
all the way to validating the assertion — which it rejects, because this one is
unsigned junk. Note what did **not** happen: no `invalid_client`, so Okta accepted
your private_key_jwt client assertion (key + `kid` are right).

If you instead see:
- `oauth token exchange subject token missing` → the header never arrived.
- `{"error":"invalid_client"...}` → signing key, `kid`, or `assertionAudience` mismatch.
- a connection/TLS error → no route to Okta.

## 3. Bring up the dependencies

Exactly as in the main README, and **order matters** — Okta validated the Keycloak
issuer's discovery document when you saved the resource app, so the tunnel has to be live:

```bash
# terminal 1 — Keycloak (resource AS)
docker compose up

# terminal 2 — the reserved ngrok domain Okta knows about
ngrok http --url=ceposta-keycloak.ngrok.io 8080
```

If you re-import the realm, restart the gateway afterward: JWKS are fetched and
cached at gateway startup.

## 4. Run the gateway

```bash
# terminal 3
cd ~/python/okta-saml-idjag
./agentgateway/run-enterprise.sh
```

To watch each leg — the exact form bodies and the authorization-server error
bodies when a leg is rejected:

```bash
RUST_LOG=agentgateway=trace ./agentgateway/run-enterprise.sh
```

## 5. Drive it

```bash
# terminal 4
cd ~/python/okta-saml-idjag
.venv/bin/flask --app app.server run --port 4141
```

(Or `source .venv/bin/activate` first and drop the prefix. The deps — Flask,
python3-saml, PyJWT — are only in the venv, not system Python.)

Then in the browser at `http://localhost:4141`: log in via Okta SAML, and on the
dashboard click **"Call resource via agentgateway"**. That posts to `/gateway/call`,
which sends one request to `:3141` with the base64 `<Assertion>` in
`x-saml-assertion`; the gateway does bootstrap → ID-JAG → jwt-bearer → upstream
and caches the result.

Success is a `postman-echo.com` JSON body echoing an
`Authorization: Bearer <keycloak access token>` header.

## Behavior notes

- **`invalid_grant` → HTTP 401** plus `WWW-Authenticate: Bearer error="invalid_token"`.
  A stale, expired, or replayed SAML assertion surfaces as 401 — the intended
  "caller must re-authenticate" signal — and it applies to any backend-auth
  exchange, not just the SAML path.
- The **bootstrap hop is mandatory** for a `saml2` subject: a direct `saml2 → id-jag`
  exchange is rejected at config load.
- The response parser accepts Okta's leg-1 shape:
  `{"issued_token_type": "...refresh_token", "access_token": "<refresh token>", "token_type": "N_A"}`.

## Troubleshooting

`docs/okta-idjag-findings.md`'s symptom table applies unchanged. Two gateway-specific
additions:

- **`data did not match any variant of untagged enum BackendAuthCompat`** — something
  under `backendAuth` doesn't match the schema (e.g. a wrong field name — the token
  endpoint must be `path:`). The full error:

  ```
  Error: binds[0].listeners[0].routes[0].policies.backendAuth: data did not match
  any variant of untagged enum BackendAuthCompat at line 1 column 1008
  ```

  Note it does **not** name the offending field. `backendAuth` is an untagged enum,
  so serde discards the inner `unknown field ...` and only reports that no variant
  matched. Any typo anywhere under `backendAuth` yields this same message — read it as
  "something in this block doesn't match the schema," not a specific diagnosis.
- **`a saml2 subject requires the bootstrap exchange`** — `bootstrapScopes` got dropped
  from the config. A `saml2` subject enables the bootstrap hop, and the config
  validator rejects the combination that would skip it.

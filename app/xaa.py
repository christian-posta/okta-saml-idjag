"""Cross App Access (XAA) / ID-JAG token-exchange client.

This is the one module that talks to Okta's org authorization server to turn a
SAML-authenticated identity into an ID-JAG (Identity Assertion Authorization
Grant), per draft-ietf-oauth-identity-assertion-authz-grant-04.

Two modes (config XAA_MODE):
  two_leg     SAML assertion -> refresh_token, then refresh_token -> id-jag
              (the flow the spec defines for SAML clients with no ID token)
  saml_direct SAML assertion -> id-jag in a single exchange
              (a fallback to try against Okta's beta, which may support it)

Everything is captured into a "trace" dict so the UI can show the exact wire
call(s) and the decoded result. Secrets are redacted before they reach a template.
"""
import base64
import time
import uuid

import jwt
import requests

from . import config, saml

REDACTED = "«redacted»"
_SENSITIVE = {"subject_token", "client_secret", "client_assertion", "assertion", "actor_token"}


def _redact(form: dict) -> dict:
    out = {}
    for k, v in form.items():
        if k in _SENSITIVE and v:
            out[k] = f"{REDACTED} ({len(str(v))} chars)"
        else:
            out[k] = v
    return out


def _client_auth(form: dict) -> tuple:
    """Apply client authentication to a token request.

    Returns (auth, form) where `auth` is passed to requests (or None) and the
    form may be augmented with client_assertion fields.
    """
    # Always send an explicit client_id. With private_key_jwt the client is
    # otherwise only identified via the client_assertion; Okta needs the explicit
    # client_id to resolve the requesting app (and route to the XAA flow).
    form = {"client_id": config.OKTA_XAA_CLIENT_ID, **form}
    if config.XAA_CLIENT_AUTH == "private_key_jwt":
        now = int(time.time())
        claims = {
            "iss": config.OKTA_XAA_CLIENT_ID,
            "sub": config.OKTA_XAA_CLIENT_ID,
            "aud": config.OKTA_TOKEN_ENDPOINT,
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid.uuid4()),
        }
        headers = {"kid": config.OKTA_XAA_KID} if config.OKTA_XAA_KID else None
        with open(config.OKTA_XAA_PRIVATE_KEY_FILE, "r") as fh:
            private_key = fh.read()
        assertion = jwt.encode(claims, private_key, algorithm="RS256", headers=headers)
        form = {
            **form,
            "client_assertion_type": config.CLIENT_ASSERTION_TYPE_JWT,
            "client_assertion": assertion,
        }
        return None, form
    # default: client_secret_basic (HTTP Basic on the token endpoint)
    return (config.OKTA_XAA_CLIENT_ID, config.OKTA_XAA_CLIENT_SECRET), form


def _post(form: dict, label: str) -> tuple[dict, dict]:
    """POST a token request; return (leg_trace, parsed_json_or_error)."""
    auth, form = _client_auth(form)
    leg = {
        "label": label,
        "url": config.OKTA_TOKEN_ENDPOINT,
        "client_auth": config.XAA_CLIENT_AUTH,
        "request_form": _redact(form),
    }
    resp = requests.post(
        config.OKTA_TOKEN_ENDPOINT,
        data=form,
        auth=auth,
        headers={"Accept": "application/json"},
        timeout=30,
    )
    leg["status"] = resp.status_code
    try:
        body = resp.json()
    except ValueError:
        body = {"raw": resp.text}
    # Redact bearer-ish secrets in the response echo too.
    leg["response"] = {
        k: (f"{REDACTED} ({len(str(v))} chars)" if k in ("access_token", "refresh_token") and v else v)
        for k, v in body.items()
    }
    if resp.status_code >= 400:
        raise XaaError(f"{label} failed: HTTP {resp.status_code}", leg, body)
    return leg, body


class XaaError(Exception):
    def __init__(self, message, leg=None, body=None):
        super().__init__(message)
        self.leg = leg
        self.body = body


def _leg_saml_to_refresh(subject_token: str) -> tuple[dict, str]:
    if config.SAML_TO_REFRESH_GRANT == "token_exchange":
        # RFC 8693 token-exchange with a saml2 subject_token. Note: Okta's org AS
        # treats this as On-Behalf-Of and demands an actor_token.
        form = {
            "grant_type": config.GRANT_TOKEN_EXCHANGE,
            "requested_token_type": config.TT_REFRESH,
            "subject_token_type": config.TT_SAML2,
            "subject_token": subject_token,
            "scope": config.BOOTSTRAP_SCOPE,
        }
        label = "Leg 1 — SAML assertion → refresh_token (token-exchange)"
    else:
        # Okta's documented SAML-assertion grant: assertion carries the SAML.
        form = {
            "grant_type": config.GRANT_SAML2_BEARER,
            "assertion": subject_token,
            "scope": config.BOOTSTRAP_SCOPE,
        }
        label = "Leg 1 — SAML assertion → refresh_token (saml2-bearer)"
    leg, body = _post(form, label)
    # Per RFC 8693 the artifact comes back in access_token; some servers also
    # populate refresh_token. Prefer refresh_token, fall back to access_token.
    token = body.get("refresh_token") or body.get("access_token")
    if not token:
        raise XaaError("No refresh token in leg-1 response", leg, body)
    return leg, token


def _leg_refresh_to_idjag(refresh_token: str) -> tuple[dict, str]:
    form = {
        "grant_type": config.GRANT_TOKEN_EXCHANGE,
        "requested_token_type": config.TT_ID_JAG,
        "subject_token_type": config.TT_REFRESH,
        "subject_token": refresh_token,
        "audience": config.RESOURCE_AS_ISSUER,
        "scope": config.REQUESTED_SCOPE,
    }
    if config.RESOURCE_INDICATOR:
        form["resource"] = config.RESOURCE_INDICATOR
    leg, body = _post(form, "Leg 2 — refresh_token → ID-JAG")
    return leg, body.get("access_token", "")


def _leg_saml_to_idjag(subject_token: str) -> tuple[dict, str]:
    form = {
        "grant_type": config.GRANT_TOKEN_EXCHANGE,
        "requested_token_type": config.TT_ID_JAG,
        "subject_token_type": config.TT_SAML2,
        "subject_token": subject_token,
        "audience": config.RESOURCE_AS_ISSUER,
        "scope": config.REQUESTED_SCOPE,
    }
    if config.RESOURCE_INDICATOR:
        form["resource"] = config.RESOURCE_INDICATOR
    leg, body = _post(form, "Exchange — SAML assertion → ID-JAG")
    return leg, body.get("access_token", "")


def _mint_local(identity: dict, trace: dict) -> dict:
    """XAA_MODE=local: mint the ID-JAG ourselves (simulated Okta)."""
    from . import localjag

    token, claims, header = localjag.mint(identity)
    trace["simulated"] = True
    trace["token_endpoint"] = f"(local mint) iss={config.LOCAL_ISSUER}"
    trace["legs"].append({
        "label": "Local mint — SAML identity → ID-JAG (SIMULATED, signed by local key)",
        "url": f"(local) kid={header['kid']}, alg={header['alg']}",
        "client_auth": "n/a (local key)",
        "request_form": {"jwt_header": header, "claims_minted": claims},
        "status": 200,
        "response": {
            "issued_token_type": config.TT_ID_JAG,
            "token_type": "N_A",
            "expires_in": config.ID_JAG_TTL,
        },
    })
    trace["id_jag"] = token
    trace["decoded"] = decode_id_jag(token)
    return trace


def probe_leg1(identity: dict) -> list:
    """Fire a matrix of SAML-assertion -> refresh-token variants at Okta.

    A debug harness: from one SAML login, try each plausible leg-1 request and
    record the exact (redacted) request + Okta's response, so we can rule
    permutations in/out and report concrete errors back to Okta. Client auth
    follows XAA_CLIENT_AUTH (private_key_jwt per the ID-JAG draft example).
    """
    assertion_xml = identity.get("assertion_xml") or ""
    resp_b64 = identity.get("raw_saml_response_b64") or ""
    a_b64url = base64.urlsafe_b64encode(assertion_xml.encode()).decode().rstrip("=")
    a_b64 = base64.b64encode(assertion_xml.encode()).decode()
    ep = config.OKTA_TOKEN_ENDPOINT
    bootstrap = config.BOOTSTRAP_SCOPE

    def fire(name, form):
        auth, form = _client_auth(dict(form))     # respect XAA_CLIENT_AUTH
        entry = {"name": name, "request_form": _redact(form)}
        try:
            r = requests.post(ep, data=form, auth=auth,
                              headers={"Accept": "application/json"}, timeout=30)
            entry["status"] = r.status_code
            try:
                body = r.json()
            except ValueError:
                body = {"raw": r.text[:500]}
            entry["response"] = {
                k: (f"{REDACTED} ({len(str(v))} chars)"
                    if k in ("access_token", "refresh_token", "id_token") and v else v)
                for k, v in body.items()
            }
        except Exception as e:  # noqa: BLE001
            entry["error"] = f"{type(e).__name__}: {e}"
        return entry

    TE = config.GRANT_TOKEN_EXCHANGE
    SB = config.GRANT_SAML2_BEARER
    results = []

    # --- saml2-bearer grant, three assertion encodings ---
    results.append(fire("A: saml2-bearer, assertion=Assertion(b64url)",
                        {"grant_type": SB, "assertion": a_b64url, "scope": bootstrap}))
    results.append(fire("B: saml2-bearer, assertion=Assertion(std-b64)",
                        {"grant_type": SB, "assertion": a_b64, "scope": bootstrap}))
    results.append(fire("C: saml2-bearer, assertion=full SAMLResponse(b64)",
                        {"grant_type": SB, "assertion": resp_b64, "scope": bootstrap}))

    # --- RFC 8693 token-exchange, saml2 subject -> refresh_token ---
    results.append(fire("D: token-exchange saml2->refresh_token",
                        {"grant_type": TE, "requested_token_type": config.TT_REFRESH,
                         "subject_token_type": config.TT_SAML2, "subject_token": a_b64url,
                         "scope": bootstrap}))
    results.append(fire("E: token-exchange saml2->refresh_token (std-b64 subject)",
                        {"grant_type": TE, "requested_token_type": config.TT_REFRESH,
                         "subject_token_type": config.TT_SAML2, "subject_token": a_b64,
                         "scope": bootstrap}))
    results.append(fire("F: token-exchange saml2->access_token",
                        {"grant_type": TE,
                         "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                         "subject_token_type": config.TT_SAML2, "subject_token": a_b64url,
                         "scope": bootstrap}))

    # --- token-exchange with actor_token (answer the earlier actor_token error) ---
    actor = None
    cc = fire("G0: client_credentials (to obtain actor_token)",
              {"grant_type": "client_credentials", "scope": "openid"})
    results.append(cc)
    try:
        cc_auth, cc_form = _client_auth({"grant_type": "client_credentials", "scope": "openid"})
        actor = requests.post(ep, data=cc_form, auth=cc_auth, timeout=30).json().get("access_token")
    except Exception:  # noqa: BLE001
        actor = None
    if actor:
        results.append(fire("G: token-exchange saml2->refresh + actor_token",
                            {"grant_type": TE, "requested_token_type": config.TT_REFRESH,
                             "subject_token_type": config.TT_SAML2, "subject_token": a_b64url,
                             "actor_token": actor,
                             "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
                             "scope": bootstrap}))
    return results


def probe_leg2(identity: dict) -> dict:
    """Get one refresh token (leg 1), then try several `audience` values for the
    refresh -> ID-JAG exchange (leg 2). Refresh tokens are reusable, so one login
    lets us find which audience Okta accepts.
    """
    org = config.OKTA_ORG_URL.rstrip("/")
    orn = "orn:okta:idp:00o10u3qttfhWUEry698:client-auth-settings:rsc154m1u7q2NTCSg698"
    resource_url = f"{org}/oauth2/v1"          # the resource server's Resource URL
    token_ep = f"{org}/oauth2/v1/token"        # the resource's configured token endpoint
    # (label, audience, resource)  -- resource omitted when None
    candidates = [
        ("aud=token-ep, resource=/oauth2/v1", token_ep, resource_url),
        ("aud=/oauth2/v1, resource=/oauth2/v1", resource_url, resource_url),
        ("aud=bare-org, resource=/oauth2/v1", org, resource_url),
        ("aud=token-ep, resource=orn", token_ep, orn),
        ("aud=token-ep, no resource", token_ep, None),
        ("aud=orn, resource=/oauth2/v1", orn, resource_url),
        ("aud=/oauth2/v1, no resource", resource_url, None),
    ]
    out = {"leg1": None, "refresh_ok": False, "attempts": []}
    try:
        leg1, refresh = _leg_saml_to_refresh(saml.assertion_subject_token(identity))
        out["leg1"] = leg1
        out["refresh_ok"] = True
    except XaaError as e:
        out["leg1"] = e.leg
        out["error"] = str(e)
        return out

    for name, aud, res in candidates:
        form = {
            "grant_type": config.GRANT_TOKEN_EXCHANGE,
            "requested_token_type": config.TT_ID_JAG,
            "subject_token_type": config.TT_REFRESH,
            "subject_token": refresh,
            "audience": aud,
            "scope": config.REQUESTED_SCOPE,
        }
        if res:
            form["resource"] = res
        auth, form = _client_auth(form)
        entry = {"candidate": name, "audience": aud, "resource": res}
        try:
            r = requests.post(config.OKTA_TOKEN_ENDPOINT, data=form, auth=auth,
                              headers={"Accept": "application/json"}, timeout=30)
            entry["status"] = r.status_code
            try:
                body = r.json()
            except ValueError:
                body = {"raw": r.text[:400]}
            if body.get("access_token"):
                body["access_token"] = f"{REDACTED} ({len(body['access_token'])} chars)"
                entry["ID_JAG_MINTED"] = True
            entry["response"] = body
        except Exception as e:  # noqa: BLE001
            entry["error"] = f"{type(e).__name__}: {e}"
        out["attempts"].append(entry)
    return out


def decode_id_jag(token: str) -> dict:
    """Decode (WITHOUT signature verification, for display) the ID-JAG JWT."""
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    return {
        "header": header,
        "claims": claims,
        "typ_ok": header.get("typ") == config.ID_JAG_TYP,
        "aud_ok": _aud_matches(claims.get("aud"), config.RESOURCE_AS_ISSUER),
        # sub_id (saml-nameid) is emitted only for SAML resource apps; OIDC
        # resource apps convey identity via sub + email instead.
        "has_sub_id": "sub_id" in claims,
        "has_subject": bool(claims.get("sub_id") or claims.get("sub") or claims.get("email")),
    }


def _aud_matches(aud, expected) -> bool:
    if isinstance(aud, list):
        return expected in aud
    return aud == expected


def get_id_jag(identity: dict) -> dict:
    """Run the configured exchange and return a full trace for the UI."""
    trace = {
        "mode": config.XAA_MODE,
        "client_auth": config.XAA_CLIENT_AUTH,
        "token_endpoint": config.OKTA_TOKEN_ENDPOINT,
        "audience": config.RESOURCE_AS_ISSUER,
        "requested_scope": config.REQUESTED_SCOPE,
        "simulated": False,
        "legs": [],
        "id_jag": None,
        "decoded": None,
        "error": None,
    }
    try:
        if config.XAA_MODE == "local":
            return _mint_local(identity, trace)
        subject_token = saml.assertion_subject_token(identity)
        if config.XAA_MODE == "saml_direct":
            leg, id_jag = _leg_saml_to_idjag(subject_token)
            trace["legs"].append(leg)
        else:  # two_leg
            leg1, refresh = _leg_saml_to_refresh(subject_token)
            trace["legs"].append(leg1)
            leg2, id_jag = _leg_refresh_to_idjag(refresh)
            trace["legs"].append(leg2)

        if not id_jag:
            raise XaaError("Exchange succeeded but no ID-JAG in access_token field")
        trace["id_jag"] = id_jag
        trace["decoded"] = decode_id_jag(id_jag)
    except XaaError as e:
        if e.leg and e.leg not in trace["legs"]:
            trace["legs"].append(e.leg)
        trace["error"] = str(e)
    except Exception as e:  # noqa: BLE001 - surface anything to the UI panel
        trace["error"] = f"{type(e).__name__}: {e}"
    return trace

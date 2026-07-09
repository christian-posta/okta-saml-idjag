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
import time
import uuid

import jwt
import requests

from . import config, saml

REDACTED = "«redacted»"
_SENSITIVE = {"subject_token", "client_secret", "client_assertion", "assertion"}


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


def decode_id_jag(token: str) -> dict:
    """Decode (WITHOUT signature verification, for display) the ID-JAG JWT."""
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(token, options={"verify_signature": False})
    return {
        "header": header,
        "claims": claims,
        "typ_ok": header.get("typ") == config.ID_JAG_TYP,
        "aud_ok": _aud_matches(claims.get("aud"), config.RESOURCE_AS_ISSUER),
        "has_sub_id": "sub_id" in claims,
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

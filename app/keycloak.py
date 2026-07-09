"""Phase 2 — present the ID-JAG to Keycloak and call a downstream resource.

Leg A: POST the ID-JAG to Keycloak's token endpoint using the RFC 7523
       JWT Authorization Grant (grant_type=...:jwt-bearer, assertion=<ID-JAG>).
       Keycloak validates it against the local-idjag IdP (iss -> JWKS -> sig,
       aud == realm issuer, user resolved by federated identity) and returns a
       Keycloak access token.
Leg B: call the downstream "MCP tool" (httpbin stand-in) with that access token.

Both steps are captured in a trace for the dashboard; secrets are redacted.
"""
import jwt
import requests

from . import config

REDACTED = "«redacted»"


def _decode_noverify(token: str) -> dict:
    try:
        return {
            "header": jwt.get_unverified_header(token),
            "claims": jwt.decode(token, options={"verify_signature": False}),
        }
    except Exception as e:  # noqa: BLE001
        return {"error": f"{type(e).__name__}: {e}"}


def _short(tok: str) -> str:
    return f"{REDACTED} ({len(tok)} chars)" if tok else tok


def exchange_and_call(id_jag: str) -> dict:
    trace = {
        "token_url": config.KEYCLOAK_TOKEN_URL,
        "client_id": config.KEYCLOAK_CLIENT_ID,
        "resource_url": config.RESOURCE_URL,
        "kc": None,
        "resource": None,
        "access_token": None,
        "error": None,
    }
    if not id_jag:
        trace["error"] = "No ID-JAG available — mint one first (Get ID-JAG)."
        return trace

    # --- Leg A: ID-JAG -> Keycloak access token ---
    form = {"grant_type": config.GRANT_JWT_BEARER, "assertion": id_jag}
    kc = {
        "label": "Leg A — ID-JAG → Keycloak access token (RFC 7523 jwt-bearer)",
        "request_form": {**form, "assertion": _short(id_jag)},
        "client_auth": "client_secret_basic",
    }
    try:
        resp = requests.post(
            config.KEYCLOAK_TOKEN_URL,
            data=form,
            auth=(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET),
            headers={"Accept": "application/json"},
            timeout=30,
        )
        kc["status"] = resp.status_code
        try:
            body = resp.json()
        except ValueError:
            body = {"raw": resp.text}
        access_token = body.get("access_token")
        kc["response"] = {
            k: (_short(v) if k in ("access_token", "refresh_token", "id_token") and v else v)
            for k, v in body.items()
        }
        trace["kc"] = kc
        if resp.status_code >= 400 or not access_token:
            trace["error"] = f"Keycloak exchange failed (HTTP {resp.status_code})."
            return trace
        trace["access_token"] = access_token
        kc["decoded"] = _decode_noverify(access_token)
    except Exception as e:  # noqa: BLE001
        kc["error"] = f"{type(e).__name__}: {e}"
        trace["kc"] = kc
        trace["error"] = kc["error"]
        return trace

    # --- Leg B: call the downstream resource with the Keycloak access token ---
    res = {
        "label": "Leg B — call resource with Keycloak access token",
        "method": "GET",
        "url": config.RESOURCE_URL,
        "authorization": f"Bearer {_short(trace['access_token'])}",
    }
    try:
        r = requests.get(
            config.RESOURCE_URL,
            headers={"Authorization": f"Bearer {trace['access_token']}"},
            timeout=30,
        )
        res["status"] = r.status_code
        try:
            res["body"] = r.json()
        except ValueError:
            res["body"] = {"raw": r.text[:2000]}
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"
    trace["resource"] = res
    return trace

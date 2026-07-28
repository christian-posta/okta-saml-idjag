"""Call the protected resource THROUGH agentgateway.

The alternative to app/xaa.py + app/keycloak.py: instead of this app running
the three token exchanges itself, it sends ONE request to agentgateway with
the base64-encoded SAML assertion in a header. The gateway's
backendAuth.crossAppAccess policy performs SAML→refresh-token→ID-JAG→access
token and forwards the request to the resource with the Bearer token attached.

Start the gateway first:  ./agentgateway/run-enterprise.sh
"""
from urllib.parse import urlparse

import requests

from . import config, saml

ASSERTION_HEADER = "x-saml-assertion"


def call_resource(identity: dict) -> dict:
    """One hop: gateway does bootstrap → ID-JAG → jwt-bearer → resource."""
    path = urlparse(config.RESOURCE_URL).path or "/"
    url = config.AGENTGATEWAY_URL.rstrip("/") + path
    trace = {
        "label": "agentgateway — one request; the gateway runs all three exchanges",
        "gateway_url": url,
        "resource_url": config.RESOURCE_URL,
        "assertion_header": ASSERTION_HEADER,
        "status": None,
        "body": None,
        "error": None,
    }
    try:
        assertion = saml.assertion_subject_token(identity)
    except ValueError as e:
        trace["error"] = str(e)
        return trace

    try:
        r = requests.get(url, headers={ASSERTION_HEADER: assertion}, timeout=60)
        trace["status"] = r.status_code
        try:
            trace["body"] = r.json()
        except ValueError:
            trace["body"] = {"raw": r.text[:2000]}
        if r.status_code >= 400:
            trace["error"] = (
                f"gateway call failed: HTTP {r.status_code}. "
                "Check the agentgateway logs — a 4xx usually means Okta rejected "
                "the assertion/exchange; a 5xx usually means a token endpoint or "
                "the resource was unreachable."
            )
    except Exception as e:  # noqa: BLE001 - surface anything to the UI panel
        trace["error"] = f"{type(e).__name__}: {e} (is agentgateway running? ./agentgateway/run-enterprise.sh)"
    return trace

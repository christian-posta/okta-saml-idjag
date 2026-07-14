"""Central configuration, loaded from environment / .env.

Everything the SAML SP and the ID-JAG exchange need is read here so that the
rest of the app never touches os.environ directly. This is also the single
place where the (beta, still-moving) Okta wire details live, so adjusting to
Okta's actual behavior means editing config, not app logic.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


def _get(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _read_cert() -> str:
    """Return the Okta IdP signing cert PEM, from an inline var or a file."""
    inline = _get("OKTA_SAML_IDP_X509_CERT")
    if inline:
        # Allow literal "\n" in a single-line .env value.
        return inline.replace("\\n", "\n")
    cert_file = _get("OKTA_SAML_IDP_X509_CERT_FILE")
    if cert_file:
        return (BASE_DIR / cert_file).read_text() if not os.path.isabs(cert_file) \
            else Path(cert_file).read_text()
    return ""


# --- General ---
PORT = int(_get("PORT", "4141"))
BASE_URL = _get("BASE_URL", "http://localhost:4141")
FLASK_SECRET_KEY = _get("FLASK_SECRET_KEY", "dev-insecure-secret")

# --- SAML IdP (Okta) ---
OKTA_ORG_URL = _get("OKTA_ORG_URL")
OKTA_SAML_SSO_URL = _get("OKTA_SAML_SSO_URL")
OKTA_SAML_IDP_ISSUER = _get("OKTA_SAML_IDP_ISSUER")
OKTA_SAML_IDP_X509_CERT = _read_cert()

# --- SAML SP (this app) ---
SP_ENTITY_ID = _get("SP_ENTITY_ID", "http://localhost:4141/saml/metadata")
SP_ACS_URL = _get("SP_ACS_URL", "http://localhost:4141/saml/acs")
SP_NAMEID_FORMAT = _get(
    "SP_NAMEID_FORMAT",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
)

# --- XAA / ID-JAG exchange ---
# Prefer an explicit endpoint, but fall back to (and ignore the placeholder in
# favor of) one derived from the real org URL — the org authorization server.
_token_endpoint = _get("OKTA_TOKEN_ENDPOINT")
if not _token_endpoint or "your-org.okta.com" in _token_endpoint:
    _org = OKTA_ORG_URL.rstrip("/")
    _token_endpoint = f"{_org}/oauth2/v1/token" if _org else ""
OKTA_TOKEN_ENDPOINT = _token_endpoint
XAA_MODE = _get("XAA_MODE", "two_leg")               # two_leg | saml_direct
# How leg 1 turns the SAML assertion into a refresh token:
#   token_exchange -> RFC 8693 token-exchange, saml2 subject_token (the ID-JAG
#                     draft's SAML flow, §4.5; needs the Token Exchange grant)
#   saml2_bearer   -> grant_type=...:saml2-bearer (Okta's SEPARATE inbound-SAML
#                     grant; not the ID-JAG path — kept only for comparison)
SAML_TO_REFRESH_GRANT = _get("SAML_TO_REFRESH_GRANT", "token_exchange")
XAA_CLIENT_AUTH = _get("XAA_CLIENT_AUTH", "client_secret_basic")
OKTA_XAA_CLIENT_ID = _get("OKTA_XAA_CLIENT_ID")
OKTA_XAA_CLIENT_SECRET = _get("OKTA_XAA_CLIENT_SECRET")
OKTA_XAA_PRIVATE_KEY_FILE = _get("OKTA_XAA_PRIVATE_KEY_FILE")
OKTA_XAA_KID = _get("OKTA_XAA_KID")

ASSERTION_B64URL = _get("ASSERTION_B64URL", "0") in ("1", "true", "yes")
RESOURCE_AS_ISSUER = _get("RESOURCE_AS_ISSUER")

# --- Local mint (XAA_MODE=local): simulate Okta issuing the ID-JAG ---
# Used only when XAA_MODE == "local". Signs a spec-correct ID-JAG with a local
# RSA key so the downstream flow works while the real Okta connection is sorted.
LOCAL_ISSUER = _get("LOCAL_ISSUER") or BASE_URL          # `iss` of the minted JAG
LOCAL_KID = _get("LOCAL_KID", "local-idjag-1")
LOCAL_SIGNING_KEY_FILE = _get(
    "LOCAL_SIGNING_KEY_FILE", "./saml/local_idjag_private_key.pem"
)
# `client_id` claim — the client Keycloak will know.
LOCAL_CLIENT_ID = _get("LOCAL_CLIENT_ID") or OKTA_XAA_CLIENT_ID or "idjag-demo-client"
# `sub` claim. Keycloak resolves the user by federated identity (idp, sub), so
# for the demo this is a stable value matching the pre-provisioned KC user; the
# real SAML identity still rides in the `sub_id` block. Blank => use the NameID.
LOCAL_SUB = _get("LOCAL_SUB")
ID_JAG_TTL = int(_get("ID_JAG_TTL", "300"))              # seconds

# --- Keycloak resource AS + downstream resource ---
KEYCLOAK_TOKEN_URL = _get("KEYCLOAK_TOKEN_URL") or (
    f"{RESOURCE_AS_ISSUER}/protocol/openid-connect/token" if RESOURCE_AS_ISSUER else ""
)
KEYCLOAK_CLIENT_ID = _get("KEYCLOAK_CLIENT_ID") or LOCAL_CLIENT_ID
KEYCLOAK_CLIENT_SECRET = _get("KEYCLOAK_CLIENT_SECRET")
# Downstream "MCP tool" stand-in the access token is used against.
RESOURCE_URL = _get("RESOURCE_URL", "https://httpbin.org/bearer")
# agentgateway (alternative path: it runs the exchanges instead of this app).
AGENTGATEWAY_URL = _get("AGENTGATEWAY_URL", "http://localhost:3141")
GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
RESOURCE_INDICATOR = _get("RESOURCE_INDICATOR")
REQUESTED_SCOPE = _get("REQUESTED_SCOPE", "demo:read demo:write")
BOOTSTRAP_SCOPE = _get("BOOTSTRAP_SCOPE", "openid offline_access email")

# --- ID-JAG / RFC 8693 token-exchange constants (spec: draft-04) ---
GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
GRANT_SAML2_BEARER = "urn:ietf:params:oauth:grant-type:saml2-bearer"
TT_SAML2 = "urn:ietf:params:oauth:token-type:saml2"
TT_REFRESH = "urn:ietf:params:oauth:token-type:refresh_token"
TT_ID_JAG = "urn:ietf:params:oauth:token-type:id-jag"
CLIENT_ASSERTION_TYPE_JWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ID_JAG_TYP = "oauth-id-jag+jwt"


def saml_settings() -> dict:
    """Build the python3-saml settings dict from the values above."""
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": SP_ENTITY_ID,
            "assertionConsumerService": {
                "url": SP_ACS_URL,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": SP_NAMEID_FORMAT,
            "x509cert": "",
            "privateKey": "",
        },
        "idp": {
            "entityId": OKTA_SAML_IDP_ISSUER,
            "singleSignOnService": {
                "url": OKTA_SAML_SSO_URL,
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "x509cert": OKTA_SAML_IDP_X509_CERT,
        },
        "security": {
            # Okta signs the assertion by default; require it.
            "wantAssertionsSigned": True,
            # Our demo relies on the NameID (email), not attributes. Don't reject
            # a response just because the Okta app has no Attribute Statements.
            "wantAttributeStatement": False,
        },
    }

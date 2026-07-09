"""SAML Service Provider glue around python3-saml (OneLogin).

Responsibilities:
  * build the SP-initiated AuthnRequest and hand back a redirect URL to Okta
  * validate the signed SAMLResponse posted to the ACS endpoint
  * expose the authenticated identity (NameID, format, attributes, IdP issuer)
  * PRESERVE the raw SAML assertion — this is the subject material the ID-JAG
    token exchange (leg 1) needs, so we keep both the raw base64 SAMLResponse
    and the extracted <Assertion> XML.
"""
import base64
import re
from urllib.parse import urlparse

from onelogin.saml2.auth import OneLogin_Saml2_Auth

from . import config

SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"


def prepare_flask_request(request):
    """Translate a Flask request into the dict python3-saml expects."""
    url_data = urlparse(request.url)
    # Behind localhost we run plain HTTP; honor X-Forwarded-Proto if fronted.
    proto = request.headers.get("X-Forwarded-Proto", request.scheme)
    return {
        "https": "on" if proto == "https" else "off",
        "http_host": request.host,
        "server_port": url_data.port,
        "script_name": request.path,
        "get_data": request.args.copy(),
        "post_data": request.form.copy(),
    }


def init_auth(request):
    req = prepare_flask_request(request)
    return OneLogin_Saml2_Auth(req, config.saml_settings())


def build_login_redirect(request, return_to: str = "/dashboard") -> str:
    """Return the Okta SSO URL (with SAMLRequest) for an SP-initiated login."""
    auth = init_auth(request)
    return auth.login(return_to=return_to)


def _extract_assertion_xml(response_xml: str) -> str | None:
    """Slice out the first <Assertion> element as EXACT bytes.

    We deliberately substring rather than reparse+reserialize: an Okta assertion
    carries an enveloped XML signature, and re-serializing (namespace reordering,
    whitespace) would break signature validation. We preserve the original bytes.
    """
    if not response_xml:
        return None
    # Find the assertion's element name, honoring whatever prefix Okta used
    # (saml:, saml2:, or none).
    m = re.search(r"<(?:([\w.\-]+):)?Assertion[\s>]", response_xml)
    if not m:
        return None
    prefix = m.group(1)
    tag = f"{prefix}:Assertion" if prefix else "Assertion"
    open_tag = f"<{tag}"
    close_tag = f"</{tag}>"
    start = response_xml.find(open_tag)
    end = response_xml.find(close_tag)
    if start == -1 or end == -1:
        return None
    return response_xml[start:end + len(close_tag)]


def process_acs(request) -> dict:
    """Validate the SAMLResponse at the ACS endpoint.

    Returns a dict describing the authenticated identity plus the preserved
    assertion material. Raises ValueError on a validation failure.
    """
    auth = init_auth(request)
    auth.process_response()
    errors = auth.get_errors()
    if errors:
        reason = auth.get_last_error_reason()
        raise ValueError(f"SAML validation failed: {errors} — {reason}")
    if not auth.is_authenticated():
        raise ValueError("SAML response was not authenticated")

    raw_saml_response = request.form.get("SAMLResponse", "")   # base64 as posted
    # Decode the POSTed response to its exact original bytes (HTTP-POST binding is
    # base64 only, not deflated) so the sliced assertion keeps a valid signature.
    try:
        response_xml = base64.b64decode(raw_saml_response).decode("utf-8")
    except Exception:
        response_xml = auth.get_last_response_xml()      # fallback
    assertion_xml = _extract_assertion_xml(response_xml)

    return {
        "name_id": auth.get_nameid(),
        "name_id_format": auth.get_nameid_format(),
        "idp_issuer": config.OKTA_SAML_IDP_ISSUER,
        "sp_entity_id": config.SP_ENTITY_ID,
        "attributes": auth.get_attributes(),
        "session_index": auth.get_session_index(),
        # --- preserved for the ID-JAG exchange ---
        "assertion_xml": assertion_xml,
        "raw_saml_response_b64": raw_saml_response,
    }


def assertion_subject_token(identity: dict) -> str:
    """Base64-encode the SAML assertion for the saml2-bearer `assertion` param.

    Okta's saml2-bearer grant expects standard base64 (not URL-safe). Set
    ASSERTION_B64URL=1 to switch to base64url if a given endpoint wants that.
    """
    assertion_xml = identity.get("assertion_xml")
    if not assertion_xml:
        raise ValueError("No SAML assertion was preserved from login")
    raw = assertion_xml.encode("utf-8")
    if config.ASSERTION_B64URL:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return base64.b64encode(raw).decode("ascii")


def get_sp_metadata() -> tuple[str, list]:
    """Return (xml, errors) for the SP metadata document."""
    from onelogin.saml2.settings import OneLogin_Saml2_Settings

    settings = OneLogin_Saml2_Settings(config.saml_settings(), sp_validation_only=True)
    metadata = settings.get_sp_metadata()
    errors = settings.validate_metadata(metadata)
    return metadata, errors

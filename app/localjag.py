"""Local ID-JAG minter (XAA_MODE=local).

Simulates the step Okta performs: takes the SAML-authenticated identity and
mints a spec-correct ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant-04)
signed by a locally-held RSA key. Everything except the signer is real — the
`sub_id` is built from the actual SAML NameID captured at login.

This unblocks Phase 2 (Keycloak validates the JAG via jwt-bearer): Keycloak
fetches our public key from the JWKS endpoint (see server.py) and verifies the
signature exactly as it would verify Okta's.
"""
import base64
import time
import uuid
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from . import config

_private_pem: bytes | None = None


def _key_path() -> Path:
    p = Path(config.LOCAL_SIGNING_KEY_FILE)
    return p if p.is_absolute() else config.BASE_DIR / p


def _load_or_create_key() -> bytes:
    """Return the RSA private key PEM, generating + persisting one if absent."""
    global _private_pem
    if _private_pem is not None:
        return _private_pem
    path = _key_path()
    if path.exists():
        _private_pem = path.read_bytes()
        return _private_pem
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_private_pem)
    return _private_pem


def _b64u_uint(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def public_jwk() -> dict:
    """Public key as a JWK (for the JWKS endpoint Keycloak will fetch)."""
    key = serialization.load_pem_private_key(_load_or_create_key(), password=None)
    nums = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": config.LOCAL_KID,
        "n": _b64u_uint(nums.n),
        "e": _b64u_uint(nums.e),
    }


def _email_of(identity: dict) -> str | None:
    attrs = identity.get("attributes") or {}
    for k in ("email", "Email", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"):
        v = attrs.get(k)
        if v:
            return v[0] if isinstance(v, list) else v
    nid = identity.get("name_id")
    return nid if nid and "@" in nid else None


def mint(identity: dict) -> tuple[str, dict, dict]:
    """Return (id_jag_jwt, claims, header) for the given SAML identity."""
    now = int(time.time())
    sub_id = {
        "format": "saml-nameid",
        "issuer": identity.get("idp_issuer"),
        "nameid": identity.get("name_id"),
        "nameid_format": identity.get("name_id_format"),
        "sp_name_qualifier": identity.get("sp_entity_id"),
    }
    claims = {
        "iss": config.LOCAL_ISSUER,
        # Keycloak resolves its user by federated identity (idp, sub); LOCAL_SUB
        # lets that be a stable value while the real NameID stays in sub_id.
        "sub": config.LOCAL_SUB or identity.get("name_id"),
        "sub_id": sub_id,
        "aud": config.RESOURCE_AS_ISSUER,
        "client_id": config.LOCAL_CLIENT_ID,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + config.ID_JAG_TTL,
        "scope": config.REQUESTED_SCOPE,
    }
    email = _email_of(identity)
    if email:
        claims["email"] = email
    header = {"typ": config.ID_JAG_TYP, "alg": "RS256", "kid": config.LOCAL_KID}
    token = jwt.encode(claims, _load_or_create_key(), algorithm="RS256", headers=header)
    return token, claims, header

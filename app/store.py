"""Tiny in-process server-side session store.

The SAML assertion we preserve is far larger than the 4 KB limit of Flask's
default client-side cookie session, so we keep per-session data here on the
server and put only a short random `sid` in the cookie.

In-memory only: fine for this single-process demo; state resets on restart.
"""
import secrets

_DATA: dict[str, dict] = {}


def new_sid() -> str:
    return secrets.token_urlsafe(16)


def get_all(sid: str) -> dict:
    return _DATA.get(sid, {})


def put(sid: str, key: str, value) -> None:
    _DATA.setdefault(sid, {})[key] = value


def drop(sid: str, key: str) -> None:
    _DATA.get(sid, {}).pop(key, None)


def clear(sid: str) -> None:
    _DATA.pop(sid, None)

"""Flask app: SAML SSO -> dashboard -> (button) -> ID-JAG exchange.

Run:  flask --app app.server run --port 4141

Session data (which includes the large raw SAML assertion) lives server-side in
`store`; the cookie only carries a short `sid`.
"""
from flask import (
    Flask,
    Response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import config, gateway, keycloak, saml, store, xaa

app = Flask(__name__)
app.secret_key = config.FLASK_SECRET_KEY


def _sid() -> str:
    """Return the caller's server-side session id, creating one if needed."""
    sid = session.get("sid")
    if not sid:
        sid = store.new_sid()
        session["sid"] = sid
    return sid


@app.get("/")
def index():
    if store.get_all(_sid()).get("identity"):
        return redirect(url_for("dashboard"))
    return render_template("index.html", base_url=config.BASE_URL)


@app.get("/login")
def login():
    """Start SP-initiated SAML login (redirect to Okta)."""
    return redirect(saml.build_login_redirect(request, return_to="/dashboard"))


@app.post("/saml/acs")
def saml_acs():
    """Consume Okta's signed SAMLResponse. No token exchange happens here."""
    try:
        identity = saml.process_acs(request)
    except ValueError as e:
        return render_template("index.html", base_url=config.BASE_URL, error=str(e)), 400
    sid = _sid()
    store.put(sid, "identity", identity)
    store.drop(sid, "idjag_trace")        # clear any prior exchange result
    return redirect(url_for("dashboard"))


@app.get("/dashboard")
def dashboard():
    data = store.get_all(_sid())
    if not data.get("identity"):
        return redirect(url_for("index"))
    return render_template(
        "dashboard.html",
        identity=data["identity"],
        trace=data.get("idjag_trace"),
        resource=data.get("resource_trace"),
        gateway=data.get("gateway_trace"),
        cfg=config,
    )


@app.post("/xaa/id-jag")
def get_idjag():
    """The 'Get ID-JAG' button. Runs the exchange, stores the trace, re-renders."""
    sid = _sid()
    identity = store.get_all(sid).get("identity")
    if not identity:
        return redirect(url_for("index"))
    store.put(sid, "idjag_trace", xaa.get_id_jag(identity))
    store.drop(sid, "resource_trace")     # invalidate any prior resource call
    return redirect(url_for("dashboard"))


@app.post("/resource/call")
def call_resource():
    """Exchange the ID-JAG at Keycloak, then call the resource."""
    sid = _sid()
    trace = store.get_all(sid).get("idjag_trace") or {}
    id_jag = trace.get("id_jag")
    store.put(sid, "resource_trace", keycloak.exchange_and_call(id_jag))
    return redirect(url_for("dashboard"))


@app.post("/gateway/call")
def call_via_gateway():
    """One request through agentgateway; IT runs the three exchanges, not this app."""
    sid = _sid()
    identity = store.get_all(sid).get("identity")
    if not identity:
        return redirect(url_for("index"))
    store.put(sid, "gateway_trace", gateway.call_resource(identity))
    return redirect(url_for("dashboard"))


@app.get("/xaa/probe")
def probe():
    """Debug: try the leg-1 (SAML->refresh) permutations against Okta, return JSON."""
    import json

    identity = store.get_all(_sid()).get("identity")
    if not identity:
        return redirect(url_for("index"))
    out = {
        "meta": {
            "token_endpoint": config.OKTA_TOKEN_ENDPOINT,
            "client_id": config.OKTA_XAA_CLIENT_ID,
            "client_auth": config.XAA_CLIENT_AUTH,
            "nameid": identity.get("name_id"),
            "note": "leg-1 (SAML assertion -> refresh/access token) permutations",
        },
        "results": xaa.probe_leg1(identity),
    }
    return Response(json.dumps(out, indent=2), mimetype="application/json")


@app.get("/xaa/probe2")
def probe2():
    """Debug: from one login, try several leg-2 (refresh->id-jag) audience values."""
    import json

    identity = store.get_all(_sid()).get("identity")
    if not identity:
        return redirect(url_for("index"))
    return Response(json.dumps(xaa.probe_leg2(identity), indent=2), mimetype="application/json")


@app.get("/logout")
def logout():
    store.clear(_sid())
    session.clear()
    return redirect(url_for("index"))


@app.get("/me")
def me():
    """Debug: JSON dump of the stored SAML identity (assertion truncated)."""
    identity = dict(store.get_all(_sid()).get("identity") or {})
    for k in ("assertion_xml", "raw_saml_response_b64"):
        if identity.get(k):
            identity[k] = f"<{len(identity[k])} chars omitted>"
    return identity


@app.get("/.well-known/jwks.json")
def jwks():
    """Public keys for verifying locally-minted ID-JAGs (XAA_MODE=local).

    Keycloak fetches this to validate the JAG signature, exactly as it
    would validate Okta's JWKS.
    """
    from . import localjag

    return {"keys": [localjag.public_jwk()]}


@app.get("/saml/metadata")
def metadata():
    xml, errors = saml.get_sp_metadata()
    if errors:
        return Response(f"Invalid SP metadata: {errors}", status=500)
    return Response(xml, mimetype="text/xml")

"""Domain Exposure — Flask server and JSON API.

Local, single-tenant tool. Delegated sign-in is server-side (MSAL, PKCE); the
token cache lives in the user's session only. A run with no sign-in still works:
the tenant sources report `not_authorised` and everything attributes via public
signals (external hoster / unattributed).
"""
from __future__ import annotations

import os
from dataclasses import replace

from flask import (
    Flask,
    jsonify,
    redirect,
    request,
    send_from_directory,
)

from domainexp import auth
from domainexp.config import ARM_SCOPE, load_config
from domainexp.imports import SNIPPETS
from domainexp.pipeline import Tokens, _fetch_sources, run_scan
from domainexp.sources.domains import fetch_verified_domains

try:
    import msal  # type: ignore
except Exception:  # pragma: no cover
    msal = None  # type: ignore

CONFIG = load_config()
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

app = Flask(__name__, static_folder=None)
app.secret_key = CONFIG.secret_key

# In-memory run store (this is a local tool; nothing is persisted to disk).
_RUNS: dict = {}


# ── delegated auth state (server-side) ────────────────────────────────────
# Kept in process memory, not in the session cookie: the MSAL token cache
# (access + refresh + id tokens) is far larger than the browser's 4 KB cookie
# limit, so a cookie-backed cache is silently dropped and sign-in never sticks.
# This is a local, single-user tool bound to 127.0.0.1, so one in-memory cache
# is appropriate — and tokens never touch disk.

_TOKEN_CACHE = msal.SerializableTokenCache() if msal else None
_LIVE = {"client_id": "", "tenant_id": ""}
_FLOWS: dict = {}  # auth-code flow keyed by its state, for the callback


def _cfg():
    """Config with client/tenant from the UI (falling back to the environment)."""
    return replace(
        CONFIG,
        client_id=_LIVE["client_id"] or CONFIG.client_id,
        tenant_id=_LIVE["tenant_id"] or CONFIG.tenant_id,
    )


# ── static ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/static/<path:path>")
def static_files(path):
    return send_from_directory(STATIC_DIR, path)


# ── auth ──────────────────────────────────────────────────────────────────

@app.route("/api/me")
def api_me():
    cfg = _cfg()
    account = None
    error = ""
    if cfg.configured:
        try:
            account = auth.signed_in_account(cfg, _TOKEN_CACHE)
        except Exception as exc:  # bad tenant / authority unreachable — don't 500
            error = str(exc).split(".")[0]
    return jsonify(
        {
            "configured": cfg.configured,
            "signed_in": bool(account),
            "account": account.get("username") if account else "",
            "client_id": cfg.client_id,
            "tenant_id": cfg.tenant_id,
            "error": error,
        }
    )


def _source_json(r):
    return {
        "name": r.name,
        "status": r.status.value,
        "count": getattr(r, "count", 0) or 0,
        "reason": getattr(r, "reason", "") or "",
    }


@app.route("/api/sources")
def api_sources():
    """Pull the live sources once (no scan) so their status shows right after
    sign-in — not only the signed-in user and the domain list."""
    cfg = _cfg()
    account = None
    if cfg.configured:
        try:
            account = auth.signed_in_account(cfg, _TOKEN_CACHE)
        except Exception:
            account = None
    if not account:
        return jsonify({"signed_in": False, "sources": []})
    g, _ = auth.graph_token(cfg, _TOKEN_CACHE)
    a, _ = auth.arm_token(cfg, _TOKEN_CACHE)
    _, _, _, results = _fetch_sources(CONFIG, Tokens(graph=g, arm=a))
    dt, _ = auth.domain_token(cfg, _TOKEN_CACHE)
    _, dres = fetch_verified_domains(dt)
    return jsonify({
        "signed_in": True,
        "account": account.get("username", ""),
        "sources": [_source_json(r) for r in results] + [_source_json(dres)],
    })


@app.route("/api/domains")
def api_domains():
    """When signed in, the tenant's verified custom domains (for the picker)."""
    cfg = _cfg()
    token = None
    if cfg.configured:
        try:
            token, _ = auth.domain_token(cfg, _TOKEN_CACHE)
        except Exception:
            token = None
    if not token and cfg.configured:
        # Signed in but no domain token → the scope isn't consented, which is a
        # different (and more actionable) answer than "not signed in".
        account = None
        try:
            account = auth.signed_in_account(cfg, _TOKEN_CACHE)
        except Exception:
            account = None
        if account:
            return jsonify({
                "domains": [], "status": "not_authorised",
                "reason": "Domain.Read.All is missing — add it to the app registration and grant admin consent",
            })
    domains, res = fetch_verified_domains(token)
    return jsonify({"domains": domains, "status": res.status.value, "reason": res.reason or ""})


@app.route("/auth/login")
def auth_login():
    _LIVE["client_id"] = (request.args.get("client_id") or "").strip() or _LIVE["client_id"]
    _LIVE["tenant_id"] = (request.args.get("tenant") or "").strip()
    cfg = _cfg()
    if not cfg.configured:
        return "A Client ID is required — enter it in the live panel or set DOMAINEXP_CLIENT_ID.", 400
    # Azure Resource Manager is a separate token audience — consent to it in its
    # own sign-in (?azure=1), otherwise the default Graph scopes are requested.
    scopes = [ARM_SCOPE] if request.args.get("azure") else None
    try:
        flow = auth.build_auth_code_flow(cfg, scopes=scopes)
    except Exception as exc:
        msg = str(exc)
        if "90002" in msg or "Unable to get authority" in msg:
            return ("Tenant not found — check the Tenant ID, or leave it blank to use the "
                    "app registration's home tenant."), 400
        return f"Sign-in setup failed: {msg}", 400
    _FLOWS[flow["state"]] = flow
    return redirect(flow["auth_uri"])


@app.route("/auth/callback")
def auth_callback():
    cfg = _cfg()
    flow = _FLOWS.pop(request.args.get("state", ""), {})
    try:
        result = auth.complete_auth_code_flow(cfg, _TOKEN_CACHE, flow, request.args)
    except Exception as exc:
        return f"Sign-in failed: {exc}", 400
    if "error" in result:
        return f"Sign-in failed: {result.get('error_description', result['error'])}", 400
    return redirect("/")


@app.route("/auth/logout")
def auth_logout():
    global _TOKEN_CACHE
    _TOKEN_CACHE = msal.SerializableTokenCache() if msal else None
    _LIVE["client_id"] = ""
    _LIVE["tenant_id"] = ""
    _FLOWS.clear()
    return redirect("/")


# ── scan ──────────────────────────────────────────────────────────────────

@app.route("/api/snippets")
def api_snippets():
    """Copy-paste export snippets for the import panels."""
    return jsonify(SNIPPETS)


@app.route("/api/threats")
def api_threats():
    """Threat profiles (verified facts + references) for the Act-now picker."""
    from domainexp.threats import profile_meta
    return jsonify({"profiles": profile_meta()})


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(force=True, silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "a url or domain is required (or 'demo')"}), 400

    # Import mode: raw export text supplied by the operator.
    imports = data.get("imports") or None
    if imports and not any((imports.get(k) or "").strip() for k in ("defender", "azure", "entra")):
        imports = None

    tokens = Tokens()
    cfg = _cfg()
    if url.lower() != "demo" and not imports and cfg.configured:
        g, _ = auth.graph_token(cfg, _TOKEN_CACHE)
        a, _ = auth.arm_token(cfg, _TOKEN_CACHE)
        tokens = Tokens(graph=g, arm=a)

    run = run_scan(url, CONFIG, tokens, imports=imports)
    _RUNS[run.id] = run
    return jsonify(run.to_dict())


@app.route("/api/scan/<run_id>")
def api_scan_get(run_id):
    run = _RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    return jsonify(run.to_dict())


@app.route("/api/scan/<run_id>/export")
def api_scan_export(run_id):
    run = _RUNS.get(run_id)
    if not run:
        return jsonify({"error": "unknown run"}), 404
    resp = jsonify(run.to_dict())
    resp.headers["Content-Disposition"] = f"attachment; filename=domain-exposure-{run_id}.json"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=CONFIG.port, debug=bool(os.environ.get("DOMAINEXP_DEBUG")))

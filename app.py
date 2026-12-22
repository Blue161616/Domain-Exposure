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
    session,
)

from domainexp import auth
from domainexp.config import load_config
from domainexp.imports import SNIPPETS
from domainexp.pipeline import Tokens, run_scan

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


# ── token cache (per session) ─────────────────────────────────────────────

def _load_cache():
    cache = msal.SerializableTokenCache() if msal else None
    blob = session.get("token_cache")
    if cache is not None and blob:
        cache.deserialize(blob)
    return cache


def _save_cache(cache) -> None:
    if cache is not None and cache.has_state_changed:
        session["token_cache"] = cache.serialize()


def _session_config():
    """Config with client/tenant overridden by what the UI supplied (falling
    back to the environment), so no env vars are required to sign in."""
    return replace(
        CONFIG,
        client_id=session.get("client_id") or CONFIG.client_id,
        tenant_id=session.get("tenant_id") or CONFIG.tenant_id,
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
    cfg = _session_config()
    cache = _load_cache()
    account = auth.signed_in_account(cfg, cache) if cfg.configured else None
    return jsonify(
        {
            "configured": cfg.configured,
            "signed_in": bool(account),
            "account": account.get("username") if account else "",
            "client_id": cfg.client_id,
            "tenant_id": cfg.tenant_id,
        }
    )


@app.route("/auth/login")
def auth_login():
    cid = (request.args.get("client_id") or "").strip()
    tid = (request.args.get("tenant") or "").strip()
    if cid:
        session["client_id"] = cid
    if tid:
        session["tenant_id"] = tid
    cfg = _session_config()
    if not cfg.configured:
        return "A Client ID is required — enter it in the live panel or set DOMAINEXP_CLIENT_ID.", 400
    flow = auth.build_auth_code_flow(cfg)
    session["auth_flow"] = flow
    return redirect(flow["auth_uri"])


@app.route("/auth/callback")
def auth_callback():
    cfg = _session_config()
    cache = _load_cache()
    flow = session.get("auth_flow", {})
    try:
        result = auth.complete_auth_code_flow(cfg, cache, flow, request.args)
    except Exception as exc:
        return f"Sign-in failed: {exc}", 400
    if "error" in result:
        return f"Sign-in failed: {result.get('error_description', result['error'])}", 400
    _save_cache(cache)
    session.pop("auth_flow", None)
    return redirect("/")


@app.route("/auth/logout")
def auth_logout():
    session.clear()
    return redirect("/")


# ── scan ──────────────────────────────────────────────────────────────────

@app.route("/api/snippets")
def api_snippets():
    """Copy-paste export snippets for the import panels."""
    return jsonify(SNIPPETS)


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
    cfg = _session_config()
    if url.lower() != "demo" and not imports and cfg.configured:
        cache = _load_cache()
        g, _ = auth.graph_token(cfg, cache)
        a, _ = auth.arm_token(cfg, cache)
        tokens = Tokens(graph=g, arm=a)
        _save_cache(cache)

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

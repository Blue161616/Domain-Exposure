"""Delegated Microsoft Entra auth (MSAL), single-tenant, secretless (PKCE).

One sign-in consents to Microsoft Graph and Azure Resource Manager. Tokens are
acquired per resource from the cached account. This module stays Flask-agnostic:
the caller owns the MSAL token cache (serialised into the user's session) and
passes it in.
"""
from __future__ import annotations

try:
    import msal  # type: ignore
except Exception:  # pragma: no cover
    msal = None  # type: ignore

from .config import ARM_SCOPE, GRAPH_SCOPES, Config

# Graph delegated scopes used for Graph calls (single resource).
_GRAPH_API_SCOPES = ["Policy.Read.All", "ThreatHunting.Read.All"]
# Domain.Read.All needs admin consent, so it is acquired on its own (silently):
# a token is only issued when the app registration has admin consent for it.
_DOMAIN_SCOPES = ["Domain.Read.All"]


def build_msal_app(config: Config, cache=None):
    if msal is None:
        raise RuntimeError("msal is not installed")
    return msal.PublicClientApplication(
        config.client_id, authority=config.authority, token_cache=cache
    )


def build_auth_code_flow(config: Config, cache=None, scopes=None) -> dict:
    """Start the auth-code flow. Graph and ARM are different token audiences and
    AAD issues one token per resource, so each resource is consented in its own
    sign-in: the default is the Graph scopes, and Azure uses ``[ARM_SCOPE]``."""
    app = build_msal_app(config, cache)
    scopes = list(scopes) if scopes else list(GRAPH_SCOPES)
    return app.initiate_auth_code_flow(scopes, redirect_uri=config.redirect_uri)


def complete_auth_code_flow(config: Config, cache, flow: dict, auth_response: dict) -> dict:
    app = build_msal_app(config, cache)
    return app.acquire_token_by_auth_code_flow(flow, auth_response)


def signed_in_account(config: Config, cache):
    app = build_msal_app(config, cache)
    accounts = app.get_accounts()
    return accounts[0] if accounts else None


def _acquire(config: Config, cache, scopes: list[str]) -> tuple[str | None, str]:
    app = build_msal_app(config, cache)
    accounts = app.get_accounts()
    if not accounts:
        return None, "not signed in"
    result = app.acquire_token_silent(scopes, account=accounts[0])
    if not result or "access_token" not in result:
        return None, "token unavailable — sign in again or grant consent"
    return result["access_token"], ""


def graph_token(config: Config, cache) -> tuple[str | None, str]:
    return _acquire(config, cache, _GRAPH_API_SCOPES)


def arm_token(config: Config, cache) -> tuple[str | None, str]:
    return _acquire(config, cache, [ARM_SCOPE])


def domain_token(config: Config, cache) -> tuple[str | None, str]:
    return _acquire(config, cache, _DOMAIN_SCOPES)

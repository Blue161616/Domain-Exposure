"""Runtime configuration, read from the environment.

Nothing secret is required to run in demo mode. The Entra values are only
needed for a real (tenant-reading) run.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _csv(name: str) -> list[str]:
    raw = os.environ.get(name, "") or ""
    return [p.strip() for p in raw.split(",") if p.strip()]


@dataclass
class Config:
    tenant_id: str = ""
    client_id: str = ""
    redirect_uri: str = "http://127.0.0.1:5057/auth/callback"
    port: int = 5057
    secret_key: str = "change-me-dev-only"
    azure_subscriptions: list[str] = field(default_factory=list)
    seed_apexes: list[str] = field(default_factory=list)
    subfinder_path: str = ""

    @property
    def authority(self) -> str:
        # A single-tenant app registration is still bound to its home tenant even
        # with the "organizations" authority, so a blank tenant is acceptable.
        return f"https://login.microsoftonline.com/{self.tenant_id or 'organizations'}"

    @property
    def configured(self) -> bool:
        """True when a real sign-in is possible. The client id is the only hard
        requirement; the tenant may be supplied or left to the app registration."""
        return bool(self.client_id)


def load_config() -> Config:
    return Config(
        tenant_id=os.environ.get("DOMAINEXP_TENANT_ID", "").strip(),
        client_id=os.environ.get("DOMAINEXP_CLIENT_ID", "").strip(),
        redirect_uri=os.environ.get(
            "DOMAINEXP_REDIRECT_URI", "http://127.0.0.1:5057/auth/callback"
        ).strip(),
        port=int(os.environ.get("DOMAINEXP_PORT", "5057") or "5057"),
        secret_key=os.environ.get("DOMAINEXP_SECRET_KEY", "change-me-dev-only"),
        azure_subscriptions=_csv("DOMAINEXP_AZURE_SUBSCRIPTIONS"),
        seed_apexes=_csv("DOMAINEXP_SEED_APEXES"),
        subfinder_path=os.environ.get("DOMAINEXP_SUBFINDER", "").strip(),
    )


# Delegated scopes, grouped by token audience.
# Sign-in scopes — all user-consentable, so a non-admin Global Reader can sign in.
# Domain.Read.All is NOT here: it needs admin consent and would block sign-in; it
# is requested silently for the domain picker and simply yields nothing if not
# admin-consented on the app registration.
GRAPH_SCOPES = ["User.Read", "Policy.Read.All", "ThreatHunting.Read.All"]
ARM_SCOPE = "https://management.azure.com/user_impersonation"

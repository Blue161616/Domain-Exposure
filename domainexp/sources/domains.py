"""Live source: the tenant's verified public domains (Microsoft Graph /domains).

Used to populate the scan-target picker when signed in. Global Reader carries
``Domain.Read.All``. The default ``*.onmicrosoft.com`` domain is excluded — the
picker is for the organisation's real, externally-facing domains.
"""
from __future__ import annotations

import requests

from ..model import SourceResult, SourceStatus

GRAPH = "https://graph.microsoft.com/v1.0"


def select_verified(values) -> list[str]:
    """Pure filter: Graph domain objects → sorted verified custom domains.

    Drops unverified domains and the ``*.onmicrosoft.com`` tenant default (the
    'not Microsoft' rule), case-insensitively and de-duplicated."""
    out: set[str] = set()
    for d in values or []:
        dom = (d.get("id") or "").lower().strip()
        if dom and d.get("isVerified") and not dom.endswith(".onmicrosoft.com"):
            out.add(dom)
    return sorted(out)


def fetch_verified_domains(graph_token: str | None):
    name = "verified_domains"
    if not graph_token:
        return [], SourceResult(name, SourceStatus.NOT_AUTHORISED, "not signed in")
    try:
        resp = requests.get(
            f"{GRAPH}/domains?$select=id,isVerified,isDefault",
            headers={"Authorization": f"Bearer {graph_token}"},
            timeout=20,
        )
    except requests.RequestException as exc:
        return [], SourceResult(name, SourceStatus.ERROR, str(exc))
    if resp.status_code == 403:
        return [], SourceResult(name, SourceStatus.NOT_AUTHORISED, "Domain.Read.All not consented")
    if resp.status_code != 200:
        return [], SourceResult(name, SourceStatus.ERROR, f"graph returned {resp.status_code}")
    domains = select_verified(resp.json().get("value", []))
    return domains, SourceResult(name, SourceStatus.OK, count=len(domains))

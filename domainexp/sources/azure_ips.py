"""Azure public IPs via Azure Resource Graph (ARM, delegated token).

Needs the signed-in user to hold Azure RBAC **Reader** on the subscriptions —
Entra Global Reader grants nothing in Azure RBAC, so a 403 here means "add
Reader", not "no public IPs".
"""
from __future__ import annotations

import requests

from ..model import SourceResult, SourceStatus

_NAME = "azure_public_ips"
_ENDPOINT = (
    "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
    "?api-version=2021-03-01"
)
# Public IP resources, joined to their subscription name and tagged owner so the
# dashboard can show a real owner instead of a subscription GUID.
_QUERY = (
    "Resources "
    "| where type =~ 'microsoft.network/publicipaddresses' "
    "| where isnotempty(properties.ipAddress) "
    "| extend owner = tostring(tags['owner']) "
    "| join kind=leftouter (ResourceContainers "
    "| where type =~ 'microsoft.resources/subscriptions' "
    "| project subscriptionId, subName = name) on subscriptionId "
    "| project id, ip = tostring(properties.ipAddress), "
    "sub = subscriptionId, subName, owner, name"
)


def fetch_azure_public_ips(token, subscriptions=None, timeout=60):
    """Return ({ip: {resource_id, subscription, name}}, SourceResult)."""
    if not token:
        return {}, SourceResult(_NAME, SourceStatus.NOT_AUTHORISED, "no Azure (ARM) token — not signed in")

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    out: dict[str, dict] = {}
    options = {"resultFormat": "objectArray", "$top": 1000}
    body: dict = {"query": _QUERY, "options": options}
    if subscriptions:
        body["subscriptions"] = subscriptions

    try:
        while True:
            resp = requests.post(_ENDPOINT, headers=headers, json=body, timeout=timeout)
            if resp.status_code in (401, 403):
                return {}, SourceResult(
                    _NAME,
                    SourceStatus.NOT_AUTHORISED,
                    f"Azure RBAC Reader required on the subscriptions (HTTP {resp.status_code})",
                )
            if resp.status_code != 200:
                return out, SourceResult(
                    _NAME, SourceStatus.ERROR, f"HTTP {resp.status_code}: {resp.text[:200]}"
                )
            data = resp.json()
            rows = data.get("data", [])
            # objectArray → list of dicts; guard against the columns/rows shape too.
            if isinstance(rows, dict) and "rows" in rows:
                cols = [c["name"] for c in rows.get("columns", [])]
                rows = [dict(zip(cols, r)) for r in rows.get("rows", [])]
            for row in rows:
                ip = (row.get("ip") or "").strip()
                if ip:
                    out[ip] = {
                        "resource_id": row.get("id", ""),
                        "subscription": row.get("sub", ""),
                        "subscription_name": row.get("subName", "") or "",
                        "owner_tag": row.get("owner", "") or "",
                        "name": row.get("name", ""),
                    }
            skip = data.get("$skipToken")
            if not skip:
                break
            options["$skipToken"] = skip
        return out, SourceResult(_NAME, SourceStatus.OK, count=len(out))
    except requests.RequestException as exc:
        return out, SourceResult(_NAME, SourceStatus.ERROR, str(exc))

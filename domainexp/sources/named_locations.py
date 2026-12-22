"""Entra trusted named locations via Microsoft Graph (delegated Policy.Read.All).

Returns the CIDR ranges of every IP named location marked ``isTrusted``.
"""
from __future__ import annotations

import requests

from ..model import SourceResult, SourceStatus

_NAME = "trusted_named_locations"
_ENDPOINT = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations"


def fetch_trusted_named_locations(token, timeout=30):
    """Return ([(cidr, display_name)], SourceResult)."""
    if not token:
        return [], SourceResult(_NAME, SourceStatus.NOT_AUTHORISED, "no Graph token — not signed in")

    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    ranges: list[tuple[str, str]] = []
    url = _ENDPOINT
    try:
        while url:
            resp = requests.get(url, headers=headers, timeout=timeout)
            if resp.status_code in (401, 403):
                return [], SourceResult(
                    _NAME,
                    SourceStatus.NOT_AUTHORISED,
                    f"Policy.Read.All required (HTTP {resp.status_code})",
                )
            if resp.status_code != 200:
                return ranges, SourceResult(
                    _NAME, SourceStatus.ERROR, f"HTTP {resp.status_code}: {resp.text[:200]}"
                )
            data = resp.json()
            for loc in data.get("value", []):
                if "ipNamedLocation" not in (loc.get("@odata.type", "") or ""):
                    continue
                if not loc.get("isTrusted"):
                    continue
                name = loc.get("displayName", "") or "trusted location"
                for rng in loc.get("ipRanges", []) or []:
                    cidr = (rng.get("cidrAddress") or "").strip()
                    if cidr:
                        ranges.append((cidr, name))
            url = data.get("@odata.nextLink")
        return ranges, SourceResult(_NAME, SourceStatus.OK, count=len(ranges))
    except requests.RequestException as exc:
        return ranges, SourceResult(_NAME, SourceStatus.ERROR, str(exc))

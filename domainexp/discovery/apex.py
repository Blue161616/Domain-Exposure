"""Registrable-domain derivation, subdomain fallback and related-apex pivot.

Related-apex discovery is **best-effort**: no passive method is complete. The
seed apex and any operator-supplied apexes are always included; an optional
organisation-name pivot (certificate transparency) can widen the set. Absence is
never reported as proof that no other apex exists.
"""
from __future__ import annotations

import re

try:
    import tldextract  # type: ignore
    _extract = tldextract.TLDExtract(suffix_list_urls=())  # offline PSL snapshot
except Exception:  # pragma: no cover
    _extract = None

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore

_HOST_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$", re.I)


def _strip(value: str) -> str:
    value = (value or "").strip()
    value = re.sub(r"^[a-z]+://", "", value, flags=re.I)
    value = value.split("/")[0].split("@")[-1].split(":")[0]
    return value.strip().lower()


def registrable_domain(value: str) -> str:
    """Derive the registrable apex from a URL or host, e.g.
    ``https://app.contoso.co.uk/x`` -> ``contoso.co.uk``."""
    host = _strip(value)
    if _extract is not None:
        ext = _extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    # crude fallback: last two labels
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def hostname_of(value: str) -> str:
    return _strip(value)


def _crtsh_json(query: str, timeout: float = 20.0):
    if requests is None:
        return None
    url = f"https://crt.sh/?q={query}&output=json"
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "domain-exposure"})
        if resp.status_code != 200:
            return None
        return resp.json()
    except Exception:
        return None


def crtsh_subdomains(apex: str, timeout: float = 20.0) -> list[str]:
    """Fallback subdomain source when subfinder is unavailable."""
    data = _crtsh_json(f"%25.{apex}", timeout)
    if not data:
        return []
    names: set[str] = set()
    for row in data:
        for nm in (row.get("name_value", "") or "").splitlines():
            nm = nm.strip().lower().lstrip("*.")
            if nm and _HOST_RE.match(nm) and nm.endswith(apex):
                names.add(nm)
    return sorted(names)


def discover_apexes(seed_apex: str, seeds=None, org: str = "", timeout: float = 20.0) -> list[str]:
    """Return the seed apex, operator seeds, and (if ``org`` given) apexes found
    via a certificate-transparency organisation search."""
    apexes: set[str] = set()
    if seed_apex:
        apexes.add(seed_apex.lower())
    for s in seeds or []:
        reg = registrable_domain(s)
        if reg:
            apexes.add(reg)
    if org:
        data = _crtsh_json(requests.utils.quote(org) if requests else org, timeout)
        for row in data or []:
            for nm in (row.get("name_value", "") or "").splitlines():
                reg = registrable_domain(nm)
                if reg and _HOST_RE.match(reg):
                    apexes.add(reg)
    return sorted(apexes)

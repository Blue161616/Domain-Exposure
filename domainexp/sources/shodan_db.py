"""Best-effort software/exposure enrichment via Shodan InternetDB (free, no key).

InternetDB (https://internetdb.shodan.io/<ip>) returns Shodan's *own* prior scan
data for an IP — open ports, CPEs (software), known CVEs, tags. We query Shodan,
never the target, so the passive guarantee holds. The public IPs are sent to
Shodan (an external lookup, like the geo map). Results are cached per process and
every failure is silent — the table simply shows less.
"""
from __future__ import annotations

import concurrent.futures as cf
import threading

import requests

_CACHE: dict[str, dict] = {}
_LOCK = threading.Lock()
_ENDPOINT = "https://internetdb.shodan.io/{ip}"

# Tidy a few product tokens whose title-case looks wrong.
_PRETTY = {
    "Iis": "IIS", "Http Server": "HTTP Server", "Openssh": "OpenSSH",
    "Nginx": "nginx", "Openresty": "OpenResty", "Php": "PHP",
    "Mysql": "MySQL", "Postgresql": "PostgreSQL", "Vsftpd": "vsftpd",
    "Exim Smtp": "Exim", "Litespeed": "LiteSpeed",
}


def friendly_cpe(cpe: str) -> str:
    """A CPE URI → a readable 'Vendor Product version' label."""
    s = (cpe or "").strip().lower()
    vendor = product = version = ""
    if s.startswith("cpe:2.3:"):
        p = s.split(":")  # cpe:2.3:part:vendor:product:version:...
        vendor = p[3] if len(p) > 3 else ""
        product = p[4] if len(p) > 4 else ""
        version = p[5] if len(p) > 5 else ""
    elif s.startswith("cpe:/"):
        p = s[5:].split(":")  # part:vendor:product:version
        vendor = p[1] if len(p) > 1 else ""
        product = p[2] if len(p) > 2 else ""
        version = p[3] if len(p) > 3 else ""
    else:
        return (cpe or "").strip()
    vendor = vendor.replace("_", " ").strip()
    product = product.replace("_", " ").strip()
    version = "" if version in ("", "*", "-") else version
    if not product and not vendor:
        return (cpe or "").strip()
    label = product.title()
    if vendor and vendor not in product:
        label = f"{vendor.title()} {product.title()}".strip()
    for a, b in _PRETTY.items():
        label = label.replace(a, b)
    return (f"{label} {version}" if version else label).strip()


def software_from_cpes(cpes) -> list[str]:
    out: list[str] = []
    for c in cpes or []:
        name = friendly_cpe(c)
        if name and name not in out:
            out.append(name)
    return out


def _one(ip: str, timeout: float) -> dict | None:
    try:
        r = requests.get(_ENDPOINT.format(ip=ip), timeout=timeout)
    except requests.RequestException:
        return None
    if r.status_code == 404:  # Shodan has never seen this IP
        return {"ports": [], "software": [], "vulns": [], "tags": [], "hostnames": []}
    if r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    return {
        "ports": sorted({p for p in d.get("ports", []) if isinstance(p, int)}),
        "software": software_from_cpes(d.get("cpes", [])),
        "vulns": sorted(d.get("vulns", []) or []),
        "tags": sorted(d.get("tags", []) or []),
        "hostnames": sorted(d.get("hostnames", []) or []),
    }


def enrich(ips, timeout: float = 8.0, budget: float | None = None) -> dict[str, dict]:
    """Return {ip: {ports, software, vulns, tags}} for the IPs Shodan knows.

    Never raises. ``budget`` caps the total wall-clock time spent on the lookups
    that are not already cached; when it is exceeded the remaining IPs are left
    un-enriched (their ports/software stay empty — an honest unknown, not a
    false clean) rather than letting a large IP set stall the whole scan."""
    wanted = [ip for ip in dict.fromkeys(ips) if ip]
    out: dict[str, dict] = {}
    todo: list[str] = []
    with _LOCK:
        for ip in wanted:
            if ip in _CACHE:
                out[ip] = _CACHE[ip]
            else:
                todo.append(ip)
    if not todo:
        return out
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(_one, ip, timeout): ip for ip in todo}
        try:
            for fut in cf.as_completed(futs, timeout=budget):
                rec = fut.result()
                if rec is not None:
                    ip = futs[fut]
                    out[ip] = rec
                    with _LOCK:
                        _CACHE[ip] = rec
        except cf.TimeoutError:
            pass
        finally:
            for fut in futs:
                fut.cancel()
    return out

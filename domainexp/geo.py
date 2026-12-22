"""Best-effort IP geolocation via ip-api.com (free, no key), mirroring WebProbe.

Used only to place discovered public IPs on the world map. This sends the
public IP addresses to ip-api.com over the network; it is best-effort and the
map simply omits anything that can't be located. Results are cached per process.
"""
from __future__ import annotations

import threading

import requests

_CACHE: dict[str, dict] = {}
_LOCK = threading.Lock()
_ENDPOINT = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,org,as"


def geolocate(ips, timeout: float = 20.0) -> dict[str, dict]:
    """Return {ip: {lat, lon, country, country_code, city, org, asn}} for the IPs
    that could be located. Never raises — failures just yield fewer points."""
    wanted = [ip for ip in dict.fromkeys(ips) if ip]
    out: dict[str, dict] = {}
    todo: list[str] = []
    with _LOCK:
        for ip in wanted:
            if ip in _CACHE:
                out[ip] = _CACHE[ip]
            else:
                todo.append(ip)

    for i in range(0, len(todo), 100):  # ip-api batch caps at 100 per request
        chunk = todo[i : i + 100]
        try:
            resp = requests.post(_ENDPOINT, json=chunk, timeout=timeout)
            if resp.status_code != 200:
                continue
            for d in resp.json():
                if d.get("status") != "success" or d.get("lat") is None:
                    continue
                rec = {
                    "lat": d.get("lat"),
                    "lon": d.get("lon"),
                    "country": d.get("country", ""),
                    "country_code": d.get("countryCode", ""),
                    "city": d.get("city", ""),
                    "org": d.get("org", ""),
                    "asn": d.get("as", ""),
                }
                ip = d.get("query", "")
                if ip:
                    out[ip] = rec
                    with _LOCK:
                        _CACHE[ip] = rec
        except (requests.RequestException, ValueError):
            continue
    return out

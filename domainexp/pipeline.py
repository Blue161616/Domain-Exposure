"""Stage order: expand → resolve → attribute → classify → assemble a Run.

The three tenant sources are pulled once per run, concurrently. A ``demo`` input
produces a synthetic run with no network calls (for UI work).
"""
from __future__ import annotations

import concurrent.futures as cf
import uuid
from dataclasses import dataclass

from .classify import attribute_ip, build_trusted_networks
from .discovery.apex import (
    crtsh_subdomains,
    discover_apexes,
    hostname_of,
    registrable_domain,
)
from .discovery.resolve import resolve_host
from .discovery.subfinder import run_subfinder
from .geo import geolocate
from .imports import parse_azure, parse_defender, parse_entra
from .model import HostRecord, Run, SourceResult, SourceStatus
from .sources.azure_ips import fetch_azure_public_ips
from .sources.mde import fetch_mde_internet_facing
from .sources.named_locations import fetch_trusted_named_locations


@dataclass
class Tokens:
    graph: str | None = None
    arm: str | None = None


def new_run_id() -> str:
    return uuid.uuid4().hex[:12]


def run_scan(
    input_url: str,
    config,
    tokens: Tokens | None = None,
    imports: dict | None = None,
) -> Run:
    """Run a scan. ``imports`` (dict of raw export text, keys defender/azure/
    entra) takes the import path; otherwise the live path uses ``tokens``."""
    if (input_url or "").strip().lower() == "demo":
        return demo_run()
    return _real_run(input_url, config, tokens or Tokens(), imports)


# ── real run ────────────────────────────────────────────────────────────────

def _expand(input_url: str, config) -> tuple[str, list[str], dict[str, str]]:
    apex = registrable_domain(input_url)
    apexes = discover_apexes(apex, config.seed_apexes)
    host_src: dict[str, str] = {}
    # the exact host the user gave (may be a specific subdomain)
    given = hostname_of(input_url)
    if given:
        host_src[given] = "input"
    for ax in apexes:
        names = run_subfinder(ax, config.subfinder_path)
        via = "subfinder"
        if names is None:  # subfinder not installed → fall back
            names = crtsh_subdomains(ax)
            via = "crtsh"
        for n in set(names) | {ax}:
            host_src.setdefault(n, via if n != ax else "apex")
    return apex, apexes, host_src


def _resolve_all(host_src: dict[str, str]) -> tuple[list[HostRecord], set[str]]:
    hosts: list[HostRecord] = []
    all_ips: set[str] = set()
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        futures = {ex.submit(resolve_host, h): h for h in host_src}
        for fut in cf.as_completed(futures):
            host = futures[fut]
            try:
                ips = fut.result()
            except Exception:
                ips = []
            hosts.append(HostRecord(hostname=host, discovered_via=host_src[host], ips=ips))
            all_ips.update(ips)
    hosts.sort(key=lambda h: h.hostname)
    return hosts, all_ips


def _fetch_sources(config, tokens: Tokens):
    with cf.ThreadPoolExecutor(max_workers=3) as ex:
        f_az = ex.submit(fetch_azure_public_ips, tokens.arm, config.azure_subscriptions)
        f_mde = ex.submit(fetch_mde_internet_facing, tokens.graph)
        f_nl = ex.submit(fetch_trusted_named_locations, tokens.graph)
        azure_map, az_res = f_az.result()
        mde_map, mde_res = f_mde.result()
        nl_ranges, nl_res = f_nl.result()
    return azure_map, mde_map, nl_ranges, [az_res, mde_res, nl_res]


def _attach_geo(ip_records: dict) -> None:
    """Best-effort: place located IPs on the map. Never raises."""
    try:
        geo = geolocate(list(ip_records))
    except Exception:  # pragma: no cover - defensive
        return
    for ip, rec in ip_records.items():
        g = geo.get(ip)
        if g:
            rec.lat = g.get("lat")
            rec.lon = g.get("lon")
            rec.country = g.get("country", "")
            rec.city = g.get("city", "")
            rec.geo_org = g.get("org", "")


def _sources_from_imports(imports: dict):
    mde_map, mde_res = parse_defender(imports.get("defender", ""))
    azure_map, az_res = parse_azure(imports.get("azure", ""))
    nl_ranges, nl_res = parse_entra(imports.get("entra", ""))
    return azure_map, mde_map, nl_ranges, [az_res, mde_res, nl_res]


def _real_run(input_url: str, config, tokens: Tokens, imports: dict | None = None) -> Run:
    run = Run(id=new_run_id(), input_url=input_url)
    try:
        run.apex, run.apexes, host_src = _expand(input_url, config)
        run.hosts, all_ips = _resolve_all(host_src)
        if imports:
            run.source_mode = "import"
            azure_map, mde_map, nl_ranges, results = _sources_from_imports(imports)
        else:
            run.source_mode = "live" if (tokens.graph or tokens.arm) else "public"
            azure_map, mde_map, nl_ranges, results = _fetch_sources(config, tokens)
        run.sources = results
        trusted_nets = build_trusted_networks(nl_ranges)
        for ip in sorted(all_ips):
            run.ip_records[ip] = attribute_ip(ip, azure_map, mde_map, trusted_nets)
        _attach_geo(run.ip_records)
        run.status = "done"
    except Exception as exc:  # pragma: no cover - defensive
        run.status = "error"
        run.error = str(exc)
    return run


# ── demo run ──────────────────────────────────────────────────────────────

def demo_run() -> Run:
    """Synthetic run — no packets, fictional data. Buckets are computed through
    the real classifier so the dashboard reflects live behaviour."""
    run = Run(id=new_run_id(), input_url="demo", apex="contoso.example", demo=True)
    run.source_mode = "demo"
    run.apexes = ["contoso.example", "contoso-labs.example"]

    azure_map = {
        "20.50.1.10": {"resource_id": "/subscriptions/demo/.../www-pip", "subscription": "demo-sub", "name": "www-pip"},
        "20.50.1.20": {"resource_id": "/subscriptions/demo/.../api-pip", "subscription": "demo-sub", "name": "api-pip"},
    }
    mde_map = {
        "20.50.1.10": {"device": "WWW-EDGE01", "onboarding": "Onboarded", "health": "Active", "os": "WindowsServer2022"},
    }
    trusted_nets = build_trusted_networks([("198.51.100.0/24", "HQ Amsterdam")])

    hosts = [
        ("www.contoso.example", "subfinder", ["20.50.1.10"]),
        ("api.contoso.example", "subfinder", ["20.50.1.20"]),
        ("vpn.contoso.example", "subfinder", ["198.51.100.10"]),
        ("cdn.contoso.example", "subfinder", ["104.16.5.5"]),
        ("shadow.contoso-labs.example", "apex", ["203.0.113.99"]),
        ("legacy.contoso.example", "crtsh", []),
    ]
    all_ips: set[str] = set()
    for host, via, ips in hosts:
        run.hosts.append(HostRecord(hostname=host, discovered_via=via, ips=ips))
        all_ips.update(ips)
    for ip in sorted(all_ips):
        run.ip_records[ip] = attribute_ip(ip, azure_map, mde_map, trusted_nets)

    demo_geo = {
        "20.50.1.10": (52.37, 4.90, "Netherlands", "Amsterdam"),
        "20.50.1.20": (52.09, 5.12, "Netherlands", "Utrecht"),
        "198.51.100.10": (53.22, 6.57, "Netherlands", "Groningen"),
        "104.16.5.5": (37.77, -122.42, "United States", "San Francisco"),
        "203.0.113.99": (1.29, 103.85, "Singapore", "Singapore"),
    }
    for ip, rec in run.ip_records.items():
        if ip in demo_geo:
            rec.lat, rec.lon, rec.country, rec.city = demo_geo[ip]

    run.sources = [
        SourceResult("azure_public_ips", SourceStatus.OK, count=len(azure_map)),
        SourceResult("mde_internet_facing", SourceStatus.OK, count=len(mde_map)),
        SourceResult("trusted_named_locations", SourceStatus.OK, count=1),
    ]
    run.status = "done"
    return run

"""Stage order: expand → resolve → attribute → classify → assemble a Run.

The three tenant sources are pulled once per run, concurrently. A ``demo`` input
produces a synthetic run with no network calls (for UI work).
"""
from __future__ import annotations

import concurrent.futures as cf
import uuid
from dataclasses import dataclass

from .asn import provider_from_owner
from .software_filter import web_software_only
from .classify import attribute_ip, build_trusted_networks, index_mde_by_name, short_name
from .exposure import apply_exposure, named_location_hygiene
from .threats import evaluate_all, load_profiles, load_demo_profiles, meta_of
from .discovery.apex import (
    crtsh_subdomains,
    discover_apexes,
    hostname_of,
    registrable_domain,
)
from .discovery.resolve import cname_target, dns_provider, resolve_host
from .discovery.subfinder import run_subfinder
from .geo import geolocate
from .imports import (
    looks_truncated, parse_azure, parse_defender, parse_defender_software,
    parse_defender_vulnerabilities, parse_entra,
)
from .model import Bucket, HostRecord, Run, SourceResult, SourceStatus
from .sources.azure_ips import fetch_azure_public_ips
from .sources.mde import fetch_mde_internet_facing, fetch_mde_software, fetch_mde_vulns
from .sources.named_locations import fetch_trusted_named_locations
from .sources.shodan_db import enrich as shodan_enrich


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


def _attach_dns(hosts: list[HostRecord]) -> None:
    """Resolve the DNS operator once per registrable domain and tag each host, so
    the dashboard shows who runs the zone (who to ask for a DNS change)."""
    domains = {registrable_domain(h.hostname) for h in hosts if h.hostname}
    domains.discard("")
    providers: dict[str, str] = {}
    if domains:
        with cf.ThreadPoolExecutor(max_workers=8) as ex:
            futures = {ex.submit(dns_provider, d): d for d in domains}
            for fut in cf.as_completed(futures):
                try:
                    providers[futures[fut]] = fut.result()
                except Exception:
                    providers[futures[fut]] = ""
    for h in hosts:
        h.dns_provider = providers.get(registrable_domain(h.hostname), "")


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
            rec.asn = g.get("asn", "")


def _apply_geo_provider(ip_records: dict) -> None:
    """Tag still-unclassified IPs with their network owner (Microsoft/AWS/…) from
    the geo lookup's ASN/org, so cloud-hosted IPs aren't left 'unknown'. Says who
    hosts the IP, not that the tenant owns it."""
    for rec in ip_records.values():
        if rec.asn_provider:  # a curated CIDR already named it
            continue
        name = provider_from_owner(rec.asn, rec.geo_org)
        if not name:
            continue
        rec.asn_provider = name
        if rec.bucket == Bucket.UNATTRIBUTED:
            rec.bucket = Bucket.EXTERNAL_HOSTER
            rec.notes = [n for n in rec.notes if "no owned/trusted" not in n]
            rec.notes.append(f"Hosted on {name} (by network owner) — not asserted as yours")


def _filter_web_software(ip_records: dict) -> None:
    """Trim both software lists to network/web-facing server software, so the
    column shows what is listening (IIS, Apache, nginx…) not the whole inventory."""
    for rec in ip_records.values():
        rec.mde_software = web_software_only(rec.mde_software)
        rec.software = web_software_only(rec.software)


def _shodan_foreign(hostnames, apexes) -> str:
    """First Shodan hostname whose registrable domain is not one we scanned —
    a hint that the IP also serves, or belongs to, a different domain."""
    scanned = {registrable_domain(a) for a in (apexes or []) if a}
    for h in hostnames or []:
        d = registrable_domain(h)
        if d and d not in scanned:
            return d
    return ""


def _attach_shodan(ip_records: dict, apexes=None) -> None:
    """Best-effort: open ports / software / known CVEs / hostnames from Shodan
    InternetDB. A Shodan hostname on a different registrable domain than the one
    we scanned is flagged, so the UI can highlight it."""
    try:
        data = shodan_enrich(list(ip_records), budget=25.0)
    except Exception:  # pragma: no cover - defensive
        return
    for ip, rec in ip_records.items():
        d = data.get(ip)
        if d:
            rec.ports = d.get("ports", [])
            rec.software = d.get("software", [])
            rec.vulns = d.get("vulns", [])
            rec.shodan_hostnames = d.get("hostnames", []) or []
            rec.shodan_foreign_domain = _shodan_foreign(rec.shodan_hostnames, apexes)


def _sources_from_imports(imports: dict):
    mde_map, mde_res = parse_defender(imports.get("defender", ""))
    azure_map, az_res = parse_azure(imports.get("azure", ""))
    nl_ranges, nl_res = parse_entra(imports.get("entra", ""))
    return azure_map, mde_map, nl_ranges, [az_res, mde_res, nl_res]


def _surface_owned(ip: str, azure_map: dict, mde_map: dict) -> bool:
    """Should an owned IP that no discovered hostname resolves to get its own row?

    Azure public IPs are allocated resources, so always. Defender IPs only when
    Defender flagged the device internet-facing — the shared corporate egress IP
    rides on every device, so an unfiltered export can carry thousands of
    non-exposed IPs that would otherwise flood the view and the per-IP enrichers.
    Non-facing IPs still match discovered hosts, so monitoring coverage is intact.
    """
    if ip in azure_map:
        return True
    return bool(mde_map.get(ip, {}).get("internet_facing"))


def _tenant_touched(run, all_ips) -> bool:
    """True when the scanned domain demonstrably belongs to the signed-in tenant:
    a discovered host resolves to an owned (Azure/Defender) IP or a trusted named
    location. Gates owned-IP surfacing so scanning a domain you do not own gets
    none of your tenant's assets injected into its exposure picture."""
    for ip in all_ips:
        rec = run.ip_records.get(ip)
        if rec and (rec.azure_resource_id or rec.mde_device or rec.named_location):
            return True
    return False


def _surface_owned_ips(run, azure_map, mde_map, trusted_nets, software_map,
                       vuln_map, mde_by_name, all_ips) -> None:
    """Owned IPs (Azure public IPs, Defender devices) that no discovered hostname
    resolves to still belong in the picture — but only when the scanned domain is
    this tenant's (see _tenant_touched); otherwise a scan of someone else's domain
    would list your own assets as its hosts.

    Azure public IPs are allocated resources, so surface them all. For Defender,
    surface only IPs flagged internet-facing: the shared corporate egress IP rides
    on every device, so an unfiltered set can carry thousands of non-exposed IPs
    that would flood the view (and the per-IP enrichers). Non-facing IPs still
    match discovered hosts above, so monitoring coverage is unaffected."""
    if not _tenant_touched(run, all_ips):
        return
    azure_vm_shorts = {short_name(v.get("vm_name", "")) for v in azure_map.values()}
    azure_vm_shorts.discard("")
    for ip in sorted(set(azure_map) | set(mde_map)):
        if not ip or ip in run.ip_records:
            continue
        if not _surface_owned(ip, azure_map, mde_map):
            continue
        # A Defender device whose name matches an Azure VM is joined onto that
        # VM's inbound row above — don't also surface its (egress) public IP.
        if ip not in azure_map and short_name(mde_map.get(ip, {}).get("device", "")) in azure_vm_shorts:
            continue
        rec = attribute_ip(ip, azure_map, mde_map, trusted_nets, software_map, vuln_map, mde_by_name)
        rec.notes.append("Listed by Azure/Defender — no discovered hostname resolves here")
        run.ip_records[ip] = rec


def _ip_to_hostnames(hosts) -> dict:
    """Map each IP to the hostnames that resolve to it (for type hints)."""
    out: dict[str, list[str]] = {}
    for h in hosts:
        for ip in h.ips or []:
            out.setdefault(ip, []).append(h.hostname)
    return out


def _monitored_device_names(mde_map: dict, software_map: dict, vuln_map: dict) -> set:
    """Every device name Defender knows — used to judge WAF/LB backends."""
    names = {v.get("device", "") for v in mde_map.values() if v.get("device")}
    names |= set(software_map or {})
    names |= set(vuln_map or {})
    return {n for n in names if n}


def _apply_exposure(run: Run, mde_map: dict, software_map: dict, vuln_map: dict) -> None:
    """Set ownership / asset type / MDE status on every IP record (Phase 2)."""
    host_of = _ip_to_hostnames(run.hosts)
    monitored = _monitored_device_names(mde_map, software_map or {}, vuln_map or {})
    for ip, rec in run.ip_records.items():
        apply_exposure(rec, hostnames=host_of.get(ip, []), monitored_devices=monitored)


def _apply_threats(run: Run, vuln_data_present: bool = False,
                   covered_devices: set | None = None,
                   extra_profiles: list | None = None) -> None:
    """Evaluate every IP record against every threat profile (Phase 4).

    Defender-CVE coverage is decided per host. When ``covered_devices`` is given
    (import mode), a host counts as covered only if its Defender device appears in
    the imported CVE export — a truncated or partial export leaves the rest "to
    verify", never "patched". When it is ``None`` (live/demo), ``vuln_data_present``
    applies to every device (a successful hunting query covers them all).

    ``extra_profiles`` is used only by the demo run to add its fictional
    watchlist; a live or imported scan always evaluates the real set alone."""
    profiles = load_profiles() + list(extra_profiles or [])
    for rec in run.ip_records.values():
        if covered_devices is None:
            covers = vuln_data_present
        else:
            dev = (getattr(rec, "mde_device", "") or "").lower()
            covers = bool(dev) and dev in covered_devices
        rec.threats = evaluate_all(rec, covers, profiles)


def _flag_dangling(hosts) -> None:
    """For names with no A/AAAA answer, record a CNAME target and flag a dangling
    alias (CNAME to a target that no longer resolves — a takeover risk)."""
    for h in hosts:
        if h.ips:
            continue
        target = cname_target(h.hostname)
        if target:
            h.cname = target
            h.dangling = True  # has a CNAME but no address → the target is dead


def _real_run(input_url: str, config, tokens: Tokens, imports: dict | None = None) -> Run:
    run = Run(id=new_run_id(), input_url=input_url)
    try:
        run.apex, run.apexes, host_src = _expand(input_url, config)
        run.hosts, all_ips = _resolve_all(host_src)
        _attach_dns(run.hosts)
        vuln_covered: set | None = None
        if imports:
            run.source_mode = "import"
            azure_map, mde_map, nl_ranges, results = _sources_from_imports(imports)
            software_map = parse_defender_software(imports.get("defender_software", ""))
            vuln_map = parse_defender_vulnerabilities(imports.get("defender_vulns", ""))
            vuln_present = bool((imports.get("defender_vulns") or "").strip())
            # Per-device coverage: only devices that appear in the CVE export can be
            # cleared to "patched". Flag a truncated export so the UI stays honest.
            vuln_covered = set(vuln_map.keys())
            run.vuln_device_count = len(vuln_covered)
            run.vuln_truncated = looks_truncated(imports.get("defender_vulns", ""))
            run.software_truncated = looks_truncated(imports.get("defender_software", ""))
        else:
            run.source_mode = "live" if (tokens.graph or tokens.arm) else "public"
            azure_map, mde_map, nl_ranges, results = _fetch_sources(config, tokens)
            # Software inventory and known CVEs both come from Defender advanced
            # hunting (needs Defender Vulnerability Management). Surface their
            # source results so the UI shows they ran — or why they could not.
            software_map, sw_res = fetch_mde_software(tokens.graph) if tokens.graph else ({}, None)
            vuln_map, vuln_res = fetch_mde_vulns(tokens.graph) if tokens.graph else ({}, None)
            for r in (sw_res, vuln_res):
                if r is not None:
                    results.append(r)
            # A successful hunting query — even with zero rows — means Defender
            # vulnerability data is available, so "patched" can be asserted.
            vuln_present = vuln_res is not None and vuln_res.status == SourceStatus.OK
        run.sources = results
        run.trusted_location_warnings = named_location_hygiene(nl_ranges)
        trusted_nets = build_trusted_networks(nl_ranges)
        mde_by_name = index_mde_by_name(mde_map)
        for ip in sorted(all_ips):
            run.ip_records[ip] = attribute_ip(ip, azure_map, mde_map, trusted_nets, software_map, vuln_map, mde_by_name)
        _surface_owned_ips(run, azure_map, mde_map, trusted_nets, software_map, vuln_map, mde_by_name, all_ips)
        _attach_geo(run.ip_records)
        _apply_geo_provider(run.ip_records)
        _attach_shodan(run.ip_records, run.apexes)
        # Evaluate threats on the full software list — the web-only filter below
        # drops back-end software like PHP that a version-branch check needs.
        # Import mode decides coverage per device; live applies the query result to all.
        if vuln_covered is not None:
            _apply_threats(run, covered_devices=vuln_covered)
        else:
            _apply_threats(run, vuln_data_present=vuln_present)
        _filter_web_software(run.ip_records)
        _apply_exposure(run, mde_map, software_map, vuln_map)
        _flag_dangling(run.hosts)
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
    # Fictional extra exploits — demo only — so the overview card layout (ranking
    # and the top-6 + "+N more" fold) shows with a realistic watchlist.
    demo_profiles = load_demo_profiles()
    run.demo_profiles = meta_of(demo_profiles)

    azure_map = {
        "20.50.1.10": {"name": "www-pip", "subscription": "0000-demo", "subscription_name": "Production",
                       "owner_tag": "", "resource_group": "rg-web-prod", "associated": "WWW-EDGE01-nic",
                       "vm_name": "WWW-EDGE01", "os_type": "Windows", "image_publisher": "MicrosoftWindowsServer"},
        "20.50.1.20": {"name": "api-pip", "subscription": "0000-demo", "subscription_name": "Production",
                       "owner_tag": "api-team", "resource_group": "rg-api-prod", "associated": "api-lb",
                       "backend_hosts": ["api-vmss-0", "api-vmss-1"]},
        # A confirmed Windows VM that no Defender device sits behind → MDE missing.
        "20.50.1.30": {"name": "web2-pip", "subscription": "0000-demo", "subscription_name": "Production",
                       "owner_tag": "web-team", "resource_group": "rg-web-prod", "associated": "WEB02-nic",
                       "vm_name": "WEB02", "os_type": "Windows", "image_publisher": "MicrosoftWindowsServer"},
        # A firewall sold as a VM: osType reads Linux, but the image publisher
        # gives it away → network device, MDE not applicable.
        "20.50.1.40": {"name": "fw-pip", "subscription": "0000-demo", "subscription_name": "Production",
                       "owner_tag": "network-team", "resource_group": "rg-edge", "associated": "FGT01-nic",
                       "vm_name": "FGT01", "os_type": "Linux", "image_publisher": "fortinet"},
        # An Azure public IP that no discovered hostname resolves to — surfaces as
        # its own asset, with a real owner tag instead of a subscription GUID.
        "20.238.191.144": {"name": "srv000-ip", "subscription": "1111-demo",
                           "subscription_name": "Visual Studio Enterprise", "owner_tag": "platform-team",
                           "resource_group": "rg-legacy", "associated": "SRV000-nic", "vm_name": "SRV000",
                           "os_type": "Windows", "image_publisher": "MicrosoftWindowsServer"},
    }
    mde_map = {
        # WWW-EDGE01 sits behind a load balancer: Defender reports its egress
        # public IP (198.51.100.60), which is NOT the inbound Azure public IP
        # (20.50.1.10). The device-name ↔ VM-name join matches it to the VM, so
        # the www row still reads Covered and this egress IP is not shown twice.
        "198.51.100.60": {"device": "WWW-EDGE01", "device_id": "d0000000edge01", "device_type": "Server",
                          "onboarding": "Onboarded", "health": "Active", "os": "WindowsServer2022",
                          "internet_facing": True},
        # A laptop behind the same NAT egress IP as the VPN gateway. Its presence
        # must NOT mark the gateway "Covered" — host evidence is required.
        "198.51.100.10": {"device": "LAPTOP-7", "device_id": "d0000000lap07", "device_type": "Workstation",
                          "onboarding": "Onboarded", "health": "Active", "os": "Windows11",
                          "internet_facing": False},
        "20.238.191.144": {"device": "SRV000", "device_id": "d0000000srv000", "device_type": "Server",
                           "onboarding": "Onboarded", "health": "Active", "os": "WindowsServer2016",
                           "internet_facing": True},
    }
    vuln_map = {
        "www-edge01": [
            {"cve": "CVE-2026-105519", "software": "Internet Information Services",
             "version": "10.0.19041", "severity": "Critical"},
        ],
        "srv000": [
            {"cve": "CVE-2026-105519", "software": "Internet Information Services",
             "version": "10.0.14393", "severity": "Critical"},
        ],
    }
    # Trusted named locations — one real office range plus a few deliberately
    # messy fictional entries so the hygiene panel has something to show.
    demo_nl = [
        ("198.51.100.0/24", "HQ Amsterdam"),
        ("198.51.100.0/24", "Amsterdam Office"),   # same range, second name → duplicate
        ("1.1.1.1/32", "Location1"),               # a public DNS resolver, not an office
        ("10.8.0.0/16", "Old VPN pool"),           # a private range
        ("45.80.0.0/15", "Spare DC range"),        # far broader than a site
    ]
    trusted_nets = build_trusted_networks(demo_nl)
    run.trusted_location_warnings = named_location_hygiene(demo_nl)

    hosts = [
        ("www.contoso.example", "subfinder", ["20.50.1.10"]),
        ("web2.contoso.example", "subfinder", ["20.50.1.30"]),
        ("fw.contoso.example", "subfinder", ["20.50.1.40"]),
        ("api.contoso.example", "subfinder", ["20.50.1.20"]),
        # One host, several IPs — collapses to a single asset row.
        ("app.contoso.example", "subfinder", ["104.16.5.5", "104.16.5.6", "104.16.5.7"]),
        ("vpn.contoso.example", "subfinder", ["198.51.100.10"]),
        # A Microsoft 365 service endpoint — Exchange Online, Microsoft-managed SaaS.
        ("autodiscover.contoso.example", "subfinder", ["52.96.10.20"]),
        ("cdn.contoso.example", "subfinder", ["104.16.5.5"]),
        ("shadow.contoso-labs.example", "apex", ["203.0.113.99"]),
        ("legacy.contoso.example", "crtsh", []),
    ]
    demo_dns = {"contoso.example": "Azure DNS", "contoso-labs.example": "Cloudflare"}
    all_ips: set[str] = set()
    for host, via, ips in hosts:
        run.hosts.append(HostRecord(hostname=host, discovered_via=via, ips=ips,
                                    dns_provider=demo_dns.get(registrable_domain(host), "")))
        all_ips.update(ips)
    mde_by_name = index_mde_by_name(mde_map)
    for ip in sorted(all_ips):
        run.ip_records[ip] = attribute_ip(ip, azure_map, mde_map, trusted_nets, None, vuln_map, mde_by_name)
    _surface_owned_ips(run, azure_map, mde_map, trusted_nets, None, vuln_map, mde_by_name, all_ips)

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

    demo_sw = {
        "20.50.1.10": {"software": ["Microsoft IIS 10.0"], "ports": [80, 443],
                       "mde_software": ["Microsoft IIS 10.0.19041", "Apache Tomcat 9.0.98"]},
        "20.238.191.144": {"software": ["Microsoft IIS 10.0"], "ports": [80, 3389],
                           "mde_software": ["Microsoft IIS 10.0.14393"]},
        "104.16.5.5": {"software": ["nginx"], "ports": [80, 443]},
        "203.0.113.99": {"software": ["Apache HTTP Server 2.4.49", "PHP 8.4.10"], "ports": [80],
                         "vulns": ["CVE-2021-41773"]},
    }
    for ip, rec in run.ip_records.items():
        d = demo_sw.get(ip)
        if d:
            rec.software = d.get("software", [])
            rec.ports = d.get("ports", [])
            rec.vulns = d.get("vulns", [])
            rec.mde_software = d.get("mde_software", [])

    # Shodan's own hostnames for an IP — one on a different registrable domain
    # than we scanned (flagged), one that matches an apex (shown, not flagged).
    demo_shodan = {
        "20.238.191.144": ["srv000.oldvendor.example"],      # different domain → highlight
        "203.0.113.99": ["shadow.contoso-labs.example"],     # a scanned apex → no highlight
    }
    for ip, rec in run.ip_records.items():
        names = demo_shodan.get(ip)
        if names:
            rec.shodan_hostnames = names
            rec.shodan_foreign_domain = _shodan_foreign(names, run.apexes)

    # autodiscover on a Microsoft address → recognised as Exchange Online SaaS.
    m365_rec = run.ip_records.get("52.96.10.20")
    if m365_rec:
        m365_rec.asn_provider = "Microsoft Azure"
    _apply_threats(run, vuln_data_present=True, extra_profiles=demo_profiles)  # full software, before the web-only filter
    _filter_web_software(run.ip_records)
    _apply_exposure(run, mde_map, {}, vuln_map)
    # A dangling alias (CNAME to a decommissioned Azure site) — takeover risk.
    for h in run.hosts:
        if h.hostname == "legacy.contoso.example":
            h.cname, h.dangling = "legacy-app.azurewebsites.net", True

    run.sources = [
        SourceResult("azure_public_ips", SourceStatus.OK, count=len(azure_map)),
        SourceResult("mde_internet_facing", SourceStatus.OK, count=len(mde_map)),
        SourceResult("trusted_named_locations", SourceStatus.OK, count=1),
    ]
    run.status = "done"
    return run

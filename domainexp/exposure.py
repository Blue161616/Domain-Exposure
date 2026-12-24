"""Phase 2 — ownership, asset type and MDE status as three separate, honest
fields, each with its own evidence.

The hard rule throughout: never assert what the data does not show. A shared
public IP does not prove monitoring; an IIS banner does not prove a VM; a
hostname is only a hint. "Unknown" is never rendered as safe. These are pure
functions over an IpRecord, fully unit-testable with no network.
"""
from __future__ import annotations

import ipaddress
import re
from enum import Enum


class Ownership(str, Enum):
    OURS = "ours"
    UNCLEAR = "unclear"
    THIRD_PARTY = "third_party"

    @property
    def label(self) -> str:
        return {
            Ownership.OURS: "Internal",
            Ownership.UNCLEAR: "Ownership unclear",
            Ownership.THIRD_PARTY: "Third party",
        }[self]


class AssetType(str, Enum):
    WINDOWS_HOST = "windows_host"
    LINUX_HOST = "linux_host"
    WAF_LB = "waf_lb"
    NETWORK_DEVICE = "network_device"
    PAAS = "paas"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {
            AssetType.WINDOWS_HOST: "Windows host",
            AssetType.LINUX_HOST: "Linux host",
            AssetType.WAF_LB: "WAF / load balancer",
            AssetType.NETWORK_DEVICE: "Network / voice device",
            AssetType.PAAS: "PaaS",
            AssetType.UNKNOWN: "Unknown",
        }[self]

    @property
    def is_host(self) -> bool:
        return self in (AssetType.WINDOWS_HOST, AssetType.LINUX_HOST)


class MdeStatus(str, Enum):
    COVERED = "covered"
    MDE_MISSING = "mde_missing"
    NOT_APPLICABLE = "not_applicable"
    IDENTIFY_FIRST = "identify_first"
    UNKNOWN = "unknown"
    THIRD_PARTY = "third_party"

    @property
    def label(self) -> str:
        return {
            MdeStatus.COVERED: "Covered",
            MdeStatus.MDE_MISSING: "MDE missing",
            MdeStatus.NOT_APPLICABLE: "Not applicable",
            MdeStatus.IDENTIFY_FIRST: "Coverage unconfirmed",
            MdeStatus.UNKNOWN: "Unknown",
            MdeStatus.THIRD_PARTY: "Third party",
        }[self]


# Image publishers that mark an Azure VM as a network appliance, not a host.
# A firewall sold as a VM reports osType=Linux; the publisher is what gives it
# away, so it is classified as a network device (MDE is not installable on it).
NETWORK_APPLIANCE_PUBLISHERS = [
    "fortinet", "palo alto", "paloalto", "checkpoint", "check point", "cisco",
    "barracuda", "sophos", "f5-networks", "f5networks", "f5 networks", "zscaler",
    "juniper", "arista", "netgate", "pfsense", "sonicwall", "watchguard",
    "citrix", "kemptechnologies", "kemp", "a10networks", "a10 networks", "vyos",
    "checkpointsoftwaretechnologies", "paloaltonetworks",
]

# Provider names (from asn.py) that mean "a cloud you could own resources in".
# A non-CDN IP in one of these that is not in the imports is ownership-unclear,
# not third party — it might be an unimported subscription.
IAAS_CLOUD_MARKERS = [
    "azure", "microsoft", "amazon aws", "aws", "google cloud", "oracle",
    "alibaba", "tencent", "digitalocean", "hetzner", "ovh", "linode",
]

# Hostname tokens that *hint* at a network/voice device — a low-confidence
# signal only (an IIS box could be called "gw01"), never proof.
_NETDEV_HOST_RE = re.compile(
    r"(?:^|[.\-_])(vpn|sbc|dect|voip|pbx|sip|firewall|fw|gw|gateway|router|rtr|switch)(?:$|[.\-_0-9])",
    re.I,
)

# Azure resource / "associated to" name tokens that identify a managed edge or
# gateway appliance (Defender for Endpoint cannot run on it), even when the export
# carries no backend pool. Kept specific so a real VM named "...-gw01" or an
# "appliance" VM (e.g. a Veeam helper) is not mis-swept into "not applicable".
_WAF_NAME_RE = re.compile(r"(?:^|[.\-_])(wafv2|waf|appgw|agw|appgateway|app-gateway|frontdoor|afd)(?:$|[.\-_0-9])", re.I)
_BASTION_NAME_RE = re.compile(r"(?:^|[.\-_])bastion(?:$|[.\-_0-9])", re.I)

_WEB_BANNER_RE = re.compile(r"iis|internet information|nginx|openresty|apache|httpd|tomcat|lighttpd", re.I)
# Software/services an App Service-style PaaS endpoint never exposes but a real
# host (VM) does: an SSH or RDP service, or a database engine.
_HOST_SW_RE = re.compile(r"openssh|\bssh\b|mysql|mariadb|postgre|microsoft sql server|\bmssql\b|remote desktop", re.I)


def _host_software_signal(rec) -> str:
    """Return the software/service that marks an address as a real host, or ""."""
    for s in list(rec.mde_software or []) + list(rec.software or []):
        if s and _HOST_SW_RE.search(s):
            return s
    if set(rec.ports or []) & {22, 3389}:
        return "SSH/RDP service"
    return ""


def _any_in(hay: str, needles) -> bool:
    low = (hay or "").lower()
    return any(n in low for n in needles)


# Microsoft 365 service endpoints: the org owns the DNS name but Microsoft runs
# the service (Exchange Online, Teams, ...). There is no host to patch or to
# onboard into Defender — so these are Microsoft-managed SaaS, never "unclear".
_M365_SAAS_DOMAINS = (
    "outlook.com", "office.com", "office365.com", "microsoftonline.com",
    "lync.com", "skypeforbusiness.com", "sharepoint.com", "onmicrosoft.com",
)
_M365_HOST_LABELS = {
    "autodiscover": "Exchange Online",
    "lyncdiscover": "Teams / Skype for Business",
    "enterpriseregistration": "Entra device registration",
    "enterpriseenrollment": "Intune enrollment",
    "msoid": "Microsoft 365 sign-in",
}


def _m365_from_target(name: str) -> str:
    """Map a CNAME / FQDN that lands in a Microsoft 365 service domain to a
    service name, or "" when it is not one of them."""
    n = (name or "").lower().rstrip(".")
    if not any(n == d or n.endswith("." + d) for d in _M365_SAAS_DOMAINS):
        return ""
    if "outlook.com" in n or "office365.com" in n:
        return "Exchange Online"
    if "lync.com" in n or "skypeforbusiness.com" in n:
        return "Teams / Skype for Business"
    if "sharepoint.com" in n:
        return "SharePoint Online"
    return "Microsoft 365"


def microsoft365_service(rec, hostnames=None) -> str:
    """Name of the Microsoft 365 service this endpoint belongs to, or "".

    A CNAME into a Microsoft 365 service domain is definitive. Otherwise a known
    service hostname (autodiscover, lyncdiscover, ...) resolving onto a
    Microsoft-owned address — the hostname alone is not enough, since an on-prem
    'autodiscover' could point anywhere."""
    names = [h for h in (hostnames or []) if h]
    for target in [getattr(rec, "cname", "")] + names:
        svc = _m365_from_target(target)
        if svc:
            return svc
    provider = (rec.asn_provider or "").lower()
    ms_ip = "microsoft" in provider or "azure" in provider or bool(rec.azure_resource_id)
    if ms_ip:
        for h in names:
            svc = _M365_HOST_LABELS.get(h.lower().split(".")[0])
            if svc:
                return svc
    return ""


# Azure resource domains a custom hostname can only be CNAME'd into by the tenant
# that owns the resource — a name landing here is proof the asset is the
# customer's own (e.g. an App Service), even without an Azure Resource Graph hit.
_AZURE_OWNED_DOMAINS = (
    "azurewebsites.net",      # App Service
    "trafficmanager.net",     # Traffic Manager
    "cloudapp.azure.com",     # VM / public-IP DNS
    "cloudapp.net",           # classic cloud service
    "azurefd.net",            # Front Door
    "azure-api.net",          # API Management
    "azurecontainerapps.io",  # Container Apps
)


def _on_azure_owned_domain(name: str) -> bool:
    n = (name or "").lower().rstrip(".")
    return any(n == d or n.endswith("." + d) for d in _AZURE_OWNED_DOMAINS)


def classify_ownership(rec, m365: str = "", hostnames=None) -> Ownership:
    """Ours (in azure_public_ips, a trusted named location, or CNAME'd into an
    Azure resource domain), ownership-unclear (a cloud-provider IP not in the
    imports), or third party (anything else)."""
    if rec.azure_resource_id or rec.named_location:
        return Ownership.OURS
    # A custom hostname pointing into an Azure resource domain is the tenant's own.
    for target in [getattr(rec, "cname", "")] + [h for h in (hostnames or []) if h]:
        if _on_azure_owned_domain(target):
            return Ownership.OURS
    if m365:
        return Ownership.THIRD_PARTY  # Microsoft-managed SaaS — Microsoft runs it
    provider = rec.asn_provider or ""
    if provider:
        if rec.is_cdn:
            return Ownership.THIRD_PARTY  # CDN/edge — never an address you own
        if _any_in(provider, IAAS_CLOUD_MARKERS):
            return Ownership.UNCLEAR  # could be an unimported subscription
        return Ownership.THIRD_PARTY
    return Ownership.THIRD_PARTY  # outside the imports, hoster unknown


def classify_asset_type(rec, hostnames=None, m365: str = ""):
    """Return (AssetType, confidence, evidence). Confidence is high/medium/low.

    Order is most-reliable evidence first. A web banner or a hostname pattern is
    only a hint and never raises confidence above low."""
    hostnames = hostnames or []
    if m365:
        return AssetType.PAAS, "high", f"Microsoft-managed SaaS — {m365}"
    pub = (rec.azure_image_publisher or "")
    os_type = (rec.azure_os_type or "").strip().lower()

    # 1. Azure VM image publisher that is a network/firewall appliance.
    if pub and _any_in(pub, NETWORK_APPLIANCE_PUBLISHERS):
        return AssetType.NETWORK_DEVICE, "high", f"Azure image publisher '{pub}' — network appliance"

    # 2. Azure public IP with a backend pool → load balancer / app gateway.
    if rec.azure_backend_hosts:
        n = len(rec.azure_backend_hosts)
        return AssetType.WAF_LB, "high", f"Azure public IP with a backend pool ({n} backend{'s' if n != 1 else ''})"

    # 3. Azure VM osType — a real host, high confidence (the IP attaches to it).
    if os_type in ("windows", "linux"):
        t = AssetType.WINDOWS_HOST if os_type == "windows" else AssetType.LINUX_HOST
        vm = f" ({rec.azure_vm_name})" if rec.azure_vm_name else ""
        return t, "high", f"Azure VM osType {os_type}{vm}"

    # 3b. No VM behind the IP, but the Azure resource / "associated to" name
    #     identifies a managed gateway appliance — a WAF/App Gateway or a Bastion.
    #     Checked after osType so a real VM (which Azure confirms) is never swept in.
    if not rec.azure_vm_name:
        aname = f"{rec.azure_attached_to} {rec.azure_resource_id}".strip()
        shown = rec.azure_attached_to or rec.azure_resource_id
        if _WAF_NAME_RE.search(aname):
            return AssetType.WAF_LB, "high", f"Azure name '{shown}' — WAF / application gateway"
        if _BASTION_NAME_RE.search(aname):
            return AssetType.NETWORK_DEVICE, "high", f"Azure Bastion by name ('{shown}') — managed service"

    # 4. Defender device that Defender flags internet-facing here → host evidence.
    dtype = (rec.mde_device_type or "").lower()
    if "network" in dtype:
        return AssetType.NETWORK_DEVICE, "high", f"Defender DeviceType '{rec.mde_device_type}'"
    if rec.mde_internet_facing and rec.mde_device and (dtype or rec.mde_os):
        os_low = (rec.mde_os or "").lower()
        if "linux" in os_low:
            return AssetType.LINUX_HOST, "medium", f"Defender internet-facing device, OS {rec.mde_os}"
        if "windows" in os_low or dtype in ("server", "workstation", "client"):
            return AssetType.WINDOWS_HOST, "medium", f"Defender internet-facing {rec.mde_device_type or 'device'} ({rec.mde_os or 'OS unknown'})"

    # 5. CDN / edge provider address → effectively a WAF/load balancer tier.
    if rec.is_cdn and rec.asn_provider:
        return AssetType.WAF_LB, "medium", f"{rec.asn_provider} edge/CDN address"

    # 6. Our Azure public IP not attached to a VM or a backend pool → likely PaaS
    #    (App Service and the like expose a public IP with no ipConfiguration).
    if rec.azure_resource_id and not rec.azure_vm_name and not rec.azure_attached_to:
        # Normally PaaS (App Service exposes a public IP with no ipConfiguration),
        # but an SSH/RDP service or a database engine on the address means a real
        # host — so "PaaS → Defender not applicable" can't hide an unprotected VM.
        host_sw = _host_software_signal(rec)
        if host_sw:
            return AssetType.UNKNOWN, "low", f"Azure public IP running {host_sw} — a host, not PaaS; confirm"
        return AssetType.PAAS, "medium", "Azure public IP, not attached to a VM (likely App Service / PaaS)"

    # 7. A web banner suggests a server but does NOT prove a VM — it can be PaaS.
    banner = next((s for s in (list(rec.mde_software or []) + list(rec.software or []))
                   if _WEB_BANNER_RE.search(s)), "")
    if banner:
        return AssetType.UNKNOWN, "low", f"'{banner}' banner — could be a VM or a PaaS service"

    # 8. Hostname hint only — low confidence.
    hinted = next((h for h in hostnames if _NETDEV_HOST_RE.search(h or "")), "")
    if hinted:
        return AssetType.NETWORK_DEVICE, "low", f"hostname '{hinted}' hints a network/voice device (unconfirmed)"

    return AssetType.UNKNOWN, "low", "no reliable type evidence"


def classify_mde(rec, ownership: Ownership, asset_type: AssetType, confidence: str, m365: str = ""):
    """Return (MdeStatus, reason). Covered demands a confirmed host AND evidence
    that the monitored device really is this exposed asset — a shared NAT IP is
    never enough."""
    if m365:
        return MdeStatus.NOT_APPLICABLE, "Microsoft 365 SaaS — Defender for Endpoint not applicable"
    if ownership is Ownership.THIRD_PARTY:
        return MdeStatus.THIRD_PARTY, "third-party address — the hoster is responsible"
    if ownership is Ownership.UNCLEAR:
        return MdeStatus.UNKNOWN, "ownership unclear — confirm the owner before judging coverage"

    firm = confidence in ("high", "medium")
    # A hostname pattern alone (VPN/SBC/firewall) is a hint, not proof: say
    # "likely an appliance, confirm type" rather than claim a coverage verdict.
    if asset_type is AssetType.NETWORK_DEVICE and not firm:
        return MdeStatus.IDENTIFY_FIRST, ("likely an appliance (VPN/SBC/firewall) by name — "
                                          "confirm the type; Defender for Endpoint may not apply")
    # Types MDE cannot run on.
    if firm and asset_type in (AssetType.WAF_LB, AssetType.NETWORK_DEVICE, AssetType.PAAS):
        return MdeStatus.NOT_APPLICABLE, f"{asset_type.label} — Defender for Endpoint is not installable here"

    # A confirmed Windows/Linux host.
    if firm and asset_type.is_host:
        if rec.mde_device and getattr(rec, "mde_shared_ip", False):
            # Many devices report this public IP — a shared NAT/egress address.
            # The device that happens to map here does not prove this host is
            # monitored, so don't count it as covered.
            n = getattr(rec, "mde_ip_device_count", 0)
            return MdeStatus.IDENTIFY_FIRST, (
                f"shared NAT/egress IP — {n} Defender devices report it; "
                "confirm which host is exposed before counting coverage")
        host_evidence = bool(rec.azure_os_type) or bool(rec.mde_internet_facing)
        if rec.mde_device and host_evidence:
            return MdeStatus.COVERED, f"matched to {rec.mde_device}"
        if rec.mde_device and not host_evidence:
            # A device maps to this IP but only as a shared/egress address.
            return MdeStatus.IDENTIFY_FIRST, ("a Defender device maps to this IP but only as a shared address; "
                                              "confirm it is this host before counting it as covered")
        return MdeStatus.MDE_MISSING, f"ours, confirmed {asset_type.label.lower()}, no Defender device"

    # Ours but the type is not established — never call this MDE missing.
    return MdeStatus.IDENTIFY_FIRST, "ours, but the asset type is not confirmed — identify it before judging MDE"


def evaluate_backends(rec, monitored_devices) -> list[dict]:
    """For a WAF / load balancer, judge each backend host on its own. A backend
    is covered when its name matches a monitored device, else MDE is missing."""
    monitored = {d.lower() for d in (monitored_devices or []) if d}
    out: list[dict] = []
    for host in rec.azure_backend_hosts or []:
        covered = host.lower() in monitored
        out.append({
            "host": host,
            "mde_status": MdeStatus.COVERED.value if covered else MdeStatus.MDE_MISSING.value,
            "mde_status_label": (MdeStatus.COVERED if covered else MdeStatus.MDE_MISSING).label,
            "reason": f"matched to {host}" if covered else "no Defender device for this backend",
        })
    return out


def apply_exposure(rec, hostnames=None, monitored_devices=None) -> None:
    """Set the three Phase 2 fields (and backend evaluations) on an IpRecord."""
    m365 = microsoft365_service(rec, hostnames)
    ownership = classify_ownership(rec, m365, hostnames)
    asset_type, confidence, evidence = classify_asset_type(rec, hostnames, m365)
    mde_status, mde_reason = classify_mde(rec, ownership, asset_type, confidence, m365)

    rec.saas_service = m365
    rec.ownership = ownership.value
    rec.ownership_label = ownership.label
    rec.asset_type = asset_type.value
    rec.asset_type_label = asset_type.label
    rec.asset_type_confidence = confidence
    rec.asset_type_evidence = evidence
    rec.mde_status = mde_status.value
    rec.mde_status_label = mde_status.label
    rec.mde_reason = mde_reason
    if asset_type is AssetType.WAF_LB and rec.azure_backend_hosts:
        rec.backends = evaluate_backends(rec, monitored_devices)


# ── Entra trusted named-location hygiene ──────────────────────────────────────

# Well-known public DNS resolvers — never a legitimate "trusted office location".
_PUBLIC_RESOLVERS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "1.1.1.2": "Cloudflare", "1.1.1.3": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "4.2.2.1": "Level3", "4.2.2.2": "Level3", "64.6.64.6": "Verisign",
    "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare",
    "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
}
_BROAD_IPV4_PREFIX = 16  # an IPv4 range at /16 or shorter is broader than a site

# RFC 5737 / 3849 documentation ranges are public placeholders (used in demos and
# tests), so they must not be mistaken for private/reserved space by the check.
_DOC_NETS = [ipaddress.ip_network(c) for c in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

_HYGIENE_ORDER = {"high": 0, "medium": 1, "low": 2}


def _is_doc_range(addr) -> bool:
    return any(addr.version == d.version and addr in d for d in _DOC_NETS)


def named_location_hygiene(ranges) -> list[dict]:
    """Review Entra trusted named locations (pure; no network).

    A trusted named location tells Entra "this public range is ours" and relaxes
    Conditional Access from it — so a public DNS resolver, a private/reserved
    address, an over-broad range, or the same range under several names is worth
    flagging. Returns findings (most serious first); each is
    {severity, cidr, name, issue}. Never asserts a range is wrong — only that it
    should be reviewed.
    """
    findings: list[dict] = []
    by_cidr: dict[str, set] = {}
    for cidr, name in ranges or []:
        name = (name or "").strip() or "trusted location"
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except (ValueError, TypeError):
            findings.append({"severity": "medium", "cidr": str(cidr), "name": name,
                             "issue": "not a valid CIDR — cannot be evaluated"})
            continue
        key = str(net)
        by_cidr.setdefault(key, set()).add(name)
        # A small range that is (or contains) a known public resolver.
        resolver = ""
        if net.num_addresses <= 256:
            for rip, prov in _PUBLIC_RESOLVERS.items():
                try:
                    if ipaddress.ip_address(rip) in net:
                        resolver = prov
                        break
                except ValueError:
                    continue
        addr = net.network_address
        if resolver:
            findings.append({"severity": "high", "cidr": key, "name": name,
                             "issue": f"public DNS resolver ({resolver}) — not an office network; review or remove"})
        elif (not _is_doc_range(addr) and (addr.is_private or addr.is_loopback
              or addr.is_link_local or addr.is_reserved or addr.is_multicast
              or addr.is_unspecified)):
            findings.append({"severity": "high", "cidr": key, "name": name,
                             "issue": "private or reserved address — not a public internet location"})
        elif net.version == 4 and net.prefixlen <= _BROAD_IPV4_PREFIX:
            findings.append({"severity": "medium", "cidr": key, "name": name,
                             "issue": f"very large range ({net.num_addresses:,} addresses) — broader than a site; review"})
    for key, names in by_cidr.items():
        if len(names) >= 2:
            findings.append({"severity": "low", "cidr": key, "name": ", ".join(sorted(names)),
                             "issue": f"trusted under {len(names)} names — likely a duplicate; dedupe"})
    findings.sort(key=lambda f: (_HYGIENE_ORDER.get(f["severity"], 3), f["cidr"]))
    return findings

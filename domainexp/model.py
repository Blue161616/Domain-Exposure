"""Data model: assets, IP records, source results and exposure buckets."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from enum import Enum


class Bucket(str, Enum):
    OWNED_MONITORED = "owned_monitored"
    OWNED_UNMONITORED = "owned_unmonitored"
    TRUSTED_PERIMETER = "trusted_perimeter"
    EXTERNAL_HOSTER = "external_hoster"
    UNATTRIBUTED = "unattributed"
    UNRESOLVED = "unresolved"

    @property
    def label(self) -> str:
        return {
            Bucket.OWNED_MONITORED: "Owned + Monitored",
            Bucket.OWNED_UNMONITORED: "Owned, unmonitored",
            Bucket.TRUSTED_PERIMETER: "Trusted perimeter",
            Bucket.EXTERNAL_HOSTER: "External hoster",
            Bucket.UNATTRIBUTED: "Unattributed",
            Bucket.UNRESOLVED: "Unresolved",
        }[self]


class SourceStatus(str, Enum):
    OK = "ok"
    NOT_AUTHORISED = "not_authorised"
    ERROR = "error"
    SKIPPED = "skipped"


@dataclass
class SourceResult:
    """Outcome of pulling one tenant source. Honest by construction: a source
    that could not be read keeps its reason, never a silent empty pass."""

    name: str
    status: SourceStatus
    reason: str = ""
    count: int = 0
    fetched_at: float = field(default_factory=time.time)
    # Fields the richer export carries that this upload did not (older export, or
    # the portal "Export to CSV" that omits them). Named so the UI can say which
    # signal is unavailable rather than silently treating absent as empty/safe.
    missing_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class IpRecord:
    ip: str
    version: int = 4  # 4 or 6
    # attribution flags
    azure_resource_id: str = ""
    azure_subscription: str = ""  # subscription GUID
    azure_subscription_name: str = ""  # friendly subscription name (not the GUID)
    azure_owner_tag: str = ""  # Azure resource 'owner' tag, if set
    azure_resource_group: str = ""  # resource group of the public-IP resource
    azure_attached_to: str = ""  # resource the public IP is attached to (NIC/LB/AppGW/…)
    azure_vm_name: str = ""  # VM behind the public IP, when it attaches to one
    azure_os_type: str = ""  # VM OS type from the image (Windows / Linux)
    azure_image_publisher: str = ""  # VM image publisher (e.g. MicrosoftWindowsServer)
    azure_backend_hosts: list[str] = field(default_factory=list)  # LB/AppGW backend targets
    mde_device: str = ""  # device DNS name if an MDE internet-facing device sits here
    mde_device_id: str = ""  # Defender DeviceId (stable identifier)
    mde_device_type: str = ""  # server / workstation / network device / …
    mde_onboarding: str = ""
    mde_os: str = ""  # OS from Defender (passive — only for monitored devices)
    mde_internet_facing: bool = False  # Defender flagged this device internet-facing on this IP
    mde_shared_ip: bool = False  # this public IP is reported by several Defender devices (shared NAT/egress)
    mde_ip_device_count: int = 0  # how many distinct Defender devices report this IP
    mde_software: list[str] = field(default_factory=list)  # Defender TVM inventory
    mde_vulns: list[dict] = field(default_factory=list)  # Defender TVM known CVEs on the device
    named_location: str = ""  # trusted named-location display name
    asn_provider: str = ""  # known hoster/CDN name, if classified
    is_cdn: bool = False
    # geolocation (best-effort, for the map)
    lat: float | None = None
    lon: float | None = None
    country: str = ""
    city: str = ""
    geo_org: str = ""
    asn: str = ""  # network owner string from ip-api (for owner attribution)
    # Shodan InternetDB (external view — open ports, software, known CVEs)
    ports: list[int] = field(default_factory=list)
    software: list[str] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    shodan_hostnames: list[str] = field(default_factory=list)  # names Shodan has for this IP
    shodan_foreign_domain: str = ""  # a Shodan hostname on a different registrable domain than scanned
    bucket: Bucket = Bucket.UNATTRIBUTED
    notes: list[str] = field(default_factory=list)
    # Phase 2 — three separate, evidence-based fields (set by exposure.apply_exposure)
    ownership: str = "third_party"       # ours | unclear | third_party
    ownership_label: str = "Third party"
    asset_type: str = "unknown"          # windows_host | linux_host | waf_lb | network_device | paas | unknown
    asset_type_label: str = "Unknown"
    asset_type_confidence: str = "low"   # high | medium | low
    asset_type_evidence: str = ""
    mde_status: str = "identify_first"   # covered | mde_missing | not_applicable | identify_first | third_party
    mde_status_label: str = "Identify first"
    mde_reason: str = ""
    saas_service: str = ""  # Microsoft 365 service (Exchange Online, ...) if recognised
    backends: list[dict] = field(default_factory=list)  # WAF/LB backends judged separately
    threats: dict = field(default_factory=dict)  # Phase 4 — profile id → verdict result

    @property
    def owned(self) -> bool:
        return bool(self.azure_resource_id)

    @property
    def monitored(self) -> bool:
        return bool(self.mde_device)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["bucket"] = self.bucket.value
        d["bucket_label"] = self.bucket.label
        d["owned"] = self.owned
        d["monitored"] = self.monitored
        return d


@dataclass
class HostRecord:
    hostname: str
    discovered_via: str = "seed"  # subfinder | crtsh | apex-pivot | seed | input
    ips: list[str] = field(default_factory=list)
    dns_provider: str = ""  # DNS operator from the authoritative nameservers
    cname: str = ""  # CNAME target, when the name is an alias
    dangling: bool = False  # alias whose target does not resolve (takeover risk)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Run:
    id: str
    input_url: str
    apex: str = ""
    demo: bool = False
    source_mode: str = "public"  # live | import | public | demo
    created_at: float = field(default_factory=time.time)
    apexes: list[str] = field(default_factory=list)
    hosts: list[HostRecord] = field(default_factory=list)
    ip_records: dict[str, IpRecord] = field(default_factory=dict)
    sources: list[SourceResult] = field(default_factory=list)
    status: str = "running"  # running | done | error
    error: str = ""
    demo_profiles: list = field(default_factory=list)  # demo-only extra exploit meta
    # Import-mode export completeness. Advanced hunting caps CSV exports at 100,000
    # rows; a verdict read from a truncated or partial export is unsound, so the UI
    # warns and per-host verdicts fall back to "to verify" rather than "patched".
    vuln_truncated: bool = False
    software_truncated: bool = False
    vuln_device_count: int = 0  # devices the imported Defender CVE export covers
    # Hygiene review of the Entra trusted named locations (public resolvers,
    # private/reserved ranges, over-broad ranges, duplicates) — advisory only.
    trusted_location_warnings: list = field(default_factory=list)

    def summary(self) -> dict:
        counts: dict[str, int] = {b.value: 0 for b in Bucket}
        for rec in self.ip_records.values():
            counts[rec.bucket.value] += 1
        # Unresolved is a host-level signal (no IP record exists for it).
        counts[Bucket.UNRESOLVED.value] = sum(1 for h in self.hosts if not h.ips)
        return {
            "hosts": len(self.hosts),
            "ips": len(self.ip_records),
            "unresolved_hosts": counts[Bucket.UNRESOLVED.value],
            "buckets": counts,
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "input_url": self.input_url,
            "apex": self.apex,
            "apexes": self.apexes,
            "demo": self.demo,
            "source_mode": self.source_mode,
            "created_at": self.created_at,
            "status": self.status,
            "error": self.error,
            "hosts": [h.to_dict() for h in self.hosts],
            "ip_records": {ip: r.to_dict() for ip, r in self.ip_records.items()},
            "sources": [s.to_dict() for s in self.sources],
            "summary": self.summary(),
            "demo_profiles": self.demo_profiles,
            "vuln_truncated": self.vuln_truncated,
            "software_truncated": self.software_truncated,
            "vuln_device_count": self.vuln_device_count,
            "trusted_location_warnings": self.trusted_location_warnings,
        }

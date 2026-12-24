"""Attribution and bucket assignment.

Given the three tenant datasets (pulled once per run), decide, for each public
IP, which exposure bucket it belongs to. Pure logic, fully unit-testable.
"""
from __future__ import annotations

import ipaddress

from .asn import classify_ip
from .model import Bucket, IpRecord


def build_trusted_networks(cidrs) -> list[tuple[object, str]]:
    """Parse (cidr, name) pairs into (ip_network, name), skipping bad entries."""
    nets: list[tuple[object, str]] = []
    for cidr, name in cidrs:
        try:
            nets.append((ipaddress.ip_network(cidr, strict=False), name))
        except (ValueError, TypeError):
            continue
    return nets


def _ip_version(ip: str) -> int:
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return 4


def short_name(name: str) -> str:
    """A host's leading label, lower-cased — the part a Defender DeviceName and an
    Azure VM name share (e.g. 'WWW01.corp.local' and 'WWW01' both → 'www01')."""
    return (name or "").split(".")[0].strip().lower()


def index_mde_by_name(mde_map: dict) -> dict:
    """Index Defender devices by short host name. Defender keys devices by their
    reported public IP, which for a VM behind a load balancer / NAT differs from
    the inbound Azure public IP — so an Azure VM is matched to its device by name
    when the IPs do not meet. First device of a given name wins."""
    out: dict[str, dict] = {}
    for info in mde_map.values():
        key = short_name(info.get("device", ""))
        if key:
            out.setdefault(key, info)
    return out


def _in_trusted(ip: str, trusted_nets) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for network, name in trusted_nets:
        if addr.version == network.version and addr in network:
            return name
    return ""


def attribute_ip(
    ip: str,
    azure_map: dict,
    mde_map: dict,
    trusted_nets: list,
    software_map: dict | None = None,
    vuln_map: dict | None = None,
    mde_by_name: dict | None = None,
) -> IpRecord:
    """Build an attributed IpRecord for one IP. Maps are keyed by IP string;
    ``software_map`` (Defender TVM inventory) and ``vuln_map`` (Defender TVM
    known CVEs) are keyed by lower-case device name. ``mde_by_name`` (from
    :func:`index_mde_by_name`) lets an Azure VM whose public IP does not match a
    Defender device be joined to one by device-name ↔ VM-name."""
    rec = IpRecord(ip=ip, version=_ip_version(ip))

    az = azure_map.get(ip)
    if az:
        rec.azure_resource_id = az.get("resource_id", "") or az.get("id", "") or az.get("name", "") or "azure"
        rec.azure_subscription = az.get("subscription", "")
        rec.azure_subscription_name = az.get("subscription_name", "")
        rec.azure_owner_tag = az.get("owner_tag", "")
        rec.azure_resource_group = az.get("resource_group", "")
        rec.azure_attached_to = az.get("associated", "") or az.get("attached", "")
        rec.azure_vm_name = az.get("vm_name", "")
        rec.azure_os_type = az.get("os_type", "")
        rec.azure_image_publisher = az.get("image_publisher", "")
        rec.azure_backend_hosts = list(az.get("backend_hosts", []) or [])

    mde = mde_map.get(ip)
    # No device at this IP, but this is an Azure VM and a Defender device carries
    # the same host name — the VM's inbound IP and the device's reported public IP
    # differ (load balancer / NAT). Join them by name so the VM shows as covered.
    joined_by_name = False
    if not mde and mde_by_name and rec.azure_vm_name:
        mde = mde_by_name.get(short_name(rec.azure_vm_name))
        joined_by_name = bool(mde)
    if mde:
        rec.mde_device = mde.get("device", "") or mde.get("computerDnsName", "") or "device"
        rec.mde_device_id = mde.get("device_id", "") or mde.get("deviceId", "")
        rec.mde_device_type = mde.get("device_type", "") or mde.get("deviceType", "")
        rec.mde_onboarding = mde.get("onboarding", "") or mde.get("onboardingStatus", "")
        rec.mde_os = mde.get("os", "") or mde.get("osplatform", "")
        rec.mde_internet_facing = bool(mde.get("internet_facing"))
        rec.mde_shared_ip = bool(mde.get("shared"))
        rec.mde_ip_device_count = int(mde.get("device_count", 0) or 0)
        if joined_by_name:
            rec.notes.append(
                f"Defender device '{rec.mde_device}' matched by VM name — its "
                "reported public IP differs from this resource's")
        if software_map:
            rec.mde_software = list(software_map.get(rec.mde_device.lower(), []))
        if vuln_map:
            rec.mde_vulns = list(vuln_map.get(rec.mde_device.lower(), []))

    named = _in_trusted(ip, trusted_nets)
    if named:
        rec.named_location = named

    provider, is_cdn = classify_ip(ip)
    if provider:
        rec.asn_provider = provider
        rec.is_cdn = is_cdn

    assign_bucket(rec)
    return rec


def assign_bucket(rec: IpRecord) -> IpRecord:
    """Set rec.bucket from its attribution flags, in priority order."""
    if rec.owned and rec.monitored:
        rec.bucket = Bucket.OWNED_MONITORED
    elif rec.monitored and not rec.owned:
        rec.bucket = Bucket.OWNED_MONITORED
        rec.notes.append("Defender-monitored device, not in the Azure public-IP set")
    elif rec.owned and not rec.monitored:
        rec.bucket = Bucket.OWNED_UNMONITORED
        rec.notes.append("Azure public IP with no Defender internet-facing device behind it")
    elif rec.named_location:
        rec.bucket = Bucket.TRUSTED_PERIMETER
    elif rec.asn_provider:
        rec.bucket = Bucket.EXTERNAL_HOSTER
        if rec.is_cdn:
            rec.notes.append(f"Behind {rec.asn_provider}; the true origin is not asserted")
    else:
        rec.bucket = Bucket.UNATTRIBUTED
        rec.notes.append("Resolves but matches no owned/trusted source and no known hoster")
    return rec

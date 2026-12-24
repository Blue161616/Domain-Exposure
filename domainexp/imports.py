"""Import path: parse operator-supplied exports instead of pulling live.

For organisations that cannot get an app registration approved but do have
Reader-level access, the three tenant sources can be exported by hand (or with a
Reader-only script) and pasted/uploaded. These parsers turn each export into the
same maps the classifier consumes, so the import and live paths are identical
downstream. Mirrors Sightline Light's import formats.

Everything here is pure parsing — no network — and fully unit-testable.
"""
from __future__ import annotations

import csv
import io
import json
import re

from .model import SourceResult, SourceStatus

# ── copy-paste snippets shown in the UI ──────────────────────────────────────

MDE_KQL = """DeviceInfo
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, *) by DeviceId
| extend AF = parse_json(AdditionalFields)
| project DeviceName, DeviceId, DeviceType, OnboardingStatus, IsInternetFacing, PublicIP,
          OSPlatform, OSVersion,
          PublicScannedIp = tostring(AF.InternetFacingPublicScannedIp)"""

MDE_SOFTWARE_KQL = """DeviceTvmSoftwareInventory
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion"""

MDE_VULN_KQL = """DeviceTvmSoftwareVulnerabilities
| summarize by DeviceName, DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion,
            CveId, VulnerabilitySeverityLevel"""

# Public IPs enriched with the resource and, where the IP attaches to a VM, the
# VM's name, OS type and image publisher (publicIP → NIC → VM joins). Reader on
# the subscriptions is enough — no app registration. IPs fronted by a load
# balancer or app gateway leave the VM columns blank (no single VM behind them).
AZURE_PS = '''Search-AzGraph -First 1000 -Query @"
Resources
| where type =~ 'microsoft.network/publicipaddresses' and isnotempty(properties.ipAddress)
| extend ipConfigId = tolower(tostring(properties.ipConfiguration.id))
| extend nicId = iff(ipConfigId has '/ipconfigurations/', substring(ipConfigId, 0, indexof(ipConfigId, '/ipconfigurations/')), '')
| join kind=leftouter (ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, subscriptionName = name) on subscriptionId
| join kind=leftouter (Resources | where type =~ 'microsoft.network/networkinterfaces' | extend nicId = tolower(id) | project nicId, vmId = tolower(tostring(properties.virtualMachine.id))) on nicId
| join kind=leftouter (Resources | where type =~ 'microsoft.compute/virtualmachines' | extend vmId = tolower(id) | project vmId, vmName = name, osType = tostring(properties.storageProfile.osDisk.osType), imagePublisher = tostring(properties.storageProfile.imageReference.publisher)) on vmId
| project name, ipAddress = tostring(properties.ipAddress), sku = tostring(sku.name), owner = tostring(tags['owner']), resourceId = id, resourceGroup, subscriptionName, attachedTo = tostring(split(tostring(properties.ipConfiguration.id), '/')[8]), vmName, osType, imagePublisher
"@ | Export-Csv -NoTypeInformation -Path azure-public-ips.csv'''

ENTRA_PS = """# Trusted IP named locations, one row per CIDR.
Connect-MgGraph -Scopes Policy.Read.All -NoWelcome

$rows = foreach ($loc in (Invoke-MgGraphRequest -Method GET `
    -Uri 'v1.0/identity/conditionalAccess/namedLocations').value) {
  if ($loc.'@odata.type' -ne '#microsoft.graph.ipNamedLocation') { continue }
  if (-not $loc.isTrusted) { continue }
  foreach ($r in $loc.ipRanges) {
    [pscustomobject]@{
      NAME    = $loc.displayName
      CIDR    = $r.cidrAddress
      VERSION = $(if ($r.'@odata.type' -match 'iPv6') { 'IPv6' } else { 'IPv4' })
    }
  }
}
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 .\\entra-trusted-locations.csv"""

# Verified custom domains, one per line — the picker's input. Domain.Read.All is
# a read-only scope; *.onmicrosoft.com and Microsoft-owned domains are dropped in
# the UI, so the raw list is fine to paste or upload.
DOMAINS_PS = """Connect-MgGraph -Scopes Domain.Read.All -NoWelcome
Get-MgDomain | Where-Object { $_.IsVerified } |
  Select-Object -ExpandProperty Id |
  Set-Content -Encoding UTF8 .\\domains.txt"""

SNIPPETS = {
    "mde_kql": MDE_KQL,
    "mde_software_kql": MDE_SOFTWARE_KQL,
    "mde_vuln_kql": MDE_VULN_KQL,
    "azure_ps": AZURE_PS,
    "entra_ps": ENTRA_PS,
    "domains_ps": DOMAINS_PS,
}


def _software_label(vendor: str, name: str, version: str) -> str:
    return " ".join(x for x in [vendor.title() if vendor else "", name, version] if x).strip()


# Defender advanced-hunting caps a CSV export at this many result rows. An export
# at (or above) the cap is almost certainly cut off — so any "patched" read from
# it is unsound, and the UI must say so.
AH_EXPORT_CAP = 100000

# A public IP reported by this many or more distinct Defender devices is treated
# as a shared NAT/egress address: coverage can't be attributed to a single host.
SHARED_IP_MIN = 2


def looks_truncated(text: str, cap: int = AH_EXPORT_CAP) -> bool:
    """True when a Defender CSV export looks cut off at the advanced-hunting cap.

    A cheap line count: header + data rows. The final row may lack a trailing
    newline, so count("\\n") can be one short — hence the +1. Blank text is not
    truncated (there is simply no export)."""
    if not (text or "").strip():
        return False
    return text.count("\n") + 1 >= cap


# ── csv helpers ──────────────────────────────────────────────────────────────

def _norm(key: str) -> str:
    return re.sub(r"[\s_\-]", "", (key or "").strip().lower())


def _rows(text: str) -> list[dict]:
    """Parse CSV text into dicts keyed by normalised header."""
    reader = csv.reader(io.StringIO(text))
    rows = [r for r in reader if any(c.strip() for c in r)]
    if len(rows) < 2:
        return []
    header = [_norm(c) for c in rows[0]]
    out: list[dict] = []
    for raw in rows[1:]:
        out.append({header[i]: (raw[i] if i < len(raw) else "") for i in range(len(header))})
    return out


def _first(row: dict, *keys: str) -> str:
    for k in keys:
        v = row.get(k)
        if v:
            return v.strip()
    return ""


_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-f:]+:[0-9a-f:]+$", re.I)


def _looks_like_ip(value: str) -> bool:
    return bool(_IP_RE.match(value or ""))


def _split_hosts(value: str) -> list[str]:
    """Split a multi-host cell (';', ',' or whitespace separated) into a list."""
    return [h for h in re.split(r"[;,\s]+", (value or "").strip()) if h]


def _header_keys(rows: list[dict]) -> set[str]:
    """Normalised column names present in a parsed CSV (every row shares them)."""
    return set(rows[0].keys()) if rows else set()


def _missing(header: set[str], wanted: list[tuple[str, str]]) -> list[str]:
    """Friendly names of the wanted columns that this export does not carry.

    Honest-by-construction: a column that is absent is reported, not silently
    treated as empty, so the UI can say which signal is unavailable.
    """
    return [label for aliases, label in
            [((a.split("|")), lbl) for a, lbl in wanted]
            if not any(k in header for k in aliases)]


# ── parsers ──────────────────────────────────────────────────────────────────

def parse_defender(text: str):
    """Defender advanced-hunting CSV → {ip: {device, onboarding, internet_facing}}.

    Reads PublicIP and, where present, PublicScannedIp. Not filtered on
    IsInternetFacing (a filtered file would invent coverage gaps); the flag is
    recorded per IP when present.
    """
    name = "mde_internet_facing"
    if not (text or "").strip():
        return {}, SourceResult(name, SourceStatus.SKIPPED, "no Defender export provided")
    rows = _rows(text)
    if not rows:
        return {}, SourceResult(name, SourceStatus.ERROR, "could not parse Defender CSV (need a header row)")
    header = _header_keys(rows)
    out: dict[str, dict] = {}
    all_devices: set[str] = set()       # distinct devices in the export (not IPs)
    ip_devices: dict[str, set] = {}     # ip → distinct devices that report it
    for row in rows:
        device = _first(row, "devicename", "name") or "device"
        dev_key = (_first(row, "deviceid") or device).lower()
        all_devices.add(dev_key)
        onboarding = _first(row, "onboardingstatus")
        facing = _first(row, "isinternetfacing").lower() in ("true", "1", "yes")
        os_plat = _first(row, "osplatform", "os")
        os_ver = _first(row, "osversion")
        os_str = (f"{os_plat} {os_ver}".strip()) if os_plat else ""
        for ip in {_first(row, "publicip"), _first(row, "publicscannedip")}:
            if ip and _looks_like_ip(ip):
                out[ip] = {
                    "device": device,
                    "device_id": _first(row, "deviceid"),
                    "device_type": _first(row, "devicetype"),
                    "onboarding": onboarding,
                    "internet_facing": facing,
                    "os": os_str,
                }
                ip_devices.setdefault(ip, set()).add(dev_key)
    # A public IP reported by several distinct devices is a shared NAT/egress
    # address — a device on it does not prove coverage of a specific host.
    for ip, entry in out.items():
        n = len(ip_devices.get(ip, ()))
        entry["device_count"] = n
        entry["shared"] = n >= SHARED_IP_MIN
    missing = _missing(header, [("deviceid", "DeviceId"), ("devicetype", "DeviceType")])
    # Count distinct devices, not IP rows: the export describes devices, and a
    # shared egress IP would otherwise make the device total look far smaller.
    return out, SourceResult(name, SourceStatus.OK, count=len(all_devices), missing_fields=missing)


def parse_defender_software(text: str) -> dict[str, list[str]]:
    """Defender TVM software-inventory CSV → {lower-case device: ["Vendor Name Version"]}.

    Pure parsing; attaches to a monitored IP later by device name. Empty when no
    export is given (the column just stays blank)."""
    out: dict[str, list[str]] = {}
    if not (text or "").strip():
        return out
    for row in _rows(text):
        dev = _first(row, "devicename").lower()
        sname = _first(row, "softwarename")
        if not dev or not sname:
            continue
        label = _software_label(_first(row, "softwarevendor"), sname, _first(row, "softwareversion"))
        out.setdefault(dev, [])
        if label and label not in out[dev]:
            out[dev].append(label)
    return out


def parse_defender_vulnerabilities(text: str) -> dict[str, list[dict]]:
    """Defender TVM vulnerabilities CSV (DeviceTvmSoftwareVulnerabilities)
    → {lower-case device: [{cve, software, version, severity}]}.

    Keyed by device name so it attaches to a monitored IP later, like the
    software inventory. These are Defender-asserted known CVEs on the device —
    distinct from the external Shodan view. Empty when no export is given."""
    out: dict[str, list[dict]] = {}
    if not (text or "").strip():
        return out
    for row in _rows(text):
        dev = _first(row, "devicename").lower()
        cve = _first(row, "cveid", "cve")
        if not dev or not cve:
            continue
        entry = {
            "cve": cve,
            "software": _software_label(
                _first(row, "softwarevendor"), _first(row, "softwarename"), ""),
            "version": _first(row, "softwareversion"),
            "severity": _first(row, "vulnerabilityseveritylevel", "severity"),
        }
        out.setdefault(dev, [])
        if entry not in out[dev]:
            out[dev].append(entry)
    return out


def parse_azure(text: str):
    """Azure public-IP CSV (portal 'Export to CSV' or the Resource Graph script)
    → {ip: {resource_id, name, sku, associated}}."""
    name = "azure_public_ips"
    if not (text or "").strip():
        return {}, SourceResult(name, SourceStatus.SKIPPED, "no Azure export provided")
    rows = _rows(text)
    if not rows:
        return {}, SourceResult(name, SourceStatus.ERROR, "could not parse Azure CSV (need a header row)")
    header = _header_keys(rows)
    out: dict[str, dict] = {}
    for row in rows:
        ip = _first(row, "ipaddress", "ip")
        if not ip or not _looks_like_ip(ip):
            continue
        res_name = _first(row, "name") or "azure"
        out[ip] = {
            "resource_id": res_name,
            "subscription": _first(row, "subscriptionid", "subscription"),
            "subscription_name": _first(row, "subscriptionname", "subscription"),
            "owner_tag": _first(row, "owner", "ownertag"),
            "name": res_name,
            "sku": _first(row, "sku"),
            "associated": _first(row, "associatedto", "attachedto"),
            "resource_group": _first(row, "resourcegroup"),
            "vm_name": _first(row, "vmname"),
            "os_type": _first(row, "ostype"),
            "image_publisher": _first(row, "imagepublisher"),
            "backend_hosts": _split_hosts(_first(row, "backendhosts", "backends", "backendpool")),
        }
    missing = _missing(header, [
        ("resourcegroup", "resourceGroup"),
        ("vmname", "vmName"),
        ("ostype", "osType"),
        ("imagepublisher", "imagePublisher"),
    ])
    return out, SourceResult(name, SourceStatus.OK, count=len(out), missing_fields=missing)


def parse_entra(text: str):
    """Entra trusted named locations, from either the exported CSV (NAME, CIDR)
    or the raw Graph JSON → [(cidr, display_name)]."""
    name = "trusted_named_locations"
    text = (text or "").strip()
    if not text:
        return [], SourceResult(name, SourceStatus.SKIPPED, "no named-locations export provided (optional)")

    # Graph JSON?
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return [], SourceResult(name, SourceStatus.ERROR, f"invalid JSON: {exc}")
        locations = data.get("value", data) if isinstance(data, dict) else data
        ranges: list[tuple[str, str]] = []
        for loc in locations or []:
            if not isinstance(loc, dict):
                continue
            if "ipNamedLocation" not in (loc.get("@odata.type", "") or ""):
                continue
            if not loc.get("isTrusted"):
                continue
            disp = loc.get("displayName", "") or "trusted location"
            for rng in loc.get("ipRanges", []) or []:
                cidr = (rng.get("cidrAddress") or "").strip()
                if cidr:
                    ranges.append((cidr, disp))
        return ranges, SourceResult(name, SourceStatus.OK, count=len(ranges))

    # CSV
    rows = _rows(text)
    if not rows:
        return [], SourceResult(name, SourceStatus.ERROR, "could not parse named-locations CSV")
    ranges = []
    for row in rows:
        cidr = _first(row, "cidr", "cidraddress", "iprange")
        disp = _first(row, "name", "displayname") or "trusted location"
        if cidr:
            ranges.append((cidr, disp))
    return ranges, SourceResult(name, SourceStatus.OK, count=len(ranges))

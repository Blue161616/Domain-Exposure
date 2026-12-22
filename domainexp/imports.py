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
| project DeviceName, DeviceId, OnboardingStatus, IsInternetFacing, PublicIP,
          OSPlatform, OSVersion,
          PublicScannedIp = tostring(AF.InternetFacingPublicScannedIp)"""

MDE_SOFTWARE_KQL = """DeviceTvmSoftwareInventory
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion"""

AZURE_PS = (
    'Search-AzGraph -First 1000 -Query "Resources '
    "| where type =~ 'microsoft.network/publicipaddresses' "
    "| join kind=leftouter (ResourceContainers "
    "| where type =~ 'microsoft.resources/subscriptions' "
    "| project subscriptionId, subscriptionName = name) on subscriptionId "
    "| project name, ipAddress = tostring(properties.ipAddress), "
    "sku = tostring(sku.name), owner = tostring(tags['owner']), subscriptionName, "
    "associatedTo = tostring(split(tostring(properties.ipConfiguration.id), '/')[8])\" "
    "| Export-Csv -NoTypeInformation -Path azure-public-ips.csv"
)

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

SNIPPETS = {
    "mde_kql": MDE_KQL,
    "mde_software_kql": MDE_SOFTWARE_KQL,
    "azure_ps": AZURE_PS,
    "entra_ps": ENTRA_PS,
}


def _software_label(vendor: str, name: str, version: str) -> str:
    return " ".join(x for x in [vendor.title() if vendor else "", name, version] if x).strip()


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
    out: dict[str, dict] = {}
    for row in rows:
        device = _first(row, "devicename", "name") or "device"
        onboarding = _first(row, "onboardingstatus")
        facing = _first(row, "isinternetfacing").lower() in ("true", "1", "yes")
        os_plat = _first(row, "osplatform", "os")
        os_ver = _first(row, "osversion")
        os_str = (f"{os_plat} {os_ver}".strip()) if os_plat else ""
        for ip in {_first(row, "publicip"), _first(row, "publicscannedip")}:
            if ip and _looks_like_ip(ip):
                out[ip] = {
                    "device": device,
                    "onboarding": onboarding,
                    "internet_facing": facing,
                    "os": os_str,
                }
    return out, SourceResult(name, SourceStatus.OK, count=len(out))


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


def parse_azure(text: str):
    """Azure public-IP CSV (portal 'Export to CSV' or the Resource Graph script)
    → {ip: {resource_id, name, sku, associated}}."""
    name = "azure_public_ips"
    if not (text or "").strip():
        return {}, SourceResult(name, SourceStatus.SKIPPED, "no Azure export provided")
    rows = _rows(text)
    if not rows:
        return {}, SourceResult(name, SourceStatus.ERROR, "could not parse Azure CSV (need a header row)")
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
            "associated": _first(row, "associatedto"),
        }
    return out, SourceResult(name, SourceStatus.OK, count=len(out))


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

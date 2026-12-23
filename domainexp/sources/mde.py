"""Defender for Endpoint internet-facing devices via Microsoft Graph advanced
hunting (delegated ThreatHunting.Read.All).

Uses POST /security/runHuntingQuery — the Graph replacement for the retiring
Defender advancedqueries endpoints. The authoritative internet-facing signal is
DeviceInfo.IsInternetFacing; it is set only on the rows where Defender saw the
external-facing activity, so flagged devices are collected first, then the
latest record per device is read (mirrors Microsoft's own query, per Sightline).
"""
from __future__ import annotations

import requests

from ..model import SourceResult, SourceStatus

_NAME = "mde_internet_facing"
_ENDPOINT = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
_KQL = (
    "let facing = DeviceInfo "
    "| where Timestamp > ago(30d) "
    "| where IsInternetFacing == true "
    "| distinct DeviceId; "
    "DeviceInfo "
    "| where Timestamp > ago(30d) "
    "| where DeviceId in (facing) "
    "| summarize arg_max(Timestamp, *) by DeviceId "
    "| where isnotempty(PublicIP) "
    "| project DeviceName, PublicIP, OnboardingStatus, SensorHealthState, OSPlatform"
)


_SOFTWARE_NAME = "mde_software"
_SOFTWARE_KQL = (
    "DeviceTvmSoftwareInventory "
    "| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion"
)


def fetch_mde_software(token, timeout=90):
    """Defender TVM software inventory → ({lower-case device: [labels]}, SourceResult).

    Needs Defender Vulnerability Management; without it the hunting table is
    unavailable and the result is empty with the reason (never a false pass)."""
    if not token:
        return {}, SourceResult(_SOFTWARE_NAME, SourceStatus.NOT_AUTHORISED, "no Graph token — not signed in")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    out: dict[str, list[str]] = {}
    try:
        resp = requests.post(_ENDPOINT, headers=headers, json={"query": _SOFTWARE_KQL}, timeout=timeout)
        if resp.status_code in (401, 403):
            return {}, SourceResult(
                _SOFTWARE_NAME, SourceStatus.NOT_AUTHORISED,
                f"ThreatHunting.Read.All / TVM access required (HTTP {resp.status_code})",
            )
        if resp.status_code != 200:
            return {}, SourceResult(
                _SOFTWARE_NAME, SourceStatus.ERROR, f"HTTP {resp.status_code}: {resp.text[:200]}"
            )
        rows = resp.json().get("results") or resp.json().get("Results") or []
        for row in rows:
            dev = (row.get("DeviceName") or "").lower()
            sname = row.get("SoftwareName") or ""
            if not dev or not sname:
                continue
            vendor = (row.get("SoftwareVendor") or "")
            ver = (row.get("SoftwareVersion") or "")
            label = " ".join(x for x in [vendor.title() if vendor else "", sname, ver] if x).strip()
            out.setdefault(dev, [])
            if label and label not in out[dev]:
                out[dev].append(label)
        return out, SourceResult(_SOFTWARE_NAME, SourceStatus.OK, count=len(out))
    except requests.RequestException as exc:
        return out, SourceResult(_SOFTWARE_NAME, SourceStatus.ERROR, str(exc))


_VULN_NAME = "mde_vulns"
_VULN_KQL = (
    "DeviceTvmSoftwareVulnerabilities "
    "| project DeviceName, CveId, SoftwareVendor, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel"
)


def fetch_mde_vulns(token, timeout=90):
    """Defender TVM known CVEs per device
    → ({lower-case device: [{cve, software, version, severity}]}, SourceResult).

    Same advanced-hunting endpoint and licensing as the software inventory
    (needs Defender Vulnerability Management); without it the table is
    unavailable and the result is empty with the reason, never a false pass.
    The shape mirrors imports.parse_defender_vulnerabilities, so the live and
    import paths feed the threat engine identically."""
    if not token:
        return {}, SourceResult(_VULN_NAME, SourceStatus.NOT_AUTHORISED, "no Graph token — not signed in")
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    out: dict[str, list[dict]] = {}
    try:
        resp = requests.post(_ENDPOINT, headers=headers, json={"query": _VULN_KQL}, timeout=timeout)
        if resp.status_code in (401, 403):
            return {}, SourceResult(
                _VULN_NAME, SourceStatus.NOT_AUTHORISED,
                f"ThreatHunting.Read.All / TVM access required (HTTP {resp.status_code})",
            )
        if resp.status_code != 200:
            return {}, SourceResult(
                _VULN_NAME, SourceStatus.ERROR, f"HTTP {resp.status_code}: {resp.text[:200]}"
            )
        rows = resp.json().get("results") or resp.json().get("Results") or []
        for row in rows:
            dev = (row.get("DeviceName") or "").lower()
            cve = row.get("CveId") or ""
            if not dev or not cve:
                continue
            vendor = row.get("SoftwareVendor") or ""
            sname = row.get("SoftwareName") or ""
            entry = {
                "cve": cve,
                "software": " ".join(x for x in [vendor.title() if vendor else "", sname] if x).strip(),
                "version": row.get("SoftwareVersion") or "",
                "severity": row.get("VulnerabilitySeverityLevel") or "",
            }
            out.setdefault(dev, [])
            if entry not in out[dev]:
                out[dev].append(entry)
        return out, SourceResult(_VULN_NAME, SourceStatus.OK, count=len(out))
    except requests.RequestException as exc:
        return out, SourceResult(_VULN_NAME, SourceStatus.ERROR, str(exc))


def fetch_mde_internet_facing(token, timeout=90):
    """Return ({ip: {device, onboarding, health, os}}, SourceResult)."""
    if not token:
        return {}, SourceResult(_NAME, SourceStatus.NOT_AUTHORISED, "no Graph token — not signed in")

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    out: dict[str, dict] = {}
    try:
        resp = requests.post(_ENDPOINT, headers=headers, json={"query": _KQL}, timeout=timeout)
        if resp.status_code in (401, 403):
            return {}, SourceResult(
                _NAME,
                SourceStatus.NOT_AUTHORISED,
                f"ThreatHunting.Read.All / Defender hunting access required (HTTP {resp.status_code})",
            )
        if resp.status_code != 200:
            return {}, SourceResult(
                _NAME, SourceStatus.ERROR, f"HTTP {resp.status_code}: {resp.text[:200]}"
            )
        data = resp.json()
        rows = data.get("results") or data.get("Results") or []
        for row in rows:
            ip = (row.get("PublicIP") or "").strip()
            if ip:
                out[ip] = {
                    "device": row.get("DeviceName", ""),
                    "onboarding": row.get("OnboardingStatus", ""),
                    "health": row.get("SensorHealthState", ""),
                    "os": row.get("OSPlatform", ""),
                    # The KQL filters IsInternetFacing == true, so every row here is
                    # internet-facing. Set the flag the CSV-import path also sets:
                    # classify.py and _surface_owned both key off it, so without it a
                    # live-pulled device is never marked facing and never gets a row.
                    "internet_facing": True,
                }
        return out, SourceResult(_NAME, SourceStatus.OK, count=len(out))
    except requests.RequestException as exc:
        return out, SourceResult(_NAME, SourceStatus.ERROR, str(exc))

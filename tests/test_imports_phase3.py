"""Phase 3 — richer imports: new Azure/Defender fields, the vulnerabilities
parser, backward compatibility, and the missing-field notice. No network."""
from __future__ import annotations

from domainexp.classify import attribute_ip, build_trusted_networks
from domainexp.imports import (
    SNIPPETS,
    parse_azure,
    parse_defender,
    parse_defender_vulnerabilities,
)
from domainexp.model import SourceStatus

TRUSTED = build_trusted_networks([])


# ── Azure: new fields + backward compatibility ────────────────────────────────

def test_parse_azure_reads_vm_and_resource_fields():
    csv = (
        "name,ipAddress,sku,owner,resourceGroup,subscriptionName,attachedTo,"
        "vmName,osType,imagePublisher,backendHosts\n"
        "www-pip,20.50.1.10,Standard,web-team,rg-web,Production,WWW-nic,"
        "WWW01,Windows,MicrosoftWindowsServer,api-0;api-1\n"
    )
    azure_map, res = parse_azure(csv)
    assert res.status is SourceStatus.OK
    assert res.count == 1
    assert res.missing_fields == []  # a full export carries every column
    rec = attribute_ip("20.50.1.10", azure_map, {}, TRUSTED)
    assert rec.azure_resource_group == "rg-web"
    assert rec.azure_vm_name == "WWW01"
    assert rec.azure_os_type == "Windows"
    assert rec.azure_image_publisher == "MicrosoftWindowsServer"
    assert rec.azure_attached_to == "WWW-nic"
    assert rec.azure_backend_hosts == ["api-0", "api-1"]


def test_parse_azure_old_export_still_loads_and_flags_missing_fields():
    # The pre-Phase-3 script / portal "Export to CSV": no VM columns.
    csv = (
        "name,ipAddress,sku,subscriptionName,associatedTo\n"
        "legacy-pip,203.0.113.5,Basic,Legacy,old-nic\n"
    )
    azure_map, res = parse_azure(csv)
    assert res.status is SourceStatus.OK and res.count == 1
    # Honest: absent columns are reported, never silently treated as empty.
    assert set(res.missing_fields) == {"resourceGroup", "vmName", "osType", "imagePublisher"}
    rec = attribute_ip("203.0.113.5", azure_map, {}, TRUSTED)
    assert rec.owned  # still classified as an owned Azure IP
    assert rec.azure_attached_to == "old-nic"  # associatedTo alias still read
    assert rec.azure_os_type == ""  # not invented


# ── Defender: new fields + missing notice ─────────────────────────────────────

def test_parse_defender_reads_device_id_and_type():
    csv = (
        "DeviceName,DeviceId,DeviceType,IsInternetFacing,PublicIP,OSPlatform,OSVersion\n"
        "EDGE01,dabc123,Server,true,20.50.1.10,WindowsServer2022,10.0.20348\n"
    )
    mde_map, res = parse_defender(csv)
    assert res.status is SourceStatus.OK and res.missing_fields == []
    rec = attribute_ip("20.50.1.10", {}, mde_map, TRUSTED)
    assert rec.mde_device_id == "dabc123"
    assert rec.mde_device_type == "Server"
    assert rec.mde_os == "WindowsServer2022 10.0.20348"


def test_parse_defender_counts_devices_and_flags_shared_ips():
    # Count distinct devices, not IP rows; flag a public IP that several devices
    # report as shared (a NAT/egress address), so coverage is not mis-attributed.
    csv = (
        "DeviceName,DeviceId,IsInternetFacing,PublicIP\n"
        "A,d1,false,198.51.100.9\n"
        "B,d2,false,198.51.100.9\n"
        "C,d3,true,198.51.100.9\n"       # three devices share one egress IP
        "EDGE,d4,true,203.0.113.7\n"     # its own public IP
    )
    mde_map, res = parse_defender(csv)
    assert res.count == 4                  # four devices across two IPs
    assert mde_map["198.51.100.9"]["shared"] is True
    assert mde_map["198.51.100.9"]["device_count"] == 3
    assert mde_map["203.0.113.7"]["shared"] is False
    assert mde_map["203.0.113.7"]["device_count"] == 1


def test_parse_defender_old_export_flags_missing_device_columns():
    csv = (
        "DeviceName,IsInternetFacing,PublicIP,OSPlatform\n"
        "EDGE01,true,20.50.1.10,WindowsServer2019\n"
    )
    mde_map, res = parse_defender(csv)
    assert res.status is SourceStatus.OK
    assert set(res.missing_fields) == {"DeviceId", "DeviceType"}
    rec = attribute_ip("20.50.1.10", {}, mde_map, TRUSTED)
    assert rec.mde_device_id == "" and rec.mde_device_type == ""  # not invented


# ── Defender vulnerabilities ──────────────────────────────────────────────────

def test_parse_defender_vulnerabilities_groups_by_device():
    csv = (
        "DeviceName,DeviceId,SoftwareVendor,SoftwareName,SoftwareVersion,CveId,VulnerabilitySeverityLevel\n"
        "EDGE01,d1,Microsoft,Internet Information Services,10.0.19041,CVE-2026-105519,Critical\n"
        "EDGE01,d1,Microsoft,Internet Information Services,10.0.19041,CVE-2026-105519,Critical\n"
        "EDGE01,d1,PHP,PHP,8.3.10,CVE-2026-9999,High\n"
    )
    vmap = parse_defender_vulnerabilities(csv)
    assert "edge01" in vmap
    cves = {v["cve"] for v in vmap["edge01"]}
    assert cves == {"CVE-2026-105519", "CVE-2026-9999"}  # deduped
    iis = next(v for v in vmap["edge01"] if v["cve"] == "CVE-2026-105519")
    assert iis["version"] == "10.0.19041"
    assert iis["severity"] == "Critical"
    assert "Internet Information Services" in iis["software"]


def test_parse_defender_vulnerabilities_empty_when_blank():
    assert parse_defender_vulnerabilities("") == {}
    assert parse_defender_vulnerabilities("   ") == {}


def test_looks_truncated_flags_export_at_the_cap():
    """An export at (or above) the advanced-hunting row cap is almost certainly
    cut off — the signal the UI uses to warn and refuse a 'patched' verdict."""
    from domainexp.imports import looks_truncated

    text = "DeviceName,CveId\n" + "dev,CVE-2026-0001\n" * 9  # 10 lines
    assert looks_truncated(text, cap=100) is False   # well under the cap
    assert looks_truncated(text, cap=10) is True      # exactly at the cap → truncated
    assert looks_truncated(text, cap=9) is True        # over the cap
    assert looks_truncated("", cap=10) is False        # no export is not a truncation
    assert looks_truncated("   ", cap=10) is False


def test_vulns_attach_to_monitored_ip_by_device_name():
    mde_map = {"20.50.1.10": {"device": "EDGE01", "onboarding": "Onboarded"}}
    vuln_map = {"edge01": [{"cve": "CVE-2026-105519", "software": "IIS",
                            "version": "10.0.19041", "severity": "Critical"}]}
    rec = attribute_ip("20.50.1.10", {}, mde_map, TRUSTED, None, vuln_map)
    assert len(rec.mde_vulns) == 1
    assert rec.mde_vulns[0]["cve"] == "CVE-2026-105519"
    # No vuln_map → the field stays empty, never fabricated.
    bare = attribute_ip("20.50.1.10", {}, mde_map, TRUSTED)
    assert bare.mde_vulns == []


# ── snippets expose the new vulnerabilities query ─────────────────────────────

def test_snippets_include_vulnerabilities_query():
    assert "mde_vuln_kql" in SNIPPETS
    assert "DeviceTvmSoftwareVulnerabilities" in SNIPPETS["mde_vuln_kql"]
    assert "DeviceType" in SNIPPETS["mde_kql"]
    assert "imagePublisher" in SNIPPETS["azure_ps"]


def test_snippets_include_a_domains_script():
    # The domains panel offers a script route too — read-only Get-MgDomain.
    assert "domains_ps" in SNIPPETS
    assert "Get-MgDomain" in SNIPPETS["domains_ps"]
    assert "Domain.Read.All" in SNIPPETS["domains_ps"]

"""Unit tests for the deterministic core: classification, ASN, discovery
parsing, import parsers, and the demo run. No network is touched."""
from __future__ import annotations

from domainexp.asn import classify_ip, provider_from_owner
from domainexp.classify import attribute_ip, build_trusted_networks, index_mde_by_name
from domainexp.discovery.apex import registrable_domain
from domainexp.discovery.subfinder import parse_output
from domainexp.imports import parse_azure, parse_defender, parse_defender_software, parse_entra
from domainexp.discovery.resolve import classify_ns
from domainexp.software_filter import web_software_only
from domainexp.sources.shodan_db import friendly_cpe, software_from_cpes
from domainexp.model import Bucket, SourceStatus
from domainexp.pipeline import demo_run, _sources_from_imports, _surface_owned, _shodan_foreign
from domainexp.sources.azure_ips import fetch_azure_public_ips
from domainexp.sources.mde import fetch_mde_internet_facing, fetch_mde_software, fetch_mde_vulns
from domainexp.sources.named_locations import fetch_trusted_named_locations


# ── classification ───────────────────────────────────────────────────────────

AZURE = {"20.50.1.10": {"resource_id": "www-pip", "subscription": "s1"},
         "20.50.1.20": {"resource_id": "api-pip", "subscription": "s1"}}
MDE = {"20.50.1.10": {"device": "WWW01", "onboarding": "Onboarded"},
       "10.9.9.9": {"device": "EDGE01"}}
TRUSTED = build_trusted_networks([("198.51.100.0/24", "HQ")])


def _bucket(ip):
    return attribute_ip(ip, AZURE, MDE, TRUSTED).bucket


def test_owned_and_monitored():
    assert _bucket("20.50.1.10") == Bucket.OWNED_MONITORED


def test_owned_unmonitored():
    assert _bucket("20.50.1.20") == Bucket.OWNED_UNMONITORED


def test_monitored_not_in_azure_still_owned_monitored():
    rec = attribute_ip("10.9.9.9", AZURE, MDE, TRUSTED)
    assert rec.bucket == Bucket.OWNED_MONITORED
    assert any("not in the Azure" in n for n in rec.notes)


def test_trusted_perimeter():
    assert _bucket("198.51.100.10") == Bucket.TRUSTED_PERIMETER


def test_external_cdn():
    rec = attribute_ip("104.16.5.5", AZURE, MDE, TRUSTED)
    assert rec.bucket == Bucket.EXTERNAL_HOSTER
    assert rec.asn_provider == "Cloudflare" and rec.is_cdn


def test_unattributed():
    assert _bucket("203.0.113.99") == Bucket.UNATTRIBUTED


# ── asn ──────────────────────────────────────────────────────────────────────

def test_asn_known_and_unknown():
    assert classify_ip("104.16.5.5") == ("Cloudflare", True)
    assert classify_ip("203.0.113.1") == (None, False)
    assert classify_ip("not-an-ip") == (None, False)


# ── discovery parsing ────────────────────────────────────────────────────────

def test_registrable_domain():
    assert registrable_domain("https://app.contoso.co.uk/path") == "contoso.co.uk"
    assert registrable_domain("sub.example.com") == "example.com"


def test_subfinder_parse():
    out = parse_output("a.example.com\nB.EXAMPLE.COM\nelsewhere.org\nexample.com\n", "example.com")
    assert out == ["a.example.com", "b.example.com", "example.com"]


# ── import parsers ───────────────────────────────────────────────────────────

def test_parse_defender():
    csv = "DeviceName,PublicIP,OnboardingStatus,IsInternetFacing\nWWW01,20.50.1.10,Onboarded,true\n"
    data, res = parse_defender(csv)
    assert res.status == SourceStatus.OK
    assert data["20.50.1.10"]["device"] == "WWW01"
    assert data["20.50.1.10"]["internet_facing"] is True


def test_parse_azure_portal_csv():
    csv = "NAME,IP ADDRESS,SKU,ASSOCIATED TO\nwww-pip,20.50.1.10,Standard,nic01\n"
    data, res = parse_azure(csv)
    assert res.status == SourceStatus.OK
    assert data["20.50.1.10"]["name"] == "www-pip"


def test_parse_entra_csv():
    csv = "NAME,CIDR,VERSION\nHQ Amsterdam,198.51.100.0/24,IPv4\n"
    ranges, res = parse_entra(csv)
    assert res.status == SourceStatus.OK
    assert ranges == [("198.51.100.0/24", "HQ Amsterdam")]


def test_parse_entra_graph_json():
    js = (
        '{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","isTrusted":true,'
        '"displayName":"HQ","ipRanges":[{"@odata.type":"#microsoft.graph.iPv4CidrRange",'
        '"cidrAddress":"198.51.100.0/24"}]},'
        '{"@odata.type":"#microsoft.graph.ipNamedLocation","isTrusted":false,'
        '"displayName":"Untrusted","ipRanges":[{"cidrAddress":"10.0.0.0/8"}]}]}'
    )
    ranges, res = parse_entra(js)
    assert ranges == [("198.51.100.0/24", "HQ")]


def test_parse_empty_is_skipped():
    _, res = parse_defender("")
    assert res.status == SourceStatus.SKIPPED


def test_sources_from_imports():
    imports = {
        "defender": "DeviceName,PublicIP\nWWW01,20.50.1.10\n",
        "azure": "NAME,IP ADDRESS\nwww-pip,20.50.1.10\n",
        "entra": "NAME,CIDR\nHQ,198.51.100.0/24\n",
    }
    azure_map, mde_map, nl_ranges, results = _sources_from_imports(imports)
    assert "20.50.1.10" in azure_map and "20.50.1.10" in mde_map
    assert nl_ranges == [("198.51.100.0/24", "HQ")]
    assert all(r.status == SourceStatus.OK for r in results)


# ── sources: not-authorised path (no token, no network) ──────────────────────

def test_sources_not_authorised_without_token():
    for fetch in (fetch_azure_public_ips, fetch_mde_internet_facing, fetch_mde_software,
                  fetch_mde_vulns, fetch_trusted_named_locations):
        data, res = fetch(None)
        assert res.status == SourceStatus.NOT_AUTHORISED
        assert not data


def test_fetch_mde_vulns_matches_import_shape(monkeypatch):
    """The live TVM-vulnerabilities pull must feed the threat engine the same
    shape as the CSV import, so a signed-in run and an imported run agree."""
    import domainexp.sources.mde as mde_mod
    from domainexp.imports import parse_defender_vulnerabilities

    row = {
        "DeviceName": "EDGE01", "CveId": "CVE-2026-105519",
        "SoftwareVendor": "microsoft", "SoftwareName": "IIS",
        "SoftwareVersion": "10.0.19041", "VulnerabilitySeverityLevel": "Critical",
    }

    class _Resp:
        status_code = 200

        def json(self):
            return {"results": [row]}

    monkeypatch.setattr(mde_mod.requests, "post", lambda *a, **k: _Resp())
    live, res = mde_mod.fetch_mde_vulns("token")
    assert res.status == SourceStatus.OK

    imported = parse_defender_vulnerabilities(
        "DeviceName,CveId,SoftwareVendor,SoftwareName,SoftwareVersion,VulnerabilitySeverityLevel\n"
        "EDGE01,CVE-2026-105519,microsoft,IIS,10.0.19041,Critical\n"
    )
    assert live == imported
    assert live["edge01"][0]["cve"] == "CVE-2026-105519"


def test_owned_ips_scoped_to_tenant_domain():
    """Owned Azure/Defender IPs that no hostname resolves to are surfaced only
    when the scanned domain is this tenant's — a discovered host resolves to an
    owned IP. Scanning a domain you don't own must not inject your own assets."""
    from domainexp.pipeline import _surface_owned_ips
    from domainexp.model import Run
    from domainexp.classify import index_mde_by_name

    azure_map = {
        "20.1.2.3": {"name": "pip-a", "vm_name": "SRV-A"},
        "20.9.9.9": {"name": "pip-b", "vm_name": "SRV-B"},  # owned, no DNS name
    }
    mde_by_name = index_mde_by_name({})

    # Foreign domain: the discovered host resolves to a non-owned IP → inject none.
    foreign = Run(id="r1", input_url="wortell.nl", apex="wortell.nl")
    foreign.ip_records = {"203.0.113.9": attribute_ip("203.0.113.9", {}, {}, [])}
    _surface_owned_ips(foreign, azure_map, {}, [], None, None, mde_by_name, {"203.0.113.9"})
    assert "20.1.2.3" not in foreign.ip_records
    assert "20.9.9.9" not in foreign.ip_records

    # Your domain: a discovered host resolves to one of your Azure IPs → surface
    # the rest of your owned IPs too.
    yours = Run(id="r2", input_url="mine.example", apex="mine.example")
    yours.ip_records = {"20.1.2.3": attribute_ip("20.1.2.3", azure_map, {}, [])}
    _surface_owned_ips(yours, azure_map, {}, [], None, None, mde_by_name, {"20.1.2.3"})
    assert "20.9.9.9" in yours.ip_records


def test_mde_joins_to_azure_vm_by_name_when_ip_differs():
    """A VM behind a load balancer: Defender reports the device at its egress IP,
    not the inbound Azure public IP. The device-name ↔ VM-name join must still
    attach the device (and its software/CVEs) to the VM's inbound record, so the
    VM reads Covered instead of 'MDE missing'."""
    azure_map = {"20.50.1.10": {"name": "www-pip", "vm_name": "WWW-EDGE01", "os_type": "Windows"}}
    mde_map = {  # device lives at a different (egress) IP
        "198.51.100.60": {"device": "WWW-EDGE01", "os": "WindowsServer2022", "internet_facing": True},
    }
    software_map = {"www-edge01": ["Internet Information Services 10.0.19041"]}
    vuln_map = {"www-edge01": [{"cve": "CVE-2026-105519", "software": "IIS",
                                "version": "10.0.19041", "severity": "Critical"}]}
    mde_by_name = index_mde_by_name(mde_map)

    rec = attribute_ip("20.50.1.10", azure_map, mde_map, [], software_map, vuln_map, mde_by_name)
    assert rec.mde_device == "WWW-EDGE01"
    assert rec.mde_internet_facing is True
    assert rec.mde_software == ["Internet Information Services 10.0.19041"]
    assert rec.mde_vulns[0]["cve"] == "CVE-2026-105519"
    assert any("matched by VM name" in n for n in rec.notes)

    # No VM name to match → no false join (the egress IP alone must not attach).
    bare = {"20.50.1.10": {"name": "www-pip"}}
    rec2 = attribute_ip("20.50.1.10", bare, mde_map, [], software_map, vuln_map, mde_by_name)
    assert rec2.mde_device == ""


def test_fetch_mde_internet_facing_sets_facing_flag(monkeypatch):
    """The live internet-facing pull must mark each device internet_facing, the
    same key the CSV import sets (parse_defender). classify.py and _surface_owned
    both read it, so a device without it is never surfaced or classified as
    facing — the symptom of 'Defender devices found but matched to no host'."""
    import domainexp.sources.mde as mde_mod

    class _Resp:
        status_code = 200

        def json(self):
            return {"results": [
                {"DeviceName": "WWW01", "PublicIP": "20.50.1.10",
                 "OnboardingStatus": "Onboarded", "OSPlatform": "WindowsServer2019"},
            ]}

    monkeypatch.setattr(mde_mod.requests, "post", lambda *a, **k: _Resp())
    data, res = mde_mod.fetch_mde_internet_facing("token")
    assert res.status == SourceStatus.OK
    assert data["20.50.1.10"]["device"] == "WWW01"
    # Same shape/flag the import path produces (test_parse_defender asserts this).
    assert data["20.50.1.10"]["internet_facing"] is True


# ── demo run ─────────────────────────────────────────────────────────────────

def test_demo_run_buckets():
    run = demo_run()
    assert run.status == "done"
    counts = run.summary()["buckets"]
    # Legacy exposure buckets (Phase 5 retires these in favour of the three
    # Phase 2 fields). www + SRV000 + the laptop sharing the VPN's egress IP.
    assert counts["owned_monitored"] == 3
    assert counts["owned_unmonitored"] == 3  # web2 (no MDE) + firewall VM + the api LB front end
    assert counts["external_hoster"] == 3    # app.contoso resolves to three Cloudflare IPs
    assert counts["unattributed"] == 2       # shadow.contoso-labs + the autodiscover M365 endpoint
    assert counts["unresolved"] == 1


def test_demo_attaches_extra_exploit_profiles_but_live_set_is_untouched():
    from domainexp.threats import load_profiles, load_demo_profiles

    run = demo_run()
    # The live tracked-exploit set (threats.json) is never grown by the demo.
    live_ids = {p["id"] for p in load_profiles()}
    assert all(not p["id"].startswith("demo-") for p in load_profiles())
    # The demo carries its own fictional watchlist so the card layout (ranking +
    # the top-6 "+N more" fold) can be exercised with 10+ cards.
    assert run.demo_profiles, "demo should attach extra profiles"
    assert len(load_profiles()) + len(run.demo_profiles) >= 10
    demo_ids = {p["id"] for p in run.demo_profiles}
    assert demo_ids == {p["id"] for p in load_demo_profiles()}
    assert demo_ids.isdisjoint(live_ids)
    # Those extra profiles are really evaluated against the demo hosts (not just
    # listed): at least one reaches a "confirmed" verdict on some record.
    confirmed = {
        pid for rec in run.ip_records.values()
        for pid, v in (rec.threats or {}).items()
        if pid in demo_ids and v["verdict"] == "confirmed"
    }
    assert confirmed, "a demo exploit should confirm on a demo host"
    # demo_profiles carry only the public meta — no matching internals leak.
    assert all("markers" not in p and "branches" not in p for p in run.demo_profiles)


# ── verified domains (picker source) ──────────────────────────────────────────

def test_select_verified_filters_microsoft_and_unverified():
    from domainexp.sources.domains import select_verified

    vals = [
        {"id": "blue16.nl", "isVerified": True},
        {"id": "CONTOSO.onmicrosoft.com", "isVerified": True},  # Microsoft default
        {"id": "unverified.example", "isVerified": False},       # not verified
        {"id": "Example.com", "isVerified": True},
        {"id": "blue16.nl", "isVerified": True},                 # duplicate
    ]
    assert select_verified(vals) == ["blue16.nl", "example.com"]
    assert select_verified([]) == []


# ── software / owner enrichment ───────────────────────────────────────────────

def test_parse_defender_software_groups_by_device():
    csv = (
        "DeviceName,SoftwareVendor,SoftwareName,SoftwareVersion\n"
        "WWW01,microsoft,IIS,10.0\n"
        "WWW01,openbsd,OpenSSH,9.0\n"
        "WWW01,microsoft,IIS,10.0\n"
    )
    assert parse_defender_software(csv) == {"www01": ["Microsoft IIS 10.0", "Openbsd OpenSSH 9.0"]}
    assert parse_defender_software("") == {}


def test_provider_from_owner():
    assert provider_from_owner("AS8075 MICROSOFT-CORP-MSN-AS-BLOCK", "Microsoft Azure") == "Microsoft Azure"
    assert provider_from_owner("AS8075 MICROSOFT-CORP", "Microsoft Corporation") == "Microsoft"
    assert provider_from_owner("AS16509 Amazon", "Amazon.com") == "Amazon AWS"
    assert provider_from_owner("AS1136 KPN", "KPN B.V.") == ""


def test_friendly_cpe_and_software_from_cpes():
    assert friendly_cpe("cpe:/a:apache:http_server:2.4.49") == "Apache HTTP Server 2.4.49"
    assert friendly_cpe("cpe:2.3:a:microsoft:iis:10.0:*:*:*:*:*:*:*") == "Microsoft IIS 10.0"
    assert software_from_cpes(["cpe:/a:nginx:nginx:1.18.0", "cpe:/a:nginx:nginx:1.18.0"]) == ["nginx 1.18.0"]


def test_web_software_only_keeps_servers():
    labels = ["Microsoft IIS 10.0", "Google Chrome 120", "Apache Tomcat 9.0",
              "OpenSSL 3.0", "Oracle JDK 21", "Oracle MySQL 8.0", "Openbsd OpenSSH 9.5"]
    assert web_software_only(labels) == [
        "Microsoft IIS 10.0", "Apache Tomcat 9.0", "Oracle MySQL 8.0", "Openbsd OpenSSH 9.5"]
    assert web_software_only([]) == []


# ── Shodan hostnames: flag a name on a different registrable domain ────────────

def test_shodan_foreign_flags_a_different_domain():
    apexes = ["contoso.example", "contoso-labs.example"]
    # A Shodan name on a domain we did not scan is flagged.
    assert _shodan_foreign(["srv000.oldvendor.example"], apexes) == "oldvendor.example"
    # A name under a scanned apex is not foreign.
    assert _shodan_foreign(["shadow.contoso-labs.example"], apexes) == ""
    assert _shodan_foreign([], apexes) == ""


def test_shodan_one_captures_hostnames(monkeypatch):
    """InternetDB returns a hostnames array — _one must keep it."""
    import domainexp.sources.shodan_db as sd

    class _Resp:
        status_code = 200
        def json(self):
            return {"ports": [443], "cpes": [], "vulns": [], "tags": [],
                    "hostnames": ["ka.pvmchina.com"]}

    monkeypatch.setattr(sd.requests, "get", lambda *a, **k: _Resp())
    out = sd._one("119.15.140.114", timeout=1.0)
    assert out["hostnames"] == ["ka.pvmchina.com"]


def test_demo_surfaces_a_foreign_shodan_hostname():
    run = demo_run()
    rec = run.ip_records.get("20.238.191.144")
    assert rec is not None
    assert rec.shodan_hostnames == ["srv000.oldvendor.example"]
    assert rec.shodan_foreign_domain == "oldvendor.example"  # ≠ the scanned apexes


def test_parse_azure_reads_owner_and_subscription_name():
    csv = ("Name,ipAddress,owner,subscriptionName\n"
           "srv000-ip,20.238.191.144,platform-team,Visual Studio Enterprise\n")
    out, _ = parse_azure(csv)
    row = out["20.238.191.144"]
    assert row["owner_tag"] == "platform-team"
    assert row["subscription_name"] == "Visual Studio Enterprise"


def test_classify_ns_names_dns_operator():
    assert classify_ns(["ns0.transip.net.", "ns1.transip.nl."]) == "TransIP"
    assert classify_ns(["kate.ns.cloudflare.com"]) == "Cloudflare"
    assert classify_ns(["ns1-01.azure-dns.com"]) == "Azure DNS"
    assert classify_ns(["ns-1.awsdns-20.org"]) == "AWS Route 53"
    assert classify_ns(["dns1.some-registrar.io"]) == "some-registrar.io"  # unknown → registrable
    assert classify_ns([]) == ""


def test_surface_owned_skips_non_facing_defender_ips():
    # Azure public IPs are always surfaced; a shared egress IP on non-facing
    # devices is not, but an internet-facing Defender IP is.
    azure_map = {"20.1.2.3": {"name": "pip01"}}
    mde_map = {
        "198.51.100.9": {"device": "SRV", "internet_facing": True},
        "10.0.0.5": {"device": "LAPTOP", "internet_facing": False},
    }
    assert _surface_owned("20.1.2.3", azure_map, mde_map) is True
    assert _surface_owned("198.51.100.9", azure_map, mde_map) is True
    assert _surface_owned("10.0.0.5", azure_map, mde_map) is False
    assert _surface_owned("203.0.113.1", azure_map, mde_map) is False  # unknown IP


def test_import_cve_coverage_is_per_device_not_global():
    """A truncated CVE export covers only the devices in it. An onboarded host that
    is absent from the export must stay 'to verify', never 'patched' — even though
    another host in the same run is covered and cleared. This is the fix for a
    partial/100k-capped export silently clearing hosts it never saw."""
    from domainexp.model import IpRecord, Run
    from domainexp.pipeline import _apply_threats
    from domainexp.threats import load_profiles

    iis_id = next(p["id"] for p in load_profiles() if p.get("cve") == "CVE-2026-105519")

    def _rec(ip, device):
        r = IpRecord(ip=ip)
        r.mde_device = device
        r.mde_onboarding = "Onboarded"
        r.mde_software = ["Microsoft IIS 10.0.20348"]
        return r

    covered = _rec("20.0.0.1", "WEB-IN")    # appears in the CVE export
    missing = _rec("20.0.0.2", "WEB-OUT")   # onboarded, but not in the export
    run = Run(id="r", input_url="mine.example", source_mode="import")
    run.ip_records = {"20.0.0.1": covered, "20.0.0.2": missing}

    _apply_threats(run, covered_devices={"web-in"})  # only WEB-IN is covered

    assert covered.threats[iis_id]["verdict"] == "patched"
    assert missing.threats[iis_id]["verdict"] == "needs_checking"
    assert missing.threats[iis_id]["verdict"] != "patched"


def test_looks_truncated_matches_the_default_cap():
    """At the real advanced-hunting cap the export reads as truncated; a short one
    does not — the signal the import path records on the run for the UI warning."""
    from domainexp.imports import AH_EXPORT_CAP, looks_truncated

    header = "DeviceName,CveId\n"
    at_cap = header + ("dev,CVE-2026-0001\n" * (AH_EXPORT_CAP - 1))
    assert looks_truncated(at_cap) is True
    assert looks_truncated(header + "dev,CVE-2026-0001\n") is False

"""Phase 2 — ownership, asset type and MDE status. Covers the spec's acceptance
tests 1–6 plus the ownership edges and the demo integration. No network."""
from __future__ import annotations

from domainexp.exposure import (
    Ownership, AssetType, MdeStatus,
    apply_exposure, classify_ownership, classify_asset_type, classify_mde,
    microsoft365_service, named_location_hygiene,
)
from domainexp.model import IpRecord
from domainexp.pipeline import demo_run


def _rec(**kw) -> IpRecord:
    rec = IpRecord(ip=kw.pop("ip", "203.0.113.1"))
    for k, v in kw.items():
        setattr(rec, k, v)
    return rec


# ── acceptance test 1: IIS, ours, no MDE, type unproven → Identify first ──────

def test_t1_iis_in_range_no_mde_unproven_type():
    rec = _rec(named_location="HQ", software=["Microsoft IIS 10.0"])  # in a trusted range
    apply_exposure(rec, hostnames=["www.example.com"])
    assert rec.ownership == Ownership.OURS.value
    assert rec.asset_type == AssetType.UNKNOWN.value        # IIS banner is not proof of a VM
    assert rec.asset_type_confidence == "low"
    assert rec.mde_status == MdeStatus.IDENTIFY_FIRST.value  # never "MDE missing" for unproven type


# ── acceptance test 2: confirmed Windows VM, ours, no MDE → MDE missing ───────

def test_t2_confirmed_windows_vm_no_mde():
    rec = _rec(azure_resource_id="web-pip", azure_os_type="Windows", azure_vm_name="WEB01")
    apply_exposure(rec)
    assert rec.asset_type == AssetType.WINDOWS_HOST.value
    assert rec.asset_type_confidence == "high"
    assert rec.mde_status == MdeStatus.MDE_MISSING.value


# ── acceptance test 3: VPN gateway sharing its IP with a laptop → not Covered ─

def test_t3_vpn_sharing_ip_with_laptop_not_covered():
    rec = _rec(named_location="HQ", mde_device="LAPTOP-7", mde_device_type="Workstation",
               mde_os="Windows11", mde_internet_facing=False)
    apply_exposure(rec, hostnames=["vpn.example.com"])
    assert rec.mde_status != MdeStatus.COVERED.value          # the point of the test
    assert rec.mde_status == MdeStatus.IDENTIFY_FIRST.value    # ours, type not confirmed


def test_t3_server_behind_same_nat_also_not_covered():
    # A server whose only MDE link is the shared egress IP, no host evidence.
    rec = _rec(azure_resource_id="",  named_location="HQ", mde_device="SOMEHOST",
               mde_internet_facing=False, software=["nginx"])
    apply_exposure(rec, hostnames=["app.example.com"])
    assert rec.mde_status != MdeStatus.COVERED.value


def test_hostname_hinted_appliance_reads_as_likely_appliance():
    # A VPN/SBC name is a hint, not proof: identify-first with an appliance reason,
    # never a confident "coverage gap".
    rec = _rec(named_location="HQ")  # ours via a trusted range, no type evidence
    apply_exposure(rec, hostnames=["tst-br1-vpn.example.com"])
    assert rec.asset_type == AssetType.NETWORK_DEVICE.value
    assert rec.asset_type_confidence == "low"
    assert rec.mde_status == MdeStatus.IDENTIFY_FIRST.value
    assert "appliance" in rec.mde_reason.lower()
    # the label a CISO sees for identify-first is "Coverage unconfirmed", not a gap
    assert MdeStatus.IDENTIFY_FIRST.label == "Coverage unconfirmed"


def test_mde_missing_stays_coverage_gap_wording():
    # A confirmed Windows VM with no device is a real gap (distinct from the above).
    rec = _rec(azure_resource_id="web-pip", azure_os_type="Windows", azure_vm_name="WEB01")
    apply_exposure(rec)
    assert rec.mde_status == MdeStatus.MDE_MISSING.value
    assert MdeStatus.MDE_MISSING.label == "MDE missing"


# ── appliance recognised by Azure name; shared-IP coverage guard ──────────────

def test_waf_by_azure_name_without_backend_is_not_applicable():
    # A WAF/App-Gateway public IP whose export carried no backend pool is still
    # recognised by its Azure name → Defender not applicable, not a coverage gap.
    rec = _rec(azure_resource_id="weu-app-wafv2-p-pip", azure_attached_to="weu-app-wafv2-p")
    t, conf, _ = classify_asset_type(rec)
    assert t is AssetType.WAF_LB and conf == "high"
    apply_exposure(rec)
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value


def test_bastion_by_azure_name_is_not_applicable():
    rec = _rec(azure_resource_id="cusrmt-bastion-p-Pip", azure_attached_to="cusrmt-bastion-p")
    t, conf, _ = classify_asset_type(rec)
    assert t is AssetType.NETWORK_DEVICE and conf == "high"
    apply_exposure(rec)
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value


def test_appliance_word_in_name_does_not_sweep_a_real_host():
    # A Veeam helper has "appliance" in its name but is a real host — it must stay
    # visible (not hidden as "not applicable" by a loose name match).
    rec = _rec(azure_resource_id="veeam-linux-helper-appliance-2irysip",
               azure_attached_to="veeam-linux-helper-appliance-2irysnetinterface")
    t, _, _ = classify_asset_type(rec)
    assert t not in (AssetType.WAF_LB, AssetType.NETWORK_DEVICE)
    apply_exposure(rec)
    assert rec.mde_status != MdeStatus.NOT_APPLICABLE.value


def test_shared_ip_is_not_counted_as_covered():
    # A host whose only MDE link is a public IP that many devices report (shared
    # NAT/egress) must not read as Covered — the device there isn't proof.
    base = dict(azure_resource_id="web-pip", azure_os_type="Windows",
                azure_vm_name="WEB01", mde_device="WEB01", mde_internet_facing=True)
    covered = _rec(**base)
    apply_exposure(covered)
    assert covered.mde_status == MdeStatus.COVERED.value        # single-device IP
    shared = _rec(**base, mde_shared_ip=True, mde_ip_device_count=206)
    apply_exposure(shared)
    assert shared.mde_status == MdeStatus.IDENTIFY_FIRST.value
    assert "shared" in shared.mde_reason.lower()


# ── Entra trusted named-location hygiene ──────────────────────────────────────

def test_named_location_hygiene_flags_resolver_private_broad_duplicate():
    ranges = [
        ("1.1.1.1/32", "Location1"),            # a public DNS resolver (Cloudflare)
        ("10.8.0.0/16", "Old VPN pool"),        # private RFC1918
        ("45.80.0.0/15", "Spare DC range"),     # far broader than a site
        ("80.22.146.80/28", "Rome office"),     # a real public range under two names…
        ("80.22.146.80/28", "ITA-Roma"),        # …→ duplicate
        ("84.17.52.0/29", "Zurich office"),     # clean → no finding
    ]
    f = named_location_hygiene(ranges)
    by_cidr = {x["cidr"]: x for x in f}
    assert f[0]["severity"] == "high"                       # most serious first
    assert "Cloudflare" in by_cidr["1.1.1.1/32"]["issue"]
    assert by_cidr["1.1.1.1/32"]["severity"] == "high"
    assert by_cidr["10.8.0.0/16"]["severity"] == "high" and "private" in by_cidr["10.8.0.0/16"]["issue"]
    assert by_cidr["45.80.0.0/15"]["severity"] == "medium" and "broader" in by_cidr["45.80.0.0/15"]["issue"]
    dup = by_cidr["80.22.146.80/28"]
    assert dup["severity"] == "low" and "duplicate" in dup["issue"] and "2 names" in dup["issue"]
    assert "84.17.52.0/29" not in by_cidr                   # a clean range is never flagged


def test_named_location_hygiene_empty_doc_range_and_bad_cidr():
    assert named_location_hygiene([]) == []
    assert named_location_hygiene(None) == []
    # RFC 5737 documentation ranges are public placeholders → not flagged private.
    assert named_location_hygiene([("198.51.100.0/24", "HQ")]) == []
    bad = named_location_hygiene([("not-a-cidr", "Oops")])
    assert bad and "valid CIDR" in bad[0]["issue"]


# ── acceptance test 4: WAF with two backends, one without MDE ──────────────────

def test_t4_waf_backends_evaluated_separately():
    rec = _rec(azure_resource_id="api-pip", azure_backend_hosts=["api-0", "api-1"])
    apply_exposure(rec, monitored_devices={"api-0"})
    assert rec.asset_type == AssetType.WAF_LB.value
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value     # the front end
    by_host = {b["host"]: b["mde_status"] for b in rec.backends}
    assert by_host == {"api-0": MdeStatus.COVERED.value, "api-1": MdeStatus.MDE_MISSING.value}


# ── acceptance test 5: firewall VM reported as Linux → Not applicable ─────────

def test_t5_firewall_vm_as_linux_is_network_device():
    rec = _rec(azure_resource_id="fw-pip", azure_os_type="Linux", azure_image_publisher="fortinet")
    t, conf, _ = classify_asset_type(rec)
    assert t is AssetType.NETWORK_DEVICE and conf == "high"
    apply_exposure(rec)
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value


# ── acceptance test 6: Azure IP not in the import → Ownership unclear ──────────

def test_t6_azure_ip_not_imported_is_unclear():
    rec = _rec(asn_provider="Microsoft Azure", is_cdn=False)  # not in azure_public_ips
    assert classify_ownership(rec) is Ownership.UNCLEAR
    apply_exposure(rec)
    # Unclear ownership must NOT read as "Third party" (that contradicts the
    # ownership column); protection is Unknown until the owner is confirmed.
    assert rec.mde_status == MdeStatus.UNKNOWN.value
    assert rec.mde_status_label == "Unknown"
    assert "confirm the owner" in rec.mde_reason


def test_cname_into_azure_resource_domain_is_ours():
    # blue16.nl → an App Service: a CNAME into an Azure resource domain proves it
    # is the tenant's own, even with no Azure Resource Graph hit.
    rec = _rec(asn_provider="Microsoft Azure", cname="blue16-app.azurewebsites.net")
    assert classify_ownership(rec, "", ["blue16.nl"]) is Ownership.OURS
    apply_exposure(rec, hostnames=["blue16.nl"])
    assert rec.ownership == Ownership.OURS.value
    assert rec.ownership != Ownership.UNCLEAR.value           # the point of the fix


def test_hostname_on_trafficmanager_is_ours():
    # The owned signal can also come from one of the asset's hostnames.
    rec = _rec(asn_provider="Microsoft Azure")
    assert classify_ownership(rec, "", ["app.trafficmanager.net"]) is Ownership.OURS


def test_cdn_and_unknown_are_third_party():
    cdn = _rec(asn_provider="Cloudflare", is_cdn=True)
    assert classify_ownership(cdn) is Ownership.THIRD_PARTY
    unknown = _rec()  # no provider, not imported
    assert classify_ownership(unknown) is Ownership.THIRD_PARTY


def test_covered_requires_host_evidence():
    # Confirmed host by azure osType + an MDE device → Covered.
    rec = _rec(azure_resource_id="w", azure_os_type="Windows", mde_device="WEB01",
               mde_internet_facing=True)
    apply_exposure(rec)
    assert rec.mde_status == MdeStatus.COVERED.value


def test_azure_ip_with_server_software_is_not_paas():
    # 20.238.191.144: IIS + Tomcat + MySQL + OpenSSH for Windows on an Azure public
    # IP with no VM record. It is a host, not PaaS — so Defender must not read
    # "Not applicable" (which would hide an unprotected server).
    rec = _rec(azure_resource_id="legacy-pip",
               software=["Microsoft IIS 10.0", "Apache Tomcat 9.0.98", "MySQL 8.0.44",
                         "OpenSSH 9.5 for Windows"])
    apply_exposure(rec)
    assert rec.asset_type == AssetType.UNKNOWN.value
    assert rec.asset_type != AssetType.PAAS.value
    assert rec.mde_status == MdeStatus.IDENTIFY_FIRST.value    # not NOT_APPLICABLE


def test_bare_azure_ip_is_still_paas():
    # No host software and no VM record → still the App Service / PaaS reading.
    rec = _rec(azure_resource_id="app-pip")
    apply_exposure(rec)
    assert rec.asset_type == AssetType.PAAS.value
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value


# ── Microsoft 365 service endpoints: Microsoft-managed SaaS, not "unclear" ────

def test_autodiscover_on_microsoft_ip_is_exchange_online():
    # autodiscover.<domain> on a Microsoft address → Exchange Online, not "unclear".
    rec = _rec(asn_provider="Microsoft Azure")
    assert microsoft365_service(rec, ["autodiscover.contoso.example"]) == "Exchange Online"
    apply_exposure(rec, hostnames=["autodiscover.contoso.example"])
    assert rec.saas_service == "Exchange Online"
    assert rec.ownership == Ownership.THIRD_PARTY.value            # Microsoft runs it
    assert rec.ownership != Ownership.UNCLEAR.value                # the point of the fix
    assert rec.asset_type == AssetType.PAAS.value
    assert rec.asset_type_confidence == "high"
    assert rec.mde_status == MdeStatus.NOT_APPLICABLE.value        # SaaS — no host to onboard


def test_cname_into_m365_domain_is_definitive():
    # A CNAME to outlook.com wins even without a Microsoft-classified IP.
    rec = _rec(cname="contoso-com.mail.protection.outlook.com")
    assert microsoft365_service(rec, ["mail.contoso.example"]) == "Exchange Online"


def test_autodiscover_off_microsoft_ip_is_not_m365():
    # An on-prem 'autodiscover' on a non-Microsoft IP must NOT be called M365.
    rec = _rec(asn_provider="Some ISP")
    assert microsoft365_service(rec, ["autodiscover.contoso.example"]) == ""
    apply_exposure(rec, hostnames=["autodiscover.contoso.example"])
    assert rec.saas_service == ""


# ── demo integration: every MDE status present, and a dangling CNAME ──────────

def test_demo_shows_all_statuses_and_dangling():
    run = demo_run()
    statuses = {r.mde_status for r in run.ip_records.values()}
    assert {"covered", "mde_missing", "not_applicable", "identify_first"} <= statuses
    assert any(h.dangling and h.cname for h in run.hosts)
    # The WAF front end is N/A with per-backend evaluation.
    waf = next(r for r in run.ip_records.values() if r.asset_type == "waf_lb" and r.ownership == "ours")
    assert waf.mde_status == "not_applicable" and waf.backends


def test_demo_has_a_microsoft365_asset():
    run = demo_run()
    m365 = next((r for r in run.ip_records.values() if r.saas_service), None)
    assert m365 is not None
    assert m365.saas_service == "Exchange Online"
    assert m365.asset_type == AssetType.PAAS.value
    assert m365.mde_status == MdeStatus.NOT_APPLICABLE.value

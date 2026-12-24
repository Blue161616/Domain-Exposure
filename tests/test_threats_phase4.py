"""Phase 4 — threat profiles. Covers acceptance tests 8 and 9 plus the verdict
rules: Confirmed only from Defender CVE data or a reliable version match, never
"patched" from a banner or a missing Shodan CVE. No network."""
from __future__ import annotations

from domainexp.model import IpRecord
from domainexp.threats import evaluate_ip, load_profiles, profile_meta

PROFILES = {p["id"]: p for p in load_profiles()}
NEMESIIS = PROFILES["nemesiis"]
IIS_CVE = PROFILES["cve-2026-105519"]
PHP = PROFILES["php-dec-2026"]


def _rec(**kw) -> IpRecord:
    rec = IpRecord(ip=kw.pop("ip", "203.0.113.1"))
    for k, v in kw.items():
        setattr(rec, k, v)
    return rec


# ── acceptance test 8: PHP version branches ──────────────────────────────────

def test_t8_php_8_3_38_is_patched():
    rec = _rec(software=["PHP 8.3.38"])
    v = evaluate_ip(PHP, rec)
    assert v["verdict"] == "patched"


def test_t8_php_8_4_10_is_vulnerable():
    rec = _rec(software=["PHP 8.4.10"])
    v = evaluate_ip(PHP, rec)
    assert v["verdict"] == "confirmed"      # 8.4.10 < fixed 8.4.29
    assert v["source"] == "version"


def test_php_apache_only_is_needs_checking():
    rec = _rec(software=["Apache HTTP Server 2.4.62"])  # no PHP version seen
    v = evaluate_ip(PHP, rec)
    assert v["verdict"] == "needs_checking"
    assert "mod_php" in v["evidence"]


def test_php_tomcat_is_not_apache():
    rec = _rec(software=["Apache Tomcat 9.0.98"])  # must NOT trip the mod_php path
    assert evaluate_ip(PHP, rec)["verdict"] == "not_detected"


def test_php_eol_branch_needs_checking():
    rec = _rec(software=["PHP 8.1.20"])  # branch not in the profile
    assert evaluate_ip(PHP, rec)["verdict"] == "needs_checking"


# ── acceptance test 9: IIS without Defender CVE data → never Patched ──────────

def test_t9_iis_without_defender_data_is_needs_checking():
    rec = _rec(software=["Microsoft IIS 10.0"])  # banner only, no Defender device
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=False)
    assert v["verdict"] == "needs_checking"
    assert v["verdict"] != "patched"


# ── Defender-confirmed path ──────────────────────────────────────────────────

def test_defender_cve_is_confirmed():
    rec = _rec(mde_device="WEB01", mde_software=["Microsoft IIS 10.0.20348"],
               mde_vulns=[{"cve": "CVE-2026-105519", "software": "IIS", "version": "10.0", "severity": "Critical"}])
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=True)
    assert v["verdict"] == "confirmed"
    assert v["source"] == "defender"
    assert v["exploited"] is True


def test_onboarded_recent_data_without_cve_is_patched():
    rec = _rec(mde_device="WEB01", mde_onboarding="Onboarded",
               mde_software=["Microsoft IIS 10.0.20348"],
               mde_vulns=[{"cve": "CVE-2029-0001"}])  # has TVM data, not this CVE
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=True)
    assert v["verdict"] == "patched"


def test_patched_needs_recent_data_not_just_a_device():
    # Device present but the run carried no vulnerabilities export → cannot clear it.
    rec = _rec(mde_device="WEB01", mde_onboarding="Onboarded",
               mde_software=["Microsoft IIS 10.0.20348"])
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=False)
    assert v["verdict"] == "needs_checking"


def test_onboarded_but_cve_data_missing_is_needs_checking_not_patched():
    # Onboarded, product present, but this run's Defender CVE data does not cover
    # the device (e.g. a truncated export) → cannot assert patched; stay to-verify.
    rec = _rec(mde_device="WEB07", mde_onboarding="Onboarded",
               mde_software=["Microsoft IIS 10.0.20348"])
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=False)  # coverage False for this device
    assert v["verdict"] == "needs_checking"
    assert v["verdict"] != "patched"
    assert v["source"] == "defender"
    assert "does not cover" in v["evidence"]


def test_shodan_cve_is_unconfirmed_not_confirmed():
    rec = _rec(software=["Microsoft IIS 10.0"], vulns=["CVE-2026-105519"])  # Shodan only
    v = evaluate_ip(IIS_CVE, rec, vuln_data_present=False)
    assert v["verdict"] == "needs_checking"
    assert v["source"] == "shodan"  # labelled unconfirmed, never Confirmed


def test_nemesiis_is_defender_confirmed_not_version():
    # An IIS banner alone is only a candidate for NemesIIS (the flaw is in .NET).
    rec = _rec(software=["Microsoft IIS 10.0.19041"])
    assert evaluate_ip(NEMESIIS, rec, vuln_data_present=False)["verdict"] == "needs_checking"
    rec2 = _rec(mde_device="WEB01", mde_vulns=[{"cve": "CVE-2026-142748"}])
    assert evaluate_ip(NEMESIIS, rec2, vuln_data_present=True)["verdict"] == "confirmed"


def test_not_detected_when_product_absent():
    rec = _rec(software=["nginx 1.27"])
    assert evaluate_ip(IIS_CVE, rec)["verdict"] == "not_detected"
    assert evaluate_ip(PHP, rec)["verdict"] == "not_detected"


# ── profile metadata for the UI picker ────────────────────────────────────────

def test_profile_meta_hides_internals_keeps_refs():
    metas = profile_meta()
    ids = {m["id"] for m in metas}
    assert {"nemesiis", "cve-2026-105519", "php-dec-2026"} <= ids
    nem = next(m for m in metas if m["id"] == "nemesiis")
    assert nem["cve"] == "CVE-2026-142748" and nem["exploited"] is True
    assert nem["references"] and "markers" not in nem  # matching internals not exposed

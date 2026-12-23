"""Phase 4 — threat profiles.

A threat is matched against an asset to produce one honest verdict:

  confirmed       Defender CVE data lists the CVE, or a reliable version match
                  shows the installed version is below the fixed one.
  needs_checking  the product is present but nothing proves it patched (no
                  Defender data, or only an unconfirmed external/Shodan signal).
  patched         Defender has recent vulnerability data for the device and it
                  does NOT list the CVE — the only basis on which "patched" is
                  asserted for a cumulative-update flaw.
  not_detected    the product is not in the detected software.
  not_applicable  the threat cannot apply to this asset type.

Never "patched" from the absence of a Shodan CVE, and never from a product
banner alone (acceptance test 9). Facts live in threats.json; this is the
engine. Pure — no network.
"""
from __future__ import annotations

import json
import os
import re

_PATH = os.path.join(os.path.dirname(__file__), "threats.json")
_DEMO_PATH = os.path.join(os.path.dirname(__file__), "threats.demo.json")

# verdict → display label (kept here so API and tests share one source)
VERDICT_LABELS = {
    "confirmed": "Confirmed",
    "needs_checking": "Needs checking",
    "patched": "Patched",
    "not_detected": "Not detected",
    "not_applicable": "Not applicable",
}


def load_profiles() -> list[dict]:
    with open(_PATH, encoding="utf-8") as f:
        return json.load(f)["profiles"]


def load_demo_profiles() -> list[dict]:
    """Fictional, demo-only profiles — loaded solely by the demo run so the
    overview card layout can be exercised. Never used for a live/import scan."""
    try:
        with open(_DEMO_PATH, encoding="utf-8") as f:
            return json.load(f)["profiles"]
    except (OSError, ValueError, KeyError):
        return []


_META_KEEP = ("id", "name", "cve", "product", "affected", "fix", "fix_date",
              "exploited", "severity", "references")


def meta_of(profiles: list[dict]) -> list[dict]:
    """Strip the matching internals from a profile list — the UI/refs view."""
    return [{k: p.get(k) for k in _META_KEEP} for p in profiles]


def profile_meta() -> list[dict]:
    """Profiles without the matching internals — for the UI picker and refs."""
    return meta_of(load_profiles())


def _software(rec) -> list[str]:
    return list(getattr(rec, "mde_software", []) or []) + list(getattr(rec, "software", []) or [])


def _has_marker(low: list[str], markers) -> str:
    for s in low:
        for m in markers:
            if m in s:
                return s
    return ""


def _version(label: str) -> str:
    m = re.search(r"(\d+(?:[._]\d+)+|\d+)\s*$", str(label))
    return m.group(1).replace("_", ".") if m else ""


def _cmp(a: str, b: str) -> int:
    pa = [int(x) for x in re.split(r"[^0-9]+", a) if x]
    pb = [int(x) for x in re.split(r"[^0-9]+", b) if x]
    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else 0
        y = pb[i] if i < len(pb) else 0
        if x != y:
            return -1 if x < y else 1
    return 0


def _result(verdict, evidence, source, profile, confidence="high") -> dict:
    return {
        "verdict": verdict,
        "label": VERDICT_LABELS[verdict],
        "evidence": evidence,
        "source": source,  # defender | version | shodan | heuristic
        "confidence": confidence,
        "cve": profile.get("cve", ""),
        "exploited": bool(profile.get("exploited")),
    }


def _eval_defender_cve(profile, rec, low, vuln_data_present) -> dict:
    cve = profile.get("cve", "")
    mde_cves = {str(v.get("cve", "")) for v in (getattr(rec, "mde_vulns", None) or [])}
    shodan_cves = set(getattr(rec, "vulns", None) or [])

    if cve and cve in mde_cves:
        dev = getattr(rec, "mde_device", "") or "the device"
        return _result("confirmed", f"Defender reports {cve} on {dev}", "defender", profile)

    marker = _has_marker(low, profile.get("markers", []))
    if not marker:
        return _result("not_detected", "product not in the detected software", "heuristic", profile, "")

    # Product is present — a candidate. Patched only on recent Defender data.
    onboarded = bool(getattr(rec, "mde_device", "")) and \
        (getattr(rec, "mde_onboarding", "") or "").lower().startswith("onboard")
    if cve and vuln_data_present and onboarded and cve not in mde_cves:
        return _result("patched",
                       f"Defender vulnerability data is present for {rec.mde_device} and does not list {cve}",
                       "defender", profile)
    if cve and cve in shodan_cves:
        return _result("needs_checking",
                       f"Shodan lists {cve} — an unconfirmed external signal; verify with Defender",
                       "shodan", profile, "low")
    return _result("needs_checking", profile.get("candidate_note", "candidate — confirm with Defender"),
                   "heuristic", profile, "medium")


def _eval_version_branch(profile, rec, low, sw) -> dict:
    branches = profile.get("branches", {})
    markers = profile.get("markers", [])
    hit = next((s for s in sw if any(m in s.lower() for m in markers)), "")
    ver = _version(hit) if hit else ""
    if ver:
        parts = ver.split(".")
        branch = ".".join(parts[:2]) if len(parts) >= 2 else ver
        fixed = branches.get(branch)
        if not fixed:
            return _result("needs_checking",
                           f"{hit} — branch {branch} is not in this profile (end-of-life?); verify",
                           "version", profile, "medium")
        if _cmp(ver, fixed) < 0:
            return _result("confirmed", f"{hit} is below the fixed {branch}.x release ({fixed})", "version", profile)
        return _result("patched", f"{hit} is at or above the fixed {fixed}", "version", profile)

    apache = _has_marker(low, profile.get("apache_markers", []))
    if apache:
        return _result("needs_checking", profile.get("candidate_note", "Apache seen — check for mod_php"),
                       "heuristic", profile, "medium")
    return _result("not_detected", "product not in the detected software", "heuristic", profile, "")


def evaluate_ip(profile: dict, rec, vuln_data_present: bool = False) -> dict:
    """One threat verdict for one IP record."""
    sw = _software(rec)
    low = [s.lower() for s in sw]
    if profile.get("method") == "version_branch":
        return _eval_version_branch(profile, rec, low, sw)
    return _eval_defender_cve(profile, rec, low, vuln_data_present)


def evaluate_all(rec, vuln_data_present: bool = False, profiles: list | None = None) -> dict:
    """Verdicts for every profile, keyed by profile id — stored on the record."""
    profs = profiles if profiles is not None else load_profiles()
    return {p["id"]: evaluate_ip(p, rec, vuln_data_present) for p in profs}

// Run assembly — the one code path that turns tenant data + resolved hosts into
// classified IP records, shared by the demo run and (next) the live tenant run.
// Mirrors the order of domainexp/pipeline.py: attribute → per-IP enrichment →
// threats (on full software) → web-software filter → exposure. Pure: no network,
// no sign-in. Everything it returns comes from the ported core, never hand-set.

import { attributeIp } from "./core/classify.js";
import { webSoftwareOnly } from "./core/software.js";
import { applyExposure } from "./core/exposure.js";
import { evaluateAll } from "./core/threats.js";
import { registrableDomain } from "./discovery/apex.js";

// Accept hosts as {hostname, discovered_via, ips} or the terse [hostname, via, ips].
function normalizeHosts(hosts) {
  return (hosts || []).map((h) =>
    Array.isArray(h)
      ? { hostname: h[0], discovered_via: h[1] || "", ips: h[2] || [] }
      : { hostname: h.hostname, discovered_via: h.discovered_via || "", ips: h.ips || [] });
}

// First Shodan hostname whose registrable domain is not one we scanned — a hint
// the IP also serves a different domain. Uses the real PSL (discovery/apex.js).
function shodanForeign(names, apexes) {
  const scanned = new Set((apexes || []).map(registrableDomain));
  for (const h of names || []) {
    const d = registrableDomain(h);
    if (d && !scanned.has(d)) return d;
  }
  return "";
}

/**
 * Assemble a run. Inputs are already-fetched tenant maps and already-resolved
 * hosts; this applies the classification pipeline and returns { records,
 * ipToHosts, hosts }.
 *
 *   azureMap/mdeMap   keyed by IP; softwareMap/vulnMap keyed by lower-case device
 *   trustedNets       output of buildTrustedNetworks
 *   hosts             [{hostname, discovered_via, ips}] (or terse triples)
 *   enrich            optional per-IP { country, city, software, ports, vulns,
 *                     mde_software, asn_provider, shodan_hostnames }
 *   apexes            scanned apexes (for the Shodan-foreign hint)
 *   profiles          threat profiles (from threats.json)
 *   vulnDataPresent   whether a Defender vuln export backs the run (threat engine)
 */
export function assembleRun({
  azureMap = {}, mdeMap = {}, trustedNets = [], softwareMap = null, vulnMap = null,
  hosts = [], enrich = {}, apexes = [], profiles = [], vulnDataPresent = true,
} = {}) {
  const hostList = normalizeHosts(hosts);
  const records = {};
  const ipToHosts = {};
  const allIps = new Set();
  for (const h of hostList) {
    for (const ip of h.ips) {
      allIps.add(ip);
      (ipToHosts[ip] ||= []).push(h.hostname);
    }
  }

  for (const ip of [...allIps].sort()) {
    records[ip] = attributeIp(ip, azureMap, mdeMap, trustedNets, softwareMap, vulnMap);
  }
  // Owned IPs that no discovered hostname resolves to still surface, as their own asset.
  for (const ip of [...new Set([...Object.keys(azureMap), ...Object.keys(mdeMap)])].sort()) {
    if (!records[ip]) {
      const rec = attributeIp(ip, azureMap, mdeMap, trustedNets, softwareMap, vulnMap);
      rec.notes.push("Listed by Azure/Defender — no discovered hostname resolves here");
      records[ip] = rec;
    }
  }

  // Per-IP enrichment (geo / software / ports / Shodan / provider override).
  for (const [ip, rec] of Object.entries(records)) {
    const e = enrich[ip];
    if (!e) continue;
    if (e.country != null) rec.country = e.country;
    if (e.city != null) rec.city = e.city;
    if (e.software) rec.software = e.software;
    if (e.ports) rec.ports = e.ports;
    if (e.vulns) rec.vulns = e.vulns;
    if (e.mde_software) rec.mde_software = e.mde_software;
    if (e.asn_provider) rec.asn_provider = e.asn_provider; // post-attribution; bucket is not recomputed
    if (e.shodan_hostnames) {
      rec.shodan_hostnames = e.shodan_hostnames;
      rec.shodan_foreign_domain = shodanForeign(e.shodan_hostnames, apexes);
    }
  }

  // Every device name Defender knows — used to judge WAF/LB backends.
  const monitored = new Set();
  for (const v of Object.values(mdeMap)) if (v.device) monitored.add(v.device);
  for (const k of Object.keys(vulnMap || {})) monitored.add(k);
  for (const k of Object.keys(softwareMap || {})) monitored.add(k);

  // Threats on FULL software (before the web-only filter), then filter, then exposure.
  for (const rec of Object.values(records)) rec.threats = evaluateAll(rec, vulnDataPresent, profiles);
  for (const rec of Object.values(records)) {
    rec.mde_software = webSoftwareOnly(rec.mde_software);
    rec.software = webSoftwareOnly(rec.software);
  }
  for (const [ip, rec] of Object.entries(records)) {
    applyExposure(rec, ipToHosts[ip] || [], monitored);
  }

  return { records, ipToHosts, hosts: hostList };
}

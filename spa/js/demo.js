// Synthetic demo run — no packets, no sign-in, fictional data. Mirrors
// domainexp/pipeline.py demo_run() so the static dashboard reflects the real
// classifier end to end. Buckets, ownership, asset type, MDE status and threat
// verdicts all come from the ported core, never from hand-set values.

import { buildTrustedNetworks } from "./core/classify.js";
import { assembleRun } from "./run.js";

// ── the fictional tenant data (contoso.example — a reserved example domain) ───

const AZURE_MAP = {
  "20.50.1.10": { name: "www-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "", resource_group: "rg-web-prod", associated: "WWW-EDGE01-nic",
    vm_name: "WWW-EDGE01", os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
  "20.50.1.20": { name: "api-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "api-team", resource_group: "rg-api-prod", associated: "api-lb",
    backend_hosts: ["api-vmss-0", "api-vmss-1"] },
  // A confirmed Windows VM that no Defender device sits behind → MDE missing.
  "20.50.1.30": { name: "web2-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "web-team", resource_group: "rg-web-prod", associated: "WEB02-nic",
    vm_name: "WEB02", os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
  // A firewall sold as a VM: osType reads Linux, but the image publisher gives it
  // away → network device, MDE not applicable.
  "20.50.1.40": { name: "fw-pip", subscription: "0000-demo", subscription_name: "Production",
    owner_tag: "network-team", resource_group: "rg-edge", associated: "FGT01-nic",
    vm_name: "FGT01", os_type: "Linux", image_publisher: "fortinet" },
  // An Azure public IP that no discovered hostname resolves to — its own asset.
  "20.238.191.144": { name: "srv000-ip", subscription: "1111-demo",
    subscription_name: "Visual Studio Enterprise", owner_tag: "platform-team",
    resource_group: "rg-legacy", associated: "SRV000-nic", vm_name: "SRV000",
    os_type: "Windows", image_publisher: "MicrosoftWindowsServer" },
};

const MDE_MAP = {
  "20.50.1.10": { device: "WWW-EDGE01", device_id: "d0000000edge01", device_type: "Server",
    onboarding: "Onboarded", health: "Active", os: "WindowsServer2022", internet_facing: true },
  // A laptop behind the same NAT egress IP as the VPN gateway. Its presence must
  // NOT mark the gateway "Covered" — host evidence is required.
  "198.51.100.10": { device: "LAPTOP-7", device_id: "d0000000lap07", device_type: "Workstation",
    onboarding: "Onboarded", health: "Active", os: "Windows11", internet_facing: false },
  "20.238.191.144": { device: "SRV000", device_id: "d0000000srv000", device_type: "Server",
    onboarding: "Onboarded", health: "Active", os: "WindowsServer2016", internet_facing: true },
};

const VULN_MAP = {
  "www-edge01": [{ cve: "CVE-2026-105519", software: "Internet Information Services",
    version: "10.0.19041", severity: "Critical" }],
  "srv000": [{ cve: "CVE-2026-105519", software: "Internet Information Services",
    version: "10.0.14393", severity: "Critical" }],
};

const TRUSTED = [["198.51.100.0/24", "HQ Amsterdam"]];

const HOSTS = [
  ["www.contoso.example", "subfinder", ["20.50.1.10"]],
  ["web2.contoso.example", "subfinder", ["20.50.1.30"]],
  ["fw.contoso.example", "subfinder", ["20.50.1.40"]],
  ["api.contoso.example", "subfinder", ["20.50.1.20"]],
  // One host, several IPs — collapses to a single asset row.
  ["app.contoso.example", "subfinder", ["104.16.5.5", "104.16.5.6", "104.16.5.7"]],
  ["vpn.contoso.example", "subfinder", ["198.51.100.10"]],
  // A Microsoft 365 service endpoint — Exchange Online, Microsoft-managed SaaS.
  ["autodiscover.contoso.example", "subfinder", ["52.96.10.20"]],
  ["cdn.contoso.example", "subfinder", ["104.16.5.5"]],
  ["shadow.contoso-labs.example", "apex", ["203.0.113.99"]],
  ["legacy.contoso.example", "crtsh", []],
];

const GEO = {
  "20.50.1.10": { country: "Netherlands", city: "Amsterdam" },
  "20.50.1.20": { country: "Netherlands", city: "Utrecht" },
  "198.51.100.10": { country: "Netherlands", city: "Groningen" },
  "104.16.5.5": { country: "United States", city: "San Francisco" },
  "203.0.113.99": { country: "Singapore", city: "Singapore" },
};

const SW = {
  "20.50.1.10": { software: ["Microsoft IIS 10.0"], ports: [80, 443],
    mde_software: ["Microsoft IIS 10.0.19041", "Apache Tomcat 9.0.98"] },
  "20.238.191.144": { software: ["Microsoft IIS 10.0"], ports: [80, 3389],
    mde_software: ["Microsoft IIS 10.0.14393"] },
  "104.16.5.5": { software: ["nginx"], ports: [80, 443] },
  "203.0.113.99": { software: ["Apache HTTP Server 2.4.49", "PHP 8.4.10"], ports: [80],
    vulns: ["CVE-2021-41773"] },
};

const SHODAN = {
  "20.238.191.144": ["srv000.oldvendor.example"],   // different domain → highlight
  "203.0.113.99": ["shadow.contoso-labs.example"],   // a scanned apex → no highlight
};

const APEXES = ["contoso.example", "contoso-labs.example"];

// Fold the demo's geo / software / Shodan tables into the per-IP enrichment shape
// assembleRun expects. The m365 asn_provider override recognises the autodiscover
// address as Exchange Online SaaS (asn.js wouldn't know this fictional range).
function buildEnrich() {
  const enrich = {};
  const at = (ip) => (enrich[ip] ||= {});
  for (const [ip, g] of Object.entries(GEO)) { at(ip).country = g.country; at(ip).city = g.city; }
  for (const [ip, d] of Object.entries(SW)) {
    const e = at(ip);
    e.software = d.software || [];
    e.ports = d.ports || [];
    e.vulns = d.vulns || [];
    e.mde_software = d.mde_software || [];
  }
  for (const [ip, names] of Object.entries(SHODAN)) at(ip).shodan_hostnames = names;
  at("52.96.10.20").asn_provider = "Microsoft Azure";
  return enrich;
}

/**
 * Run the fictional dataset through the shared assembly core (spa/js/run.js),
 * exactly as a live tenant run will. Returns { apex, apexes, hosts, records }.
 */
export function buildDemoRun() {
  const { records, ipToHosts } = assembleRun({
    azureMap: AZURE_MAP,
    mdeMap: MDE_MAP,
    trustedNets: buildTrustedNetworks(TRUSTED),
    vulnMap: VULN_MAP,
    hosts: HOSTS,
    enrich: buildEnrich(),
    apexes: APEXES,
    profiles: buildDemoRun.profiles || [],
    vulnDataPresent: true,
  });

  const hosts = HOSTS.map(([hostname, via, ips]) => ({
    hostname, discovered_via: via, ips,
    ...(hostname === "legacy.contoso.example"
      ? { cname: "legacy-app.azurewebsites.net", dangling: true } : {}),
  }));

  return {
    apex: "contoso.example", apexes: APEXES, hosts, records,
    ipToHosts,
    sources: [
      { name: "azure_public_ips", status: "OK", count: Object.keys(AZURE_MAP).length },
      { name: "mde_internet_facing", status: "OK", count: Object.keys(MDE_MAP).length },
      { name: "trusted_named_locations", status: "OK", count: TRUSTED.length },
    ],
  };
}
// profiles are injected by the caller (loaded from threats.json) before running.
buildDemoRun.profiles = [];

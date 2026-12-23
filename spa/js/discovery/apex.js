// Registrable-domain derivation, subdomain fallback and related-apex pivot — the
// browser port of domainexp/discovery/apex.py.
//
// Related-apex discovery is best-effort: no passive method is complete. The seed
// apex and any operator-supplied apexes are always included; an optional
// organisation-name certificate-transparency pivot can widen the set. Absence is
// never reported as proof that no other apex exists.
//
// crt.sh reality (verified 2026-12): it sends no CORS headers, so a direct
// browser fetch fails. In the browser the crt.sh functions therefore return no
// names unless a CORS proxy is placed in front of fetchImpl — and they return an
// empty list on failure, never a false "none found". The seed + operator seeds
// (and the paste/import route for subdomain breadth) are the dependable path;
// the crt.sh pivot is an opportunistic bonus where a proxy is available.

import { publicSuffix } from "./psl.js";

const HOST_RE = /^[a-z0-9.-]+\.[a-z]{2,}$/i;

function strip(value) {
  let v = String(value || "").trim().replace(/^[a-z]+:\/\//i, "");
  v = v.split("/")[0].split("@").pop().split(":")[0];
  return v.trim().toLowerCase();
}

/** Derive the registrable apex from a URL or host, e.g. https://app.contoso.co.uk/x → contoso.co.uk. */
export function registrableDomain(value) {
  const host = strip(value);
  const suffix = publicSuffix(host);
  if (suffix) {
    const labels = host.split(".");
    const sufLen = suffix.split(".").length;
    if (labels.length > sufLen) {
      const domain = labels[labels.length - sufLen - 1];
      if (domain) return `${domain}.${suffix}`.toLowerCase();
    }
  }
  // crude fallback: last two labels (matches apex.py when tldextract gives no domain)
  const parts = host.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : host;
}

export function hostnameOf(value) {
  return strip(value);
}

async function crtshJson(query, fetchImpl) {
  const url = `https://crt.sh/?q=${query}&output=json`;
  try {
    const resp = await fetchImpl(url);
    if (resp.status !== 200) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

/** Fallback subdomain source (crt.sh certificate transparency) for one apex. */
export async function crtshSubdomains(apex, { fetchImpl = fetch } = {}) {
  const data = await crtshJson(`%25.${apex}`, fetchImpl);
  if (!data) return [];
  const names = new Set();
  for (const row of data) {
    for (let nm of String((row && row.name_value) || "").split("\n")) {
      nm = nm.trim().toLowerCase().replace(/^\*\./, "");
      if (nm && HOST_RE.test(nm) && nm.endsWith(apex)) names.add(nm);
    }
  }
  return [...names].sort();
}

/**
 * The seed apex, operator seeds, and (if org given) apexes found via a
 * certificate-transparency organisation search. Best-effort — a crt.sh failure
 * simply widens the set no further.
 */
export async function discoverApexes(seedApex, { seeds = null, org = "", fetchImpl = fetch } = {}) {
  const apexes = new Set();
  if (seedApex) apexes.add(seedApex.toLowerCase());
  for (const s of seeds || []) {
    const reg = registrableDomain(s);
    if (reg) apexes.add(reg);
  }
  if (org) {
    const data = await crtshJson(encodeURIComponent(org), fetchImpl);
    for (const row of data || []) {
      for (const nm of String((row && row.name_value) || "").split("\n")) {
        const reg = registrableDomain(nm);
        if (reg && HOST_RE.test(reg)) apexes.add(reg);
      }
    }
  }
  return [...apexes].sort();
}

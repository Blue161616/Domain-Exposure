// Public Suffix List lookup — the algorithm over the ICANN rule set, matching
// tldextract's default behaviour so registrable-domain derivation is identical
// to domainexp/discovery/apex.py. Pure and synchronous.

import { PSL_ICANN } from "./psl-icann.js";

const RULES = new Set();        // literal and wildcard rules
const EXCEPTIONS = new Set();   // '!' rules, stored without the leading '!'
for (const rule of PSL_ICANN) {
  if (rule.startsWith("!")) EXCEPTIONS.add(rule.slice(1));
  else RULES.add(rule);
}

/**
 * The public suffix of a host per the PSL algorithm (ICANN rules only), or "" if
 * none applies (an unknown/invalid TLD — tldextract reports no suffix there, and
 * registrableDomain falls back). Exceptions win; otherwise the longest matching
 * rule, where a leading '*' matches any single label.
 */
export function publicSuffix(host) {
  const labels = String(host || "").toLowerCase().split(".").filter(Boolean);
  if (!labels.length) return "";

  // An exception rule makes the public suffix one label shorter than the rule.
  for (let i = 0; i < labels.length; i++) {
    if (EXCEPTIONS.has(labels.slice(i).join("."))) return labels.slice(i + 1).join(".");
  }

  // Longest matching literal or wildcard rule.
  let best = "";
  let bestLen = 0;
  for (let i = 0; i < labels.length; i++) {
    const tail = labels.slice(i);
    const literal = tail.join(".");
    const wildcard = ["*", ...tail.slice(1)].join(".");
    if (RULES.has(literal) || RULES.has(wildcard)) {
      if (tail.length > bestLen) { bestLen = tail.length; best = literal; }
    }
  }
  return best; // "" when no rule matches (unknown TLD)
}

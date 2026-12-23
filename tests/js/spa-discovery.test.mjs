// Discovery (spa/js/discovery/*) — registrable-domain derivation (PSL), crt.sh
// subdomain fallback and the related-apex pivot. Mirrors
// domainexp/discovery/apex.py. No network: crt.sh fetch is injected.
//
//   run with:  node --test tests/js/spa-discovery.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { registrableDomain, hostnameOf, crtshSubdomains, discoverApexes } from "../../spa/js/discovery/apex.js";
import { publicSuffix } from "../../spa/js/discovery/psl.js";

// Regression values captured from tldextract (cross-checked identical, 23/23).
test("registrableDomain matches tldextract across the PSL edge cases", () => {
  const cases = {
    "www.contoso.com": "contoso.com",
    "app.contoso.co.uk": "contoso.co.uk",      // multi-label ccTLD
    "a.b.co.uk": "b.co.uk",
    "shop.acme.com.au": "acme.com.au",
    "foo.ck": "foo.ck",                          // *.ck wildcard
    "bar.foo.ck": "bar.foo.ck",
    "www.ck": "www.ck",                          // !www.ck exception
    "sub.city.kawasaki.jp": "city.kawasaki.jp", // !city.kawasaki.jp exception
    "https://app.contoso.co.uk/path?x=1": "contoso.co.uk",
    "http://user@host.example.net:8443/p": "example.net",
    "HOST.EXAMPLE.COM": "example.com",
    "localhost": "localhost",
    "a.b.c.d.example.co.jp": "example.co.jp",
    "x.y.gov.uk": "y.gov.uk",
  };
  for (const [input, want] of Object.entries(cases)) {
    assert.equal(registrableDomain(input), want, input);
  }
});

test("publicSuffix returns '' for an unknown TLD (never guesses)", () => {
  assert.equal(publicSuffix("contoso.example"), "");   // .example is not in the PSL
  assert.equal(publicSuffix("www.contoso.co.uk"), "co.uk");
});

test("hostnameOf strips scheme, path, port and userinfo", () => {
  assert.equal(hostnameOf("https://user@API.Contoso.com:443/x?y=1"), "api.contoso.com");
});

// ── crt.sh subdomain fallback ─────────────────────────────────────────────────
const crtResp = (json, status = 200) => async () => ({ status, json: async () => json });

test("crtshSubdomains filters to the apex, dedupes and sorts", async () => {
  const data = [
    { name_value: "a.contoso.example\n*.contoso.example" },
    { name_value: "b.contoso.example" },
    { name_value: "a.contoso.example" },          // dup
    { name_value: "evil.other.example" },          // different apex → dropped
    { name_value: "not a host" },                  // fails HOST_RE → dropped
  ];
  const names = await crtshSubdomains("contoso.example", { fetchImpl: crtResp(data) });
  assert.deepEqual(names, ["a.contoso.example", "b.contoso.example", "contoso.example"]);
});

test("crtshSubdomains returns [] on a failed/blocked query (never a false 'none')", async () => {
  assert.deepEqual(await crtshSubdomains("contoso.example", { fetchImpl: crtResp(null, 502) }), []);
  const thrower = async () => { throw new Error("CORS"); };
  assert.deepEqual(await crtshSubdomains("contoso.example", { fetchImpl: thrower }), []);
});

// ── related-apex pivot ────────────────────────────────────────────────────────
test("discoverApexes always includes the seed and operator seeds", async () => {
  const apexes = await discoverApexes("contoso.example", {
    seeds: ["https://app.contoso.co.uk/x", "mail.contoso-labs.example"],
    fetchImpl: crtResp([]),
  });
  assert.deepEqual(apexes, ["contoso-labs.example", "contoso.co.uk", "contoso.example"]);
});

test("discoverApexes widens via an org certificate-transparency search", async () => {
  const org = [
    { name_value: "www.contoso.com\nshop.contoso.io" },
    { name_value: "portal.contoso.co.uk" },
  ];
  const apexes = await discoverApexes("contoso.example", { org: "Contoso Ltd", fetchImpl: crtResp(org) });
  assert.deepEqual(apexes, ["contoso.co.uk", "contoso.com", "contoso.example", "contoso.io"]);
});

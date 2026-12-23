// Tests for the static build's pure core ports (spa/js/core/*).
// These mirror the Python contracts in tests/test_core.py so the JS port stays
// faithful: same inputs, same results.
//
//   run with:  node --test tests/js/spa-core.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyIp, providerFromOwner, parseIp } from "../../spa/js/core/asn.js";
import { isWebSoftware, webSoftwareOnly } from "../../spa/js/core/software.js";

// ── asn.js: classify_ip ──────────────────────────────────────────────────────
test("classifyIp: known CDN range, unknown range, and non-IP", () => {
  assert.deepEqual(classifyIp("104.16.5.5"), { provider: "Cloudflare", isCdn: true });
  assert.deepEqual(classifyIp("203.0.113.1"), { provider: null, isCdn: false });  // TEST-NET-3
  assert.deepEqual(classifyIp("not-an-ip"), { provider: null, isCdn: false });
});

test("classifyIp: IPv6 inside and outside the curated Cloudflare block", () => {
  assert.deepEqual(classifyIp("2606:4700:10::6814:179a"), { provider: "Cloudflare", isCdn: true });
  assert.deepEqual(classifyIp("2001:db8::1"), { provider: null, isCdn: false });
  // a non-CDN PaaS range is matched but flagged is_cdn false
  assert.deepEqual(classifyIp("76.76.21.9"), { provider: "Vercel", isCdn: false });
});

test("classifyIp: boundaries of a prefix are respected", () => {
  // 23.32.0.0/11 covers 23.32.0.0 – 23.63.255.255
  assert.equal(classifyIp("23.63.255.255").provider, "Akamai");
  assert.equal(classifyIp("23.64.0.0").provider, null);
});

test("parseIp: families and rejects", () => {
  assert.equal(parseIp("10.0.0.1").version, 4);
  assert.equal(parseIp("2606:4700::1").version, 6);
  assert.equal(parseIp("256.0.0.1"), null);
  assert.equal(parseIp("1.2.3"), null);
  assert.equal(parseIp(""), null);
  assert.equal(parseIp(null), null);
});

// ── asn.js: provider_from_owner ──────────────────────────────────────────────
test("providerFromOwner: markers resolve in priority order, else empty", () => {
  assert.equal(providerFromOwner("AS8075 MICROSOFT-CORP-MSN-AS-BLOCK", "Microsoft Azure"), "Microsoft Azure");
  assert.equal(providerFromOwner("AS8075 MICROSOFT-CORP", "Microsoft Corporation"), "Microsoft");
  assert.equal(providerFromOwner("AS16509 Amazon", "Amazon.com"), "Amazon AWS");
  assert.equal(providerFromOwner("AS1136 KPN", "KPN B.V."), "");
});

// ── software.js: web_software_only ───────────────────────────────────────────
test("webSoftwareOnly: keeps servers, drops desktop/runtime noise, order preserved", () => {
  const labels = ["Microsoft IIS 10.0", "Google Chrome 120", "Apache Tomcat 9.0",
    "OpenSSL 3.0", "Oracle JDK 21", "Oracle MySQL 8.0", "Openbsd OpenSSH 9.5"];
  assert.deepEqual(webSoftwareOnly(labels),
    ["Microsoft IIS 10.0", "Apache Tomcat 9.0", "Oracle MySQL 8.0", "Openbsd OpenSSH 9.5"]);
  assert.deepEqual(webSoftwareOnly([]), []);
  assert.deepEqual(webSoftwareOnly(null), []);
});

test("webSoftwareOnly: de-duplicates while preserving first position", () => {
  assert.deepEqual(webSoftwareOnly(["nginx 1.24", "nginx 1.24", "IIS 10.0"]),
    ["nginx 1.24", "IIS 10.0"]);
});

test("isWebSoftware: OpenSSL is not OpenSSH", () => {
  assert.equal(isWebSoftware("OpenSSL 3.0"), false);
  assert.equal(isWebSoftware("Openbsd OpenSSH 9.5"), true);
});

// Tests for the static build's pure core ports (spa/js/core/*).
// These mirror the Python contracts in tests/test_core.py so the JS port stays
// faithful: same inputs, same results.
//
//   run with:  node --test tests/js/spa-core.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyIp, providerFromOwner, parseIp } from "../../spa/js/core/asn.js";
import { isWebSoftware, webSoftwareOnly } from "../../spa/js/core/software.js";
import { attributeIp, buildTrustedNetworks } from "../../spa/js/core/classify.js";
import { Bucket, newIpRecord, isOwned, isMonitored, ipRecordToDict } from "../../spa/js/core/model.js";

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

// ── model.js + classify.js: attribution and buckets (mirrors test_core.py) ───
const AZURE = {
  "20.50.1.10": { resource_id: "www-pip", subscription: "s1" },
  "20.50.1.20": { resource_id: "api-pip", subscription: "s1" },
};
const MDE = {
  "20.50.1.10": { device: "WWW01", onboarding: "Onboarded" },
  "10.9.9.9": { device: "EDGE01" },
};
const TRUSTED = buildTrustedNetworks([["198.51.100.0/24", "HQ"]]);
const bucketOf = (ip) => attributeIp(ip, AZURE, MDE, TRUSTED).bucket;

test("bucket: owned + monitored", () => {
  assert.equal(bucketOf("20.50.1.10"), Bucket.OWNED_MONITORED);
});

test("bucket: owned, unmonitored (Azure public IP, no Defender device)", () => {
  const rec = attributeIp("20.50.1.20", AZURE, MDE, TRUSTED);
  assert.equal(rec.bucket, Bucket.OWNED_UNMONITORED);
  assert.ok(rec.notes.some((n) => n.includes("no Defender")));
});

test("bucket: monitored but not in Azure still counts as owned+monitored, with a note", () => {
  const rec = attributeIp("10.9.9.9", AZURE, MDE, TRUSTED);
  assert.equal(rec.bucket, Bucket.OWNED_MONITORED);
  assert.ok(rec.notes.some((n) => n.includes("not in the Azure")));
});

test("bucket: trusted perimeter from a named location", () => {
  assert.equal(bucketOf("198.51.100.10"), Bucket.TRUSTED_PERIMETER);
});

test("bucket: external hoster records the CDN provider", () => {
  const rec = attributeIp("104.16.5.5", AZURE, MDE, TRUSTED);
  assert.equal(rec.bucket, Bucket.EXTERNAL_HOSTER);
  assert.equal(rec.asn_provider, "Cloudflare");
  assert.equal(rec.is_cdn, true);
});

test("bucket: unattributed when nothing matches", () => {
  assert.equal(bucketOf("203.0.113.99"), Bucket.UNATTRIBUTED);
});

test("model: owned/monitored flags and the to_dict derived fields", () => {
  const rec = newIpRecord("1.2.3.4");
  assert.equal(isOwned(rec), false);
  assert.equal(isMonitored(rec), false);
  rec.azure_resource_id = "pip";
  rec.mde_device = "DEV01";
  assert.equal(isOwned(rec), true);
  assert.equal(isMonitored(rec), true);
  const d = ipRecordToDict(rec);
  assert.equal(d.owned, true);
  assert.equal(d.monitored, true);
  assert.equal(d.bucket_label, "Unattributed");  // default bucket's label
});

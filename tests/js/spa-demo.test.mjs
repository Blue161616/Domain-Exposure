// The static demo run (spa/js/demo.js) wires the whole ported core together.
// These expectations were captured from the Flask demo_run() in
// domainexp/pipeline.py, so the browser build stays in step with it.
//
//   run with:  node --test tests/js/spa-demo.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildDemoRun } from "../../spa/js/demo.js";

buildDemoRun.profiles = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../spa/js/core/threats.json", import.meta.url)), "utf-8"),
).profiles;

const run = buildDemoRun();
const rec = (ip) => run.records[ip];
const verdicts = (ip) => Object.fromEntries(
  Object.entries(rec(ip).threats).filter(([, v]) => v.verdict !== "not_detected").map(([k, v]) => [k, v.verdict]));

// Per-IP outcomes, verbatim from the Flask demo_run().
const EXPECT = {
  "20.50.1.10": { bucket: "owned_monitored", ownership: "ours", asset_type: "windows_host", mde_status: "covered" },
  "20.50.1.20": { bucket: "owned_unmonitored", ownership: "ours", asset_type: "waf_lb", mde_status: "not_applicable" },
  "20.50.1.30": { bucket: "owned_unmonitored", ownership: "ours", asset_type: "windows_host", mde_status: "mde_missing" },
  "20.50.1.40": { bucket: "owned_unmonitored", ownership: "ours", asset_type: "network_device", mde_status: "not_applicable" },
  "20.238.191.144": { bucket: "owned_monitored", ownership: "ours", asset_type: "windows_host", mde_status: "covered" },
  "198.51.100.10": { bucket: "owned_monitored", ownership: "ours", asset_type: "network_device", mde_status: "identify_first" },
  "104.16.5.5": { bucket: "external_hoster", ownership: "third_party", asset_type: "waf_lb", mde_status: "third_party" },
  "203.0.113.99": { bucket: "unattributed", ownership: "third_party", asset_type: "unknown", mde_status: "third_party" },
  "52.96.10.20": { bucket: "unattributed", ownership: "third_party", asset_type: "paas", mde_status: "not_applicable" },
};

for (const [ip, want] of Object.entries(EXPECT)) {
  test(`demo: ${ip} classifies as expected`, () => {
    const r = rec(ip);
    assert.ok(r, `record for ${ip} exists`);
    assert.equal(r.bucket, want.bucket);
    assert.equal(r.ownership, want.ownership);
    assert.equal(r.asset_type, want.asset_type);
    assert.equal(r.mde_status, want.mde_status);
  });
}

test("the VPN gateway sharing a NAT IP with a laptop is never Covered", () => {
  // A monitored laptop (LAPTOP-7) sits on the same egress IP. Host evidence is
  // required, so the gateway must stay identify_first — the honesty rule.
  assert.notEqual(rec("198.51.100.10").mde_status, "covered");
});

test("autodiscover on a Microsoft IP is Exchange Online SaaS, Not applicable", () => {
  assert.equal(rec("52.96.10.20").saas_service, "Exchange Online");
  assert.equal(rec("52.96.10.20").mde_status, "not_applicable");
});

test("the api load balancer evaluates each backend separately", () => {
  const b = Object.fromEntries((rec("20.50.1.20").backends || []).map((x) => [x.host, x.mde_status]));
  assert.deepEqual(b, { "api-vmss-0": "mde_missing", "api-vmss-1": "mde_missing" });
});

test("confirmed CVEs come only from Defender data or a version match", () => {
  assert.equal(verdicts("20.50.1.10")["cve-2026-105519"], "confirmed"); // Defender TVM lists it
  assert.equal(verdicts("20.50.1.10")["nemesiis"], "patched");          // TVM present, CVE absent
  assert.equal(verdicts("203.0.113.99")["php-dec-2026"], "confirmed");  // PHP 8.4.10 < 8.4.29
  assert.equal(Object.keys(verdicts("104.16.5.5")).length, 0);          // nginx edge — nothing applies
});

test("owned IPs with no discovered hostname still surface as their own asset", () => {
  assert.ok(rec("20.238.191.144"));
  assert.equal((run.ipToHosts["20.238.191.144"] || []).length, 0);
  assert.ok(rec("20.238.191.144").notes.some((n) => n.includes("no discovered hostname")));
});

test("the legacy host is a dangling-alias takeover risk", () => {
  const h = run.hosts.find((x) => x.hostname === "legacy.contoso.example");
  assert.equal(h.dangling, true);
  assert.equal(h.cname, "legacy-app.azurewebsites.net");
  assert.equal(h.ips.length, 0);
});

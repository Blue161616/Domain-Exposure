// Defender (MDE) sources (spa/js/sources/mde.js) — mirrors the contract of
// domainexp/sources/mde.py. No network: fetch is injected. Honesty under test —
// a 401/403 is NOT_AUTHORISED with its reason, and a missing TVM licence yields
// an empty result WITH a reason, never a silent clean.
//
//   run with:  node --test tests/js/spa-mde.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  fetchMdeInternetFacing, fetchMdeSoftware, fetchMdeVulns, pyTitle,
} from "../../spa/js/sources/mde.js";

const resp = (status, json, text = "") => ({ status, json: async () => json, text: async () => text });
const once = (r) => { const q = [r]; const f = async () => q.shift(); return f; };

test("pyTitle matches Python str.title() (including its quirks)", () => {
  assert.equal(pyTitle("Microsoft Corporation"), "Microsoft Corporation");
  assert.equal(pyTitle("mcafee llc"), "Mcafee Llc");
  assert.equal(pyTitle("3CX"), "3Cx");
  assert.equal(pyTitle("VMware, Inc."), "Vmware, Inc.");
});

// ── internet-facing devices ───────────────────────────────────────────────────
test("internet-facing: no token → NOT_AUTHORISED, never an empty OK", async () => {
  const { map, result } = await fetchMdeInternetFacing({ token: "" });
  assert.deepEqual(map, {});
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /not signed in/);
});

test("internet-facing: 403 → NOT_AUTHORISED naming Defender hunting access", async () => {
  const { result } = await fetchMdeInternetFacing({ token: "t", fetchImpl: once(resp(403, {})) });
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /Defender hunting access required/);
  assert.match(result.reason, /HTTP 403/);
});

test("internet-facing: results parse into an IP-keyed map", async () => {
  const data = { results: [
    { DeviceName: "WWW-EDGE01", PublicIP: "20.50.1.10", OnboardingStatus: "Onboarded", SensorHealthState: "Active", OSPlatform: "WindowsServer2022" },
    { DeviceName: "NOIP", PublicIP: "", OnboardingStatus: "Onboarded" }, // skipped
  ] };
  const { map, result } = await fetchMdeInternetFacing({ token: "t", fetchImpl: once(resp(200, data)) });
  assert.equal(result.status, "ok");
  assert.equal(result.count, 1);
  assert.deepEqual(map["20.50.1.10"], { device: "WWW-EDGE01", onboarding: "Onboarded", health: "Active", os: "WindowsServer2022" });
});

test("internet-facing: the capitalised 'Results' key is accepted too", async () => {
  const data = { Results: [{ DeviceName: "D1", PublicIP: "1.2.3.4" }] };
  const { map } = await fetchMdeInternetFacing({ token: "t", fetchImpl: once(resp(200, data)) });
  assert.equal(map["1.2.3.4"].device, "D1");
});

test("internet-facing: a 500 → ERROR with the body snippet", async () => {
  const { result } = await fetchMdeInternetFacing({ token: "t", fetchImpl: once(resp(500, {}, "oops")) });
  assert.equal(result.status, "error");
  assert.match(result.reason, /HTTP 500: oops/);
});

// ── TVM software inventory ────────────────────────────────────────────────────
test("software: title-cased vendor label, keyed by lower-case device, deduped", async () => {
  const data = { results: [
    { DeviceName: "WEB01", SoftwareVendor: "microsoft", SoftwareName: "IIS", SoftwareVersion: "10.0" },
    { DeviceName: "WEB01", SoftwareVendor: "microsoft", SoftwareName: "IIS", SoftwareVersion: "10.0" }, // dup
    { DeviceName: "WEB01", SoftwareVendor: "", SoftwareName: "", SoftwareVersion: "9" },                // no name → skip
  ] };
  const { map, result } = await fetchMdeSoftware({ token: "t", fetchImpl: once(resp(200, data)) });
  assert.equal(result.status, "ok");
  assert.deepEqual(map["web01"], ["Microsoft IIS 10.0"]);
});

test("software: 403 → NOT_AUTHORISED naming TVM access", async () => {
  const { result } = await fetchMdeSoftware({ token: "t", fetchImpl: once(resp(403, {})) });
  assert.equal(result.status, "not_authorised");
  assert.match(result.reason, /TVM access required/);
});

// ── TVM vulnerabilities ───────────────────────────────────────────────────────
test("vulns: per-device CVE entries, deduped, skipping rows with no CVE", async () => {
  const data = { results: [
    { DeviceName: "WEB01", CveId: "CVE-2026-105519", SoftwareVendor: "microsoft", SoftwareName: "IIS", SoftwareVersion: "10.0", VulnerabilitySeverityLevel: "Critical" },
    { DeviceName: "WEB01", CveId: "CVE-2026-105519", SoftwareVendor: "microsoft", SoftwareName: "IIS", SoftwareVersion: "10.0", VulnerabilitySeverityLevel: "Critical" }, // dup
    { DeviceName: "WEB01", CveId: "", SoftwareName: "IIS" }, // no CVE → skip
  ] };
  const { map, result } = await fetchMdeVulns({ token: "t", fetchImpl: once(resp(200, data)) });
  assert.equal(result.status, "ok");
  assert.deepEqual(map["web01"], [
    { cve: "CVE-2026-105519", software: "Microsoft IIS", version: "10.0", severity: "Critical" },
  ]);
});

test("vulns: no token → NOT_AUTHORISED", async () => {
  const { map, result } = await fetchMdeVulns({ token: "" });
  assert.deepEqual(map, {});
  assert.equal(result.status, "not_authorised");
});

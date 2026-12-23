// Phase 4 threat profiles — the static build's port (spa/js/core/threats.js).
// Mirrors tests/test_threats_phase4.py (acceptance tests 8 and 9 plus the verdict
// rules): Confirmed only from Defender CVE data or a reliable version match,
// never "patched" from a banner or a missing Shodan CVE. No network.
//
//   run with:  node --test tests/js/spa-threats.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { newIpRecord } from "../../spa/js/core/model.js";
import {
  evaluateIp, evaluateAll, profileMeta, loadProfiles, VERDICT_LABELS,
} from "../../spa/js/core/threats.js";

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const SPA_JSON = here("../../spa/js/core/threats.json");
const PY_JSON = here("../../domainexp/threats.json");

const profiles = JSON.parse(readFileSync(SPA_JSON, "utf-8")).profiles;
const byId = Object.fromEntries(profiles.map((p) => [p.id, p]));
const NEMESIIS = byId["nemesiis"];
const IIS_CVE = byId["cve-2026-105519"];
const PHP = byId["php-dec-2026"];

const rec = (over = {}) => Object.assign(newIpRecord(over.ip || "203.0.113.1"), over);

// ── drift guard: the static build's copy must match the Python source exactly ─
test("spa/js/core/threats.json is byte-identical to domainexp/threats.json", () => {
  assert.equal(readFileSync(SPA_JSON, "utf-8"), readFileSync(PY_JSON, "utf-8"));
});

// ── acceptance test 8: PHP version branches ───────────────────────────────────
test("t8: PHP 8.3.38 is patched", () => {
  assert.equal(evaluateIp(PHP, rec({ software: ["PHP 8.3.38"] })).verdict, "patched");
});

test("t8: PHP 8.4.10 is confirmed vulnerable (below fixed 8.4.29)", () => {
  const v = evaluateIp(PHP, rec({ software: ["PHP 8.4.10"] }));
  assert.equal(v.verdict, "confirmed");
  assert.equal(v.source, "version");
});

test("Apache with no PHP version → needs checking (check for mod_php)", () => {
  const v = evaluateIp(PHP, rec({ software: ["Apache HTTP Server 2.4.62"] }));
  assert.equal(v.verdict, "needs_checking");
  assert.ok(v.evidence.includes("mod_php"));
});

test("Apache Tomcat must not trip the mod_php path", () => {
  assert.equal(evaluateIp(PHP, rec({ software: ["Apache Tomcat 9.0.98"] })).verdict, "not_detected");
});

test("a PHP branch not in the profile (EOL) → needs checking", () => {
  assert.equal(evaluateIp(PHP, rec({ software: ["PHP 8.1.20"] })).verdict, "needs_checking");
});

// ── acceptance test 9: IIS without Defender CVE data → never Patched ──────────
test("t9: an IIS banner with no Defender data → needs checking, never patched", () => {
  const v = evaluateIp(IIS_CVE, rec({ software: ["Microsoft IIS 10.0"] }), false);
  assert.equal(v.verdict, "needs_checking");
  assert.notEqual(v.verdict, "patched");
});

// ── Defender-confirmed path ───────────────────────────────────────────────────
test("Defender CVE data → confirmed", () => {
  const v = evaluateIp(IIS_CVE, rec({
    mde_device: "WEB01", mde_software: ["Microsoft IIS 10.0.20348"],
    mde_vulns: [{ cve: "CVE-2026-105519", software: "IIS", version: "10.0", severity: "Critical" }],
  }), true);
  assert.equal(v.verdict, "confirmed");
  assert.equal(v.source, "defender");
  assert.equal(v.exploited, true);
});

test("onboarded device with recent data and no CVE → patched", () => {
  const v = evaluateIp(IIS_CVE, rec({
    mde_device: "WEB01", mde_onboarding: "Onboarded",
    mde_software: ["Microsoft IIS 10.0.20348"], mde_vulns: [{ cve: "CVE-2029-0001" }],
  }), true);
  assert.equal(v.verdict, "patched");
});

test("patched needs recent vuln data, not just a device", () => {
  const v = evaluateIp(IIS_CVE, rec({
    mde_device: "WEB01", mde_onboarding: "Onboarded", mde_software: ["Microsoft IIS 10.0.20348"],
  }), false);
  assert.equal(v.verdict, "needs_checking");
});

test("a Shodan CVE is an unconfirmed signal, never Confirmed", () => {
  const v = evaluateIp(IIS_CVE, rec({ software: ["Microsoft IIS 10.0"], vulns: ["CVE-2026-105519"] }), false);
  assert.equal(v.verdict, "needs_checking");
  assert.equal(v.source, "shodan");
});

test("NemesIIS is Defender-confirmed, not version-confirmed", () => {
  assert.equal(evaluateIp(NEMESIIS, rec({ software: ["Microsoft IIS 10.0.19041"] }), false).verdict, "needs_checking");
  const v = evaluateIp(NEMESIIS, rec({ mde_device: "WEB01", mde_vulns: [{ cve: "CVE-2026-142748" }] }), true);
  assert.equal(v.verdict, "confirmed");
});

test("not detected when the product is absent", () => {
  assert.equal(evaluateIp(IIS_CVE, rec({ software: ["nginx 1.27"] })).verdict, "not_detected");
  assert.equal(evaluateIp(PHP, rec({ software: ["nginx 1.27"] })).verdict, "not_detected");
});

// ── evaluateAll + profile metadata ────────────────────────────────────────────
test("evaluateAll returns one verdict per profile, keyed by id", () => {
  const all = evaluateAll(rec({ software: ["PHP 8.4.10"] }), false, profiles);
  assert.deepEqual(Object.keys(all).sort(), ["cve-2026-105519", "nemesiis", "php-dec-2026"]);
  assert.equal(all["php-dec-2026"].verdict, "confirmed");
  assert.equal(all["nemesiis"].verdict, "not_detected");
});

test("profileMeta hides matching internals, keeps refs", () => {
  const metas = profileMeta(profiles);
  const nem = metas.find((m) => m.id === "nemesiis");
  assert.equal(nem.cve, "CVE-2026-142748");
  assert.equal(nem.exploited, true);
  assert.ok(nem.references.length);
  assert.ok(!("markers" in nem));
});

test("loadProfiles fetches and returns the profiles array", async () => {
  const fetchImpl = async () => ({ json: async () => JSON.parse(readFileSync(SPA_JSON, "utf-8")) });
  const loaded = await loadProfiles({ fetchImpl, url: "ignored" });
  assert.equal(loaded.length, 3);
  assert.equal(VERDICT_LABELS.confirmed, "Confirmed");
});

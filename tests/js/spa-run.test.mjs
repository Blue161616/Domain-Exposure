// Run assembly (spa/js/run.js) — the shared core the demo and the live tenant run
// both use. Pure: synthetic maps in, classified records out.
//
//   run with:  node --test tests/js/spa-run.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { assembleRun } from "../../spa/js/run.js";
import { buildTrustedNetworks } from "../../spa/js/core/classify.js";

const WINVM = { os_type: "Windows", image_publisher: "MicrosoftWindowsServer" };

function fixture(overrides = {}) {
  return {
    azureMap: {
      "10.0.0.1": { vm_name: "WEB01", resource_group: "rg-web", ...WINVM },
      "10.0.0.9": { vm_name: "ORPHAN", resource_group: "rg-old", ...WINVM }, // no hostname resolves here
    },
    mdeMap: {
      "10.0.0.1": { device: "WEB01", onboarding: "Onboarded", health: "Active",
        os: "WindowsServer2022", internet_facing: true },
    },
    trustedNets: buildTrustedNetworks([["203.0.113.0/24", "HQ"]]),
    hosts: [["web.acme.test", "subfinder", ["10.0.0.1"]]],
    enrich: {
      "10.0.0.1": { country: "Netherlands", software: ["Microsoft IIS 10.0"], ports: [80, 443],
        shodan_hostnames: ["web.acme.test", "foo.other.test"] },
    },
    apexes: ["acme.test"],
    profiles: [],
    ...overrides,
  };
}

test("surfaces an owned IP that no hostname resolves to, with a note", () => {
  const { records, ipToHosts } = assembleRun(fixture());
  assert.ok(records["10.0.0.9"], "orphan owned IP present");
  assert.ok(records["10.0.0.9"].notes.some((n) => /no discovered hostname/i.test(n)));
  assert.equal(ipToHosts["10.0.0.9"], undefined, "orphan has no hostname mapping");
  assert.deepEqual(ipToHosts["10.0.0.1"], ["web.acme.test"]);
});

test("applies enrichment and runs the full pipeline (threats + exposure)", () => {
  const { records } = assembleRun(fixture());
  const rec = records["10.0.0.1"];
  assert.equal(rec.country, "Netherlands");
  assert.deepEqual(rec.software, ["Microsoft IIS 10.0"]);
  assert.ok(rec.threats && typeof rec.threats === "object", "evaluateAll ran (verdict map)");
  assert.ok(rec.ownership, "applyExposure set ownership");
  assert.ok(rec.mde_status, "applyExposure set mde_status");
});

test("Shodan-foreign uses the real PSL — flags a different registrable domain only", () => {
  const { records } = assembleRun(fixture());
  // foo.other.test → other.test (not a scanned apex) → flagged; web.acme.test → acme.test → not.
  assert.equal(records["10.0.0.1"].shodan_foreign_domain, "other.test");
});

test("a confirmed Windows VM with no Defender device reads as MDE-missing", () => {
  const { records } = assembleRun(fixture());
  assert.equal(records["10.0.0.9"].mde_status, "mde_missing");
});

test("accepts the object host shape as well as the terse triple", () => {
  const { ipToHosts } = assembleRun(fixture({
    hosts: [{ hostname: "web.acme.test", discovered_via: "dns", ips: ["10.0.0.1"] }],
  }));
  assert.deepEqual(ipToHosts["10.0.0.1"], ["web.acme.test"]);
});

test("empty input yields no records rather than throwing", () => {
  const { records, ipToHosts, hosts } = assembleRun();
  assert.deepEqual(records, {});
  assert.deepEqual(ipToHosts, {});
  assert.deepEqual(hosts, []);
});

// Phase 2 exposure classification — the static build's port (spa/js/core/exposure.js).
// Mirrors the acceptance tests in tests/test_exposure_phase2.py (the pure-function
// ones; the demo_run() integration tests wait for the pipeline port). No network.
//
//   run with:  node --test tests/js/spa-exposure.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { newIpRecord } from "../../spa/js/core/model.js";
import {
  Ownership, AssetType, MdeStatus,
  applyExposure, classifyOwnership, classifyAssetType, microsoft365Service,
} from "../../spa/js/core/exposure.js";

const rec = (over = {}) => Object.assign(newIpRecord(over.ip || "203.0.113.1"), over);

// ── acceptance test 1: IIS, ours, no MDE, type unproven → Identify first ──────
test("t1: an IIS banner in a trusted range is ours but type-unproven → identify first", () => {
  const r = rec({ named_location: "HQ", software: ["Microsoft IIS 10.0"] });
  applyExposure(r, ["www.example.com"]);
  assert.equal(r.ownership, Ownership.OURS);
  assert.equal(r.asset_type, AssetType.UNKNOWN);         // IIS banner is not proof of a VM
  assert.equal(r.asset_type_confidence, "low");
  assert.equal(r.mde_status, MdeStatus.IDENTIFY_FIRST);  // never "MDE missing" for unproven type
});

// ── acceptance test 2: confirmed Windows VM, ours, no MDE → MDE missing ───────
test("t2: a confirmed Windows VM with no Defender device → MDE missing", () => {
  const r = rec({ azure_resource_id: "web-pip", azure_os_type: "Windows", azure_vm_name: "WEB01" });
  applyExposure(r);
  assert.equal(r.asset_type, AssetType.WINDOWS_HOST);
  assert.equal(r.asset_type_confidence, "high");
  assert.equal(r.mde_status, MdeStatus.MDE_MISSING);
});

// ── acceptance test 3: shared IP never counts as covered ──────────────────────
test("t3: a VPN gateway sharing its IP with a laptop is not covered", () => {
  const r = rec({ named_location: "HQ", mde_device: "LAPTOP-7", mde_device_type: "Workstation",
    mde_os: "Windows11", mde_internet_facing: false });
  applyExposure(r, ["vpn.example.com"]);
  assert.notEqual(r.mde_status, MdeStatus.COVERED);
  assert.equal(r.mde_status, MdeStatus.IDENTIFY_FIRST);
});

test("t3b: a server whose only MDE link is a shared egress IP is not covered", () => {
  const r = rec({ named_location: "HQ", mde_device: "SOMEHOST", mde_internet_facing: false, software: ["nginx"] });
  applyExposure(r, ["app.example.com"]);
  assert.notEqual(r.mde_status, MdeStatus.COVERED);
});

// ── acceptance test 4: WAF backends judged separately ─────────────────────────
test("t4: a WAF front end is N/A and each backend is judged on its own", () => {
  const r = rec({ azure_resource_id: "api-pip", azure_backend_hosts: ["api-0", "api-1"] });
  applyExposure(r, null, ["api-0"]);
  assert.equal(r.asset_type, AssetType.WAF_LB);
  assert.equal(r.mde_status, MdeStatus.NOT_APPLICABLE);
  const byHost = Object.fromEntries(r.backends.map((b) => [b.host, b.mde_status]));
  assert.deepEqual(byHost, { "api-0": MdeStatus.COVERED, "api-1": MdeStatus.MDE_MISSING });
});

// ── acceptance test 5: firewall VM reported as Linux → network device / N/A ────
test("t5: a firewall VM reporting osType Linux is a network device, so MDE is N/A", () => {
  const r = rec({ azure_resource_id: "fw-pip", azure_os_type: "Linux", azure_image_publisher: "fortinet" });
  const { type, confidence } = classifyAssetType(r);
  assert.equal(type, AssetType.NETWORK_DEVICE);
  assert.equal(confidence, "high");
  applyExposure(r);
  assert.equal(r.mde_status, MdeStatus.NOT_APPLICABLE);
});

// ── acceptance test 6: Azure IP not in the import → ownership unclear ──────────
test("t6: an Azure-provider IP not in the imports is ownership-unclear, not ours", () => {
  const r = rec({ asn_provider: "Microsoft Azure", is_cdn: false });
  assert.equal(classifyOwnership(r), Ownership.UNCLEAR);
  applyExposure(r);
  assert.equal(r.mde_status, MdeStatus.THIRD_PARTY);  // not ours to monitor
});

test("CDN and fully-unknown addresses are third party", () => {
  assert.equal(classifyOwnership(rec({ asn_provider: "Cloudflare", is_cdn: true })), Ownership.THIRD_PARTY);
  assert.equal(classifyOwnership(rec()), Ownership.THIRD_PARTY);
});

test("covered requires host evidence AND a matched device", () => {
  const r = rec({ azure_resource_id: "w", azure_os_type: "Windows", mde_device: "WEB01", mde_internet_facing: true });
  applyExposure(r);
  assert.equal(r.mde_status, MdeStatus.COVERED);
});

// ── Microsoft 365 service endpoints: Microsoft-managed SaaS, not "unclear" ─────
test("autodiscover on a Microsoft IP is Exchange Online (SaaS), not unclear", () => {
  const r = rec({ asn_provider: "Microsoft Azure" });
  assert.equal(microsoft365Service(r, ["autodiscover.contoso.example"]), "Exchange Online");
  applyExposure(r, ["autodiscover.contoso.example"]);
  assert.equal(r.saas_service, "Exchange Online");
  assert.equal(r.ownership, Ownership.THIRD_PARTY);        // Microsoft runs it
  assert.notEqual(r.ownership, Ownership.UNCLEAR);
  assert.equal(r.asset_type, AssetType.PAAS);
  assert.equal(r.asset_type_confidence, "high");
  assert.equal(r.mde_status, MdeStatus.NOT_APPLICABLE);
});

test("a CNAME into an M365 domain is definitive even without a Microsoft IP", () => {
  const r = rec({ cname: "contoso-com.mail.protection.outlook.com" });
  assert.equal(microsoft365Service(r, ["mail.contoso.example"]), "Exchange Online");
});

test("an on-prem autodiscover on a non-Microsoft IP is NOT called M365", () => {
  const r = rec({ asn_provider: "Some ISP" });
  assert.equal(microsoft365Service(r, ["autodiscover.contoso.example"]), "");
  applyExposure(r, ["autodiscover.contoso.example"]);
  assert.equal(r.saas_service, "");
});
